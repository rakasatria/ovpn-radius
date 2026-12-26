package radiusclient

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3576"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/store"
)

// DASServer implements an RFC 5176 Dynamic Authorization Server (Disconnect-Message listener, UDP 3799)
// running on the OpenVPN Community Edition NAS with:
// - Explicit allowed source IP/CIDR allowlist (fail-closed when empty)
// - Request-Authenticator & RFC 3579 Message-Authenticator verification
// - Event-Timestamp freshness window & replay cache protection
// - Confirmed live OpenVPN tunnel closure before sending Disconnect-ACK
// - Clean CoA-NAK for unsupported CoA-Request
type DASServer struct {
	mu           sync.RWMutex
	cfg          config.RadiusDASConfig
	serverInfo   config.ServerInfoConfig
	store        store.Store
	killer       openvpn.Killer
	acctClient   *Client
	packetServer *radius.PacketServer

	replayMu         sync.Mutex
	seenReqs         map[string]time.Time
	acctWG           sync.WaitGroup
	closureMaxChecks int
	closurePollDelay time.Duration
}

// SetClosureVerifyPolicy overrides the bounded ConfirmClientClosed polling parameters.
func (s *DASServer) SetClosureVerifyPolicy(maxChecks int, pollDelay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxChecks > 0 {
		s.closureMaxChecks = maxChecks
	}
	if pollDelay > 0 {
		s.closurePollDelay = pollDelay
	}
}

func (s *DASServer) closurePolicy() (int, time.Duration) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mc, pd := s.closureMaxChecks, s.closurePollDelay
	if mc <= 0 {
		mc = 15
	}
	if pd <= 0 {
		pd = 50 * time.Millisecond
	}
	return mc, pd
}

func NewDASServer(
	dasCfg config.RadiusDASConfig,
	serverInfo config.ServerInfoConfig,
	st store.Store,
	killer openvpn.Killer,
	acctClient *Client,
) *DASServer {
	if dasCfg.ReplayWindowSeconds <= 0 {
		dasCfg.ReplayWindowSeconds = 300
	}
	s := &DASServer{
		cfg:              dasCfg,
		serverInfo:       serverInfo,
		store:            st,
		killer:           killer,
		acctClient:       acctClient,
		seenReqs:         make(map[string]time.Time),
		closureMaxChecks: 15,
		closurePollDelay: 50 * time.Millisecond,
	}
	s.packetServer = &radius.PacketServer{
		Addr:         dasCfg.ListenAddr,
		SecretSource: s,
		Handler:      radius.HandlerFunc(s.handlePacket),
	}
	return s
}

// UpdateConfig hot-reloads DAS shared secret, allowlist, server info, killer, and accounting client.
func (s *DASServer) UpdateConfig(dasCfg config.RadiusDASConfig, serverInfo config.ServerInfoConfig, killer openvpn.Killer, acctClient *Client) {
	if dasCfg.ReplayWindowSeconds <= 0 {
		dasCfg.ReplayWindowSeconds = 300
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = dasCfg
	s.serverInfo = serverInfo
	s.killer = killer
	if acctClient != nil {
		s.acctClient = acctClient
	}
}

// RADIUSSecret implements radius.SecretSource with hot-reload Enabled check and strict fail-closed AllowedClients allowlist.
func (s *DASServer) RADIUSSecret(ctx context.Context, remoteAddr net.Addr) ([]byte, error) {
	s.mu.RLock()
	enabled := s.cfg.Enabled
	secret := s.cfg.Secret
	allowed := s.isAllowedRemoteLocked(remoteAddr)
	s.mu.RUnlock()
	if !enabled {
		return nil, fmt.Errorf("rfc5176-das is disabled")
	}
	if !allowed {
		log.Warnf("rfc5176-das: rejected packet from unauthorized source %s", remoteAddr)
		return nil, fmt.Errorf("remote %s not in explicit DAS allowlist", remoteAddr)
	}
	if strings.TrimSpace(secret) == "" {
		return nil, fmt.Errorf("DAS shared secret is empty")
	}
	return []byte(secret), nil
}

// isAllowedRemoteLocked enforces an explicit allowlist: empty AllowedClients fails CLOSED.
func (s *DASServer) isAllowedRemoteLocked(remoteAddr net.Addr) bool {
	if len(s.cfg.AllowedClients) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	parsedAddr, addrErr := netip.ParseAddr(host)
	if addrErr == nil {
		parsedAddr = parsedAddr.WithZone("").Unmap()
	}
	for _, rule := range s.cfg.AllowedClients {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if rule == host {
			return true
		}
		if addrErr == nil {
			if strings.Contains(rule, "/") {
				if pfx, err := netip.ParsePrefix(rule); err == nil && pfx.Contains(parsedAddr) {
					return true
				}
			} else if ruleAddr, err := netip.ParseAddr(rule); err == nil && ruleAddr.WithZone("").Unmap() == parsedAddr {
				return true
			}
		}
	}
	return false
}

// ListenAndServe starts the RFC 5176 UDP listener on cfg.ListenAddr.
func (s *DASServer) ListenAndServe() error {
	log.Infof("rfc5176-das: listening on UDP %s", s.cfg.ListenAddr)
	return s.packetServer.ListenAndServe()
}

// Serve serves RFC 5176 packets on an existing PacketConn (useful for tests with ephemeral ports).
func (s *DASServer) Serve(conn net.PacketConn) error {
	return s.packetServer.Serve(conn)
}

// Shutdown gracefully stops the RFC 5176 listener and waits for in-flight Accounting-Stop deliveries.
func (s *DASServer) Shutdown(ctx context.Context) error {
	var err error
	if s.packetServer != nil {
		err = s.packetServer.Shutdown(ctx)
	}
	done := make(chan struct{})
	go func() {
		s.acctWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	return err
}

func (s *DASServer) checkAndRecordReplay(remoteAddr net.Addr, id byte, auth [16]byte, window time.Duration) bool {
	host, _, err := net.SplitHostPort(remoteAddr.String())
	if err != nil {
		host = remoteAddr.String()
	}
	key := fmt.Sprintf("%s|%d|%s", host, id, hex.EncodeToString(auth[:]))
	now := time.Now().UTC()

	s.replayMu.Lock()
	defer s.replayMu.Unlock()

	// Prune expired entries
	for k, exp := range s.seenReqs {
		if now.After(exp) {
			delete(s.seenReqs, k)
		}
	}
	if _, exists := s.seenReqs[key]; exists {
		return true
	}
	s.seenReqs[key] = now.Add(window)
	return false
}

func (s *DASServer) handlePacket(w radius.ResponseWriter, r *radius.Request) {
	s.mu.RLock()
	requireMsgAuth := s.cfg.RequireMessageAuthenticator
	replayWindow := time.Duration(s.cfg.ReplayWindowSeconds) * time.Second
	s.mu.RUnlock()
	if replayWindow <= 0 {
		replayWindow = 300 * time.Second
	}

	// 1. Verify RFC 3579 Message-Authenticator (always reject invalid; require if configured)
	raw, err := r.Packet.MarshalBinary()
	if err != nil {
		return
	}
	present, valid := VerifyMessageAuthenticator(raw, r.Authenticator, r.Secret)
	if present && !valid {
		log.Warnf("rfc5176-das: invalid Message-Authenticator from %s, silently discarding", r.RemoteAddr)
		return
	}
	if requireMsgAuth && !present {
		log.Warnf("rfc5176-das: missing required Message-Authenticator from %s, discarding", r.RemoteAddr)
		return
	}

	// 2. Enforce Event-Timestamp freshness (RFC 5176 Section 2.3 / RFC 2869)
	eventTS, err := rfc2869.EventTimestamp_Lookup(r.Packet)
	if err != nil {
		log.Warnf("rfc5176-das: missing Event-Timestamp from %s", r.RemoteAddr)
		nakCode := radius.CodeDisconnectNAK
		if r.Code == radius.CodeCoARequest {
			nakCode = radius.CodeCoANAK
		}
		resp := r.Response(nakCode)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_InvalidRequest)
		_ = rfc2865.ReplyMessage_SetString(resp, "Missing Event-Timestamp attribute")
		s.sendResponse(w, resp)
		return
	}
	skew := time.Since(eventTS)
	if skew < 0 {
		skew = -skew
	}
	if skew > replayWindow {
		log.Warnf("rfc5176-das: stale Event-Timestamp from %s (skew=%s > window=%s)", r.RemoteAddr, skew, replayWindow)
		nakCode := radius.CodeDisconnectNAK
		if r.Code == radius.CodeCoARequest {
			nakCode = radius.CodeCoANAK
		}
		resp := r.Response(nakCode)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_InvalidRequest)
		_ = rfc2865.ReplyMessage_SetString(resp, "Stale Event-Timestamp outside freshness window")
		s.sendResponse(w, resp)
		return
	}

	// 3. Enforce replay cache protection
	if s.checkAndRecordReplay(r.RemoteAddr, r.Identifier, r.Authenticator, replayWindow) {
		log.Warnf("rfc5176-das: replayed packet id=%d from %s", r.Identifier, r.RemoteAddr)
		nakCode := radius.CodeDisconnectNAK
		if r.Code == radius.CodeCoARequest {
			nakCode = radius.CodeCoANAK
		}
		resp := r.Response(nakCode)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_InvalidRequest)
		_ = rfc2865.ReplyMessage_SetString(resp, "Replayed RFC 5176 request rejected")
		s.sendResponse(w, resp)
		return
	}

	switch r.Code {
	case radius.CodeDisconnectRequest:
		s.handleDisconnectRequest(w, r)
	case radius.CodeCoARequest:
		// OpenVPN Community Edition does not support mid-tunnel CoA re-authorization; explicitly NAK unsupported CoA.
		log.Infof("rfc5176-das: rejecting unsupported CoA-Request from %s", r.RemoteAddr)
		resp := r.Response(radius.CodeCoANAK)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_UnsupportedService)
		_ = rfc2865.ReplyMessage_SetString(resp, "CoA-Request is not supported by OpenVPN NAS")
		s.sendResponse(w, resp)
	default:
		// RFC 5176 Section 3.1: silently discard unsupported packet codes on the DAS port.
		log.Warnf("rfc5176-das: silently discarding unsupported packet code %s from %s", r.Code, r.RemoteAddr)
	}
}

func (s *DASServer) validateNASIdentification(r *radius.Request) error {
	s.mu.RLock()
	si := s.serverInfo
	s.mu.RUnlock()
	if nasIP := rfc2865.NASIPAddress_Get(r.Packet); nasIP != nil && !nasIP.IsUnspecified() && si.IpAddress != "" {
		localIP := net.ParseIP(si.IpAddress)
		if localIP != nil && !localIP.Equal(nasIP) {
			log.Warnf("rfc5176-das: NAS-IP-Address mismatch from %s (got %s)", r.RemoteAddr, nasIP.String())
			return fmt.Errorf("NAS identification mismatch")
		}
	}
	if nasID := rfc2865.NASIdentifier_GetString(r.Packet); nasID != "" && si.Identifier != "" {
		if nasID != si.Identifier {
			log.Warnf("rfc5176-das: NAS-Identifier mismatch from %s (got %q)", r.RemoteAddr, nasID)
			return fmt.Errorf("NAS identification mismatch")
		}
	}
	return nil
}

func (s *DASServer) handleDisconnectRequest(w radius.ResponseWriter, r *radius.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if err := s.validateNASIdentification(r); err != nil {
		log.Warnf("rfc5176-das: %v", err)
		resp := r.Response(radius.CodeDisconnectNAK)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_NASIdentificationMismatch)
		_ = rfc2865.ReplyMessage_SetString(resp, err.Error())
		s.sendResponse(w, resp)
		return
	}

	acctSessionID := rfc2866.AcctSessionID_GetString(r.Packet)
	username := rfc2865.UserName_GetString(r.Packet)
	var framedIP string
	if ip := rfc2865.FramedIPAddress_Get(r.Packet); ip != nil && !ip.IsUnspecified() {
		framedIP = ip.String()
	}

	if acctSessionID == "" && username == "" && framedIP == "" {
		resp := r.Response(radius.CodeDisconnectNAK)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_MissingAttribute)
		_ = rfc2865.ReplyMessage_SetString(resp, "At least one of Acct-Session-Id, User-Name, or Framed-IP-Address is required")
		s.sendResponse(w, resp)
		return
	}

	log.Infof("rfc5176-das: Disconnect-Request from %s (session_id=%q, user=%q, framed_ip=%q)",
		r.RemoteAddr, acctSessionID, username, framedIP)

	s.mu.RLock()
	killer := s.killer
	acctClient := s.acctClient
	s.mu.RUnlock()

	if killer == nil {
		resp := r.Response(radius.CodeDisconnectNAK)
		_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotRemovable)
		_ = rfc2865.ReplyMessage_SetString(resp, "OpenVPN management interface is not configured")
		s.sendResponse(w, resp)
		return
	}

	var sessions []store.Session
	if s.store != nil {
		found, err := s.store.FindActiveSessions(ctx, acctSessionID, username, framedIP)
		if err != nil {
			log.Errorf("rfc5176-das: store lookup failed: %v", err)
			resp := r.Response(radius.CodeDisconnectNAK)
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotRemovable)
			_ = rfc2865.ReplyMessage_SetString(resp, "Session store unavailable")
			s.sendResponse(w, resp)
			return
		}
		sessions = found
	}

	if len(sessions) == 0 {
		// If Acct-Session-Id was explicitly requested and does not exist, immediately NAK 503 (never kill an unrelated live tunnel!)
		if acctSessionID != "" {
			resp := r.Response(radius.CodeDisconnectNAK)
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotFound)
			_ = rfc2865.ReplyMessage_SetString(resp, "Matching active Acct-Session-Id not found")
			s.sendResponse(w, resp)
			return
		}
		// Fallback for user/framed_ip lookup directly against live OpenVPN management status
		n, err := killer.DisconnectClient(ctx, "", username, "", framedIP)
		if err != nil {
			resp := r.Response(radius.CodeDisconnectNAK)
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotRemovable)
			_ = rfc2865.ReplyMessage_SetString(resp, "Failed to close matching live tunnel")
			s.sendResponse(w, resp)
			return
		}
		if n == 0 {
			resp := r.Response(radius.CodeDisconnectNAK)
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotFound)
			_ = rfc2865.ReplyMessage_SetString(resp, "No matching live VPN tunnel found")
			s.sendResponse(w, resp)
			return
		}
		verifyErr := openvpn.ConfirmClientClosed(ctx, killer, openvpn.ClientTarget{
			Username:       username,
			VirtualAddress: framedIP,
		}, 3, 50*time.Millisecond)
		if verifyErr != nil {
			log.Warnf("rfc5176-das: failed to confirm live tunnel closure for user=%q ip=%q: %v", username, framedIP, verifyErr)
			resp := r.Response(radius.CodeDisconnectNAK)
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotRemovable)
			_ = rfc2865.ReplyMessage_SetString(resp, "Failed to confirm live tunnel closure")
			s.sendResponse(w, resp)
			return
		}
		resp := r.Response(radius.CodeDisconnectACK)
		_ = rfc2865.ReplyMessage_SetString(resp, fmt.Sprintf("Confirmed closure of %d live tunnel(s)", n))
		s.sendResponse(w, resp)
		return
	}

	// Disconnect each matched session and ONLY ACK if live tunnel closure is positively confirmed!
	confirmedClosed := 0
	unconfirmedFailures := 0
	var lastErr error
	maxChecks, pollDelay := s.closurePolicy()
	for _, sess := range sessions {
		if s.store != nil {
			_ = s.store.SetSessionPendingTerminateCause(ctx, sess.AcctSessionID, "Admin-Reset")
		}
		n, err := killer.DisconnectClient(ctx, sess.OpenVPNCID, sess.Username, sess.ClientID, sess.FramedIP)
		if err != nil {
			lastErr = err
			unconfirmedFailures++
			log.Warnf("rfc5176-das: live tunnel kill failed for session %s (%s): %v", sess.AcctSessionID, sess.Username, err)
			continue
		}
		if n == 0 {
			log.Warnf("rfc5176-das: no live tunnel matched session %s (%s)", sess.AcctSessionID, sess.Username)
			continue
		}

		// Require positive evidence of closure from OpenVPN status 3 before ACK, StopSession, or Accounting-Stop!
		target := openvpn.ClientTarget{
			ClientID:       sess.OpenVPNCID,
			RealAddress:    sess.ClientID,
			VirtualAddress: sess.FramedIP,
			Username:       sess.Username,
		}
		stage1Checks := 3
		if maxChecks < stage1Checks {
			stage1Checks = maxChecks
		}
		verifyErr := openvpn.ConfirmClientClosed(ctx, killer, target, stage1Checks, pollDelay)
		// Stage 2: OpenVPN 2.6.14 client-kill schedules exit (~2-3s); issue targeted `kill <realAddr>` to close promptly.
		if verifyErr != nil && maxChecks > stage1Checks {
			if sess.ClientID != "" {
				if directKiller, ok := killer.(interface {
					KillByTarget(context.Context, string) error
				}); ok {
					if err := directKiller.KillByTarget(ctx, sess.ClientID); err != nil {
						log.Debugf("rfc5176-das: targeted kill fallback for %s (%s): %v", sess.AcctSessionID, sess.ClientID, err)
					}
				}
			}
			verifyErr = openvpn.ConfirmClientClosed(ctx, killer, target, maxChecks-stage1Checks, pollDelay)
		}
		if verifyErr != nil {
			lastErr = verifyErr
			unconfirmedFailures++
			log.Warnf("rfc5176-das: closure unconfirmed for session %s (%s): %v", sess.AcctSessionID, sess.Username, verifyErr)
			continue
		}

		confirmedClosed++
		duration := sess.SessionTime
		if elapsed := int64(time.Since(sess.StartTime).Seconds()); elapsed > duration {
			duration = elapsed
		}
		won := true
		finalSess := sess
		if s.store != nil {
			var terr error
			var updated *store.Session
			won, updated, terr = s.store.TransitionActiveSessionToStopped(ctx, sess.AcctSessionID, duration, sess.InputOctets, sess.OutputOctets, "Admin-Reset")
			if terr == nil && updated != nil {
				finalSess = *updated
			}
		}
		if won && !finalSess.AcctStartPending && acctClient != nil {
			s.acctWG.Add(1)
			go func(ac *Client, cs store.Session, dur int64) {
				defer s.acctWG.Done()
				acctCtx, cancelAcct := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancelAcct()
				if err := ac.SendAccounting(acctCtx, AcctRequest{
					Status:           AcctStatusStop,
					SessionID:        cs.AcctSessionID,
					Username:         cs.Username,
					FramedIPAddress:  cs.FramedIP,
					CallingStationID: cs.CallingStationID,
					ClassHex:         cs.ClassHex,
					SessionTime:      dur,
					InputOctets:      cs.InputOctets,
					OutputOctets:     cs.OutputOctets,
					TerminateCause:   "Admin-Reset",
				}); err != nil {
					log.Warnf("rfc5176-das: failed to send Accounting-Stop for %s: %v", cs.AcctSessionID, err)
				}
			}(acctClient, finalSess, duration)
		}
	}

	if unconfirmedFailures > 0 || confirmedClosed == 0 {
		resp := r.Response(radius.CodeDisconnectNAK)
		if lastErr != nil || unconfirmedFailures > 0 {
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotRemovable)
			_ = rfc2865.ReplyMessage_SetString(resp, "Failed to confirm live tunnel closure")
		} else {
			_ = rfc3576.ErrorCause_Set(resp, rfc3576.ErrorCause_Value_SessionContextNotFound)
			_ = rfc2865.ReplyMessage_SetString(resp, "Matching session not active on OpenVPN tunnel")
		}
		s.sendResponse(w, resp)
		return
	}

	resp := r.Response(radius.CodeDisconnectACK)
	_ = rfc2865.ReplyMessage_SetString(resp, fmt.Sprintf("Confirmed closure of %d live session(s)", confirmedClosed))
	s.sendResponse(w, resp)
}

func (s *DASServer) sendResponse(w radius.ResponseWriter, resp *radius.Packet) {
	_ = rfc2869.EventTimestamp_Set(resp, time.Now().UTC())
	_ = SetMessageAuthenticator(resp)
	if err := w.Write(resp); err != nil {
		log.Errorf("rfc5176-das: failed to write %s: %v", resp.Code, err)
	}
}

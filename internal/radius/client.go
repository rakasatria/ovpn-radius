package radiusclient

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3576"

	"gss.co.id/ovpn-radius/internal/config"
)

// Client is a native Go RADIUS client (RFC 2865 Auth + Access-Challenge State, RFC 2866/2869 Acct,
// RFC 3579 Message-Authenticator verification, and RFC 5176 Disconnect/CoA client).
type Client struct {
	cfg    config.RadiusConfig
	server config.ServerInfoConfig
}

func NewClient(cfg config.RadiusConfig, server config.ServerInfoConfig) *Client {
	return &Client{cfg: cfg, server: server}
}

// exchangeVerified performs a bounded UDP RADIUS exchange and strictly verifies:
// 1) matching packet Identifier
// 2) valid MD5 Response Authenticator (RFC 2865/2866/5176)
// 3) valid RFC 3579 Message-Authenticator (required when requireMsgAuth is true, always verified if present)
func exchangeVerified(
	ctx context.Context,
	pkt *radius.Packet,
	addr string,
	totalTimeout time.Duration,
	maxAttempts int,
	requireMsgAuth bool,
) (*radius.Packet, error) {
	if totalTimeout <= 0 {
		totalTimeout = 5 * time.Second
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}

	rawReq, err := pkt.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode radius packet: %w", err)
	}
	// Extract the actual wire Request Authenticator (for Disconnect/CoA/Acct, Encode computes MD5 into rawReq[4:20])
	var wireReqAuth [16]byte
	copy(wireReqAuth[:], rawReq[4:20])

	reqCtx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(reqCtx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial udp %s: %w", addr, err)
	}
	defer conn.Close()

	perAttempt := totalTimeout / time.Duration(maxAttempts)
	if perAttempt < 500*time.Millisecond {
		perAttempt = totalTimeout
	}

	buf := make([]byte, radius.MaxPacketLength)
	var lastErr error

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if reqCtx.Err() != nil {
			return nil, reqCtx.Err()
		}
		if _, err := conn.Write(rawReq); err != nil {
			lastErr = err
			continue
		}

		attemptDeadline := time.Now().Add(perAttempt)
		if dl, ok := reqCtx.Deadline(); ok && dl.Before(attemptDeadline) {
			attemptDeadline = dl
		}
		_ = conn.SetReadDeadline(attemptDeadline)

		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					lastErr = fmt.Errorf("radius timeout waiting for response from %s", addr)
					break
				}
				return nil, fmt.Errorf("read udp %s: %w", addr, err)
			}
			if n < 20 {
				continue
			}
			rawResp := buf[:n]
			// Ignore stray packets with mismatched Identifier
			if rawResp[1] != pkt.Identifier {
				continue
			}

			// 1. Verify MD5 Response Authenticator (RFC 2865 / 2866 / 5176)
			if !radius.IsAuthenticResponse(rawResp, rawReq, pkt.Secret) {
				return nil, errors.New("radius response failed Response-Authenticator verification")
			}

			// 2. Verify RFC 3579 Message-Authenticator (Blast-RADIUS CVE-2024-3596 mitigation)
			present, valid := VerifyMessageAuthenticator(rawResp, wireReqAuth, pkt.Secret)
			if present && !valid {
				return nil, errors.New("radius response failed Message-Authenticator verification")
			}
			if requireMsgAuth && !present {
				return nil, errors.New("radius response missing required Message-Authenticator")
			}

			resp, err := radius.Parse(rawResp, pkt.Secret)
			if err != nil {
				return nil, fmt.Errorf("parse verified radius response: %w", err)
			}
			return resp, nil
		}
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no valid radius response from %s", addr)
}

type AuthRequest struct {
	Username         string
	Password         string
	CallingStationID string
	State            []byte // Optional exact opaque RFC 2865 State (Attr 24) for Access-Challenge continuation
}

type AuthResponse struct {
	Accepted            bool     `json:"accepted"`
	Challenged          bool     `json:"challenged,omitempty"`
	Rejected            bool     `json:"rejected,omitempty"`
	Code                string   `json:"code"`
	ReplyMessage        string   `json:"reply_message,omitempty"`
	State               []byte   `json:"-"` // Exact opaque RFC 2865 State bytes from Access-Challenge
	EchoPrompt          bool     `json:"echo_prompt,omitempty"`
	Class               []byte   `json:"-"`
	ClassHex            string   `json:"class_hex,omitempty"`
	FramedIPAddress     string   `json:"framed_ip_address,omitempty"`
	FramedRoutes        []string `json:"framed_routes,omitempty"`
	SessionTimeout      int      `json:"session_timeout,omitempty"`
	IdleTimeout         int      `json:"idle_timeout,omitempty"`
	AcctInterimInterval int      `json:"acct_interim_interval,omitempty"`
	FilterID            string   `json:"filter_id,omitempty"`
}

// Authenticate sends an RFC 2865 Access-Request (with RFC 3579 Message-Authenticator) to the external RADIUS server.
// Bounded by AuthTimeoutSeconds (default 65s for 60s phone_wait decision) and AuthRetries (default 1 to prevent duplicate push prompts).
// Strictly verifies Response-Authenticator and Message-Authenticator on all responses.
func (c *Client) Authenticate(ctx context.Context, req AuthRequest) (*AuthResponse, error) {
	if strings.TrimSpace(c.cfg.Authentication.Server) == "" {
		return nil, errors.New("RADIUS authentication server address is empty")
	}
	if strings.TrimSpace(c.cfg.Authentication.Secret) == "" {
		return nil, errors.New("RADIUS authentication secret is empty")
	}

	pkt := radius.New(radius.CodeAccessRequest, []byte(c.cfg.Authentication.Secret))
	if err := rfc2865.UserName_SetString(pkt, req.Username); err != nil {
		return nil, fmt.Errorf("invalid RADIUS User-Name: %w", err)
	}
	if err := rfc2865.UserPassword_SetString(pkt, req.Password); err != nil {
		return nil, fmt.Errorf("invalid RADIUS User-Password (max 128 bytes): %w", err)
	}

	c.addNASAttributes(pkt)
	_ = rfc2865.FramedProtocol_Set(pkt, rfc2865.FramedProtocol_Value_PPP)
	if req.CallingStationID != "" {
		_ = rfc2865.CallingStationID_SetString(pkt, req.CallingStationID)
	}
	if len(req.State) > 0 {
		// Preserve exact opaque State bytes without mutation (RFC 2865 Section 5.24)
		_ = rfc2865.State_Set(pkt, req.State)
	}
	if err := SetMessageAuthenticator(pkt); err != nil {
		return nil, fmt.Errorf("sign Message-Authenticator: %w", err)
	}

	timeoutSec := c.cfg.AuthTimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = c.cfg.TimeoutSeconds
	}
	if timeoutSec <= 0 {
		timeoutSec = 65
	}
	attempts := c.cfg.AuthRetries
	if attempts <= 0 {
		attempts = 1 // Never spam repeated push approval prompts
	}

	resp, err := exchangeVerified(
		ctx,
		pkt,
		c.cfg.Authentication.Server,
		time.Duration(timeoutSec)*time.Second,
		attempts,
		c.cfg.RequireMessageAuthenticator,
	)
	if err != nil {
		return nil, fmt.Errorf("radius auth exchange (%s): %w", c.cfg.Authentication.Server, err)
	}

	out := &AuthResponse{
		Accepted:     resp.Code == radius.CodeAccessAccept,
		Challenged:   resp.Code == radius.CodeAccessChallenge,
		Rejected:     resp.Code == radius.CodeAccessReject,
		Code:         resp.Code.String(),
		ReplyMessage: rfc2865.ReplyMessage_GetString(resp),
		FilterID:     rfc2865.FilterID_GetString(resp),
	}

	if st := rfc2865.State_Get(resp); len(st) > 0 {
		out.State = append([]byte(nil), st...)
	}
	if pr, err := rfc2869.Prompt_Lookup(resp); err == nil {
		out.EchoPrompt = pr == rfc2869.Prompt_Value_Echo
	}
	if cls := rfc2865.Class_Get(resp); len(cls) > 0 {
		out.Class = append([]byte(nil), cls...)
		out.ClassHex = "0x" + hex.EncodeToString(cls)
	}
	if ip := rfc2865.FramedIPAddress_Get(resp); ip != nil && !ip.IsUnspecified() {
		out.FramedIPAddress = ip.String()
	}
	if st, err := rfc2865.SessionTimeout_Lookup(resp); err == nil {
		out.SessionTimeout = int(st)
	}
	if it, err := rfc2865.IdleTimeout_Lookup(resp); err == nil {
		out.IdleTimeout = int(it)
	}
	if ai, err := rfc2869.AcctInterimInterval_Lookup(resp); err == nil {
		out.AcctInterimInterval = int(ai)
	}
	if routes, err := rfc2865.FramedRoute_Gets(resp); err == nil {
		for _, r := range routes {
			if s := strings.TrimSpace(string(r)); s != "" {
				out.FramedRoutes = append(out.FramedRoutes, s)
			}
		}
	}

	return out, nil
}

type AcctStatus string

const (
	AcctStatusStart         AcctStatus = "start"
	AcctStatusInterimUpdate AcctStatus = "interim"
	AcctStatusStop          AcctStatus = "stop"
	AcctStatusOn            AcctStatus = "on"
	AcctStatusOff           AcctStatus = "off"
)

type AcctRequest struct {
	Status           AcctStatus
	SessionID        string
	Username         string
	FramedIPAddress  string
	CallingStationID string
	ClassHex         string
	SessionTime      int64
	InputOctets      int64
	OutputOctets     int64
	TerminateCause   string
}

// SendAccounting sends an RFC 2866 / RFC 2869 Accounting-Request (Start, Interim-Update, Stop, On, Off).
func (c *Client) SendAccounting(ctx context.Context, req AcctRequest) error {
	if c.cfg.AuthenticationOnly {
		return nil
	}
	if strings.TrimSpace(c.cfg.Accounting.Server) == "" {
		return errors.New("RADIUS accounting server address is empty")
	}
	if strings.TrimSpace(c.cfg.Accounting.Secret) == "" {
		return errors.New("RADIUS accounting secret is empty")
	}

	pkt := radius.New(radius.CodeAccountingRequest, []byte(c.cfg.Accounting.Secret))

	var statusVal rfc2866.AcctStatusType
	switch req.Status {
	case AcctStatusStart:
		statusVal = rfc2866.AcctStatusType_Value_Start
	case AcctStatusInterimUpdate:
		statusVal = rfc2866.AcctStatusType_Value_InterimUpdate
	case AcctStatusStop:
		statusVal = rfc2866.AcctStatusType_Value_Stop
	case AcctStatusOn:
		statusVal = rfc2866.AcctStatusType_Value_AccountingOn
	case AcctStatusOff:
		statusVal = rfc2866.AcctStatusType_Value_AccountingOff
	default:
		return fmt.Errorf("unknown accounting status %q", req.Status)
	}

	_ = rfc2866.AcctStatusType_Set(pkt, statusVal)
	if req.SessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(pkt, req.SessionID)
	}
	if req.Username != "" {
		_ = rfc2865.UserName_SetString(pkt, req.Username)
	}

	c.addNASAttributes(pkt)
	_ = rfc2865.FramedProtocol_Set(pkt, rfc2865.FramedProtocol_Value_PPP)

	if req.CallingStationID != "" {
		_ = rfc2865.CallingStationID_SetString(pkt, req.CallingStationID)
	}
	if ip := net.ParseIP(req.FramedIPAddress); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			_ = rfc2865.FramedIPAddress_Set(pkt, ip4)
		}
	}
	if req.ClassHex != "" {
		if clsBytes, err := decodeClassHex(req.ClassHex); err == nil && len(clsBytes) > 0 {
			_ = rfc2865.Class_Set(pkt, clsBytes)
		}
	}

	_ = rfc2869.EventTimestamp_Set(pkt, time.Now().UTC())
	_ = rfc2866.AcctDelayTime_Set(pkt, 0)

	if req.Status == AcctStatusInterimUpdate || req.Status == AcctStatusStop {
		if req.SessionTime >= 0 {
			_ = rfc2866.AcctSessionTime_Set(pkt, rfc2866.AcctSessionTime(req.SessionTime))
		}
		if req.InputOctets >= 0 {
			inU64 := uint64(req.InputOctets)
			_ = rfc2866.AcctInputOctets_Set(pkt, rfc2866.AcctInputOctets(inU64&0xFFFFFFFF))
			if gw := uint32(inU64 >> 32); gw > 0 {
				_ = rfc2869.AcctInputGigawords_Set(pkt, rfc2869.AcctInputGigawords(gw))
			}
		}
		if req.OutputOctets >= 0 {
			outU64 := uint64(req.OutputOctets)
			_ = rfc2866.AcctOutputOctets_Set(pkt, rfc2866.AcctOutputOctets(outU64&0xFFFFFFFF))
			if gw := uint32(outU64 >> 32); gw > 0 {
				_ = rfc2869.AcctOutputGigawords_Set(pkt, rfc2869.AcctOutputGigawords(gw))
			}
		}
	}

	if req.Status == AcctStatusStop {
		_ = rfc2866.AcctTerminateCause_Set(pkt, ParseTerminateCause(req.TerminateCause))
	}

	timeout := time.Duration(c.cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	retries := c.cfg.Retries
	if retries <= 0 {
		retries = 3
	}

	resp, err := exchangeVerified(ctx, pkt, c.cfg.Accounting.Server, timeout, retries, false)
	if err != nil {
		return fmt.Errorf("radius acct exchange (%s): %w", c.cfg.Accounting.Server, err)
	}
	if resp.Code != radius.CodeAccountingResponse {
		return fmt.Errorf("unexpected radius accounting response code: %s", resp.Code.String())
	}
	return nil
}

func (c *Client) addNASAttributes(pkt *radius.Packet) {
	if c.server.Identifier != "" {
		_ = rfc2865.NASIdentifier_SetString(pkt, c.server.Identifier)
	}
	if ip := net.ParseIP(c.server.IpAddress); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			_ = rfc2865.NASIPAddress_Set(pkt, ip4)
		}
	}
	if pt, err := strconv.Atoi(strings.TrimSpace(c.server.PortType)); err == nil && pt >= 0 {
		_ = rfc2865.NASPortType_Set(pkt, rfc2865.NASPortType(pt))
	} else {
		_ = rfc2865.NASPortType_Set(pkt, rfc2865.NASPortType_Value_Virtual)
	}
	if st, err := strconv.Atoi(strings.TrimSpace(c.server.ServiceType)); err == nil && st > 0 {
		_ = rfc2865.ServiceType_Set(pkt, rfc2865.ServiceType(st))
	} else {
		_ = rfc2865.ServiceType_Set(pkt, rfc2865.ServiceType_Value_FramedUser)
	}
}

func decodeClassHex(s string) ([]byte, error) {
	cleaned := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if b, err := hex.DecodeString(cleaned); err == nil {
		return b, nil
	}
	return []byte(s), nil
}

// --- RFC 5176 Disconnect-Request & CoA-Request Client ---

type DisconnectRequest struct {
	AcctSessionID   string
	Username        string
	FramedIPAddress string
	NASIPAddress    string
	NASIdentifier   string
	EventTimestamp  time.Time // Optional override for testing freshness; defaults to time.Now().UTC()
}

type DisconnectTarget struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host:port, e.g. 127.0.0.1:3799
	Secret  string `json:"-"`
}

type DisconnectResponse struct {
	Target         string `json:"target"`
	TargetName     string `json:"target_name,omitempty"`
	Code           string `json:"code"`
	Accepted       bool   `json:"accepted"`
	ErrorCause     uint32 `json:"error_cause,omitempty"`
	ErrorCauseText string `json:"error_cause_text,omitempty"`
	ReplyMessage   string `json:"reply_message,omitempty"`
	Error          string `json:"error,omitempty"`
}

// SendDisconnect sends an RFC 5176 Disconnect-Request (Code 40) with Event-Timestamp and Message-Authenticator.
func SendDisconnect(ctx context.Context, targetAddr, secret string, req DisconnectRequest, timeout time.Duration) (*DisconnectResponse, error) {
	if strings.TrimSpace(targetAddr) == "" {
		return nil, errors.New("disconnect target address is required")
	}
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("disconnect shared secret is required")
	}
	if req.AcctSessionID == "" && req.Username == "" && req.FramedIPAddress == "" {
		return nil, errors.New("at least one of Acct-Session-Id, User-Name, or Framed-IP-Address is required")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	pkt := radius.New(radius.CodeDisconnectRequest, []byte(secret))
	if req.AcctSessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(pkt, req.AcctSessionID)
	}
	if req.Username != "" {
		_ = rfc2865.UserName_SetString(pkt, req.Username)
	}
	if ip := net.ParseIP(req.FramedIPAddress); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			_ = rfc2865.FramedIPAddress_Set(pkt, ip4)
		}
	}
	if ip := net.ParseIP(req.NASIPAddress); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			_ = rfc2865.NASIPAddress_Set(pkt, ip4)
		}
	}
	if req.NASIdentifier != "" {
		_ = rfc2865.NASIdentifier_SetString(pkt, req.NASIdentifier)
	}
	ts := req.EventTimestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_ = rfc2869.EventTimestamp_Set(pkt, ts)
	if err := SetMessageAuthenticator(pkt); err != nil {
		return nil, err
	}

	resp, err := exchangeVerified(ctx, pkt, targetAddr, timeout, 1, false)
	if err != nil {
		return nil, fmt.Errorf("rfc5176 disconnect exchange (%s): %w", targetAddr, err)
	}

	out := &DisconnectResponse{
		Target:       targetAddr,
		Code:         resp.Code.String(),
		Accepted:     resp.Code == radius.CodeDisconnectACK,
		ReplyMessage: rfc2865.ReplyMessage_GetString(resp),
	}
	if ec, err := rfc3576.ErrorCause_Lookup(resp); err == nil {
		out.ErrorCause = uint32(ec)
		out.ErrorCauseText = ec.String()
	}
	return out, nil
}

// FanoutDisconnect sends RFC 5176 Disconnect-Request packets concurrently across multiple NAS targets.
func FanoutDisconnect(ctx context.Context, targets []DisconnectTarget, req DisconnectRequest, timeout time.Duration) []DisconnectResponse {
	results := make([]DisconnectResponse, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, target DisconnectTarget) {
			defer wg.Done()
			resp, err := SendDisconnect(ctx, target.Address, target.Secret, req, timeout)
			if err != nil {
				results[idx] = DisconnectResponse{
					Target:     target.Address,
					TargetName: target.Name,
					Code:       "Error",
					Accepted:   false,
					Error:      err.Error(),
				}
				return
			}
			resp.TargetName = target.Name
			results[idx] = *resp
		}(i, t)
	}
	wg.Wait()
	return results
}

type CoARequest struct {
	AcctSessionID       string
	Username            string
	FramedIPAddress     string
	SessionTimeout      int
	IdleTimeout         int
	AcctInterimInterval int
	FilterID            string
}

// SendCoA sends an RFC 5176 CoA-Request (Code 43) to a NAS DAS endpoint.
func SendCoA(ctx context.Context, targetAddr, secret string, req CoARequest, timeout time.Duration) (*DisconnectResponse, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	pkt := radius.New(radius.CodeCoARequest, []byte(secret))
	if req.AcctSessionID != "" {
		_ = rfc2866.AcctSessionID_SetString(pkt, req.AcctSessionID)
	}
	if req.Username != "" {
		_ = rfc2865.UserName_SetString(pkt, req.Username)
	}
	if ip := net.ParseIP(req.FramedIPAddress); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			_ = rfc2865.FramedIPAddress_Set(pkt, ip4)
		}
	}
	if req.SessionTimeout > 0 {
		_ = rfc2865.SessionTimeout_Set(pkt, rfc2865.SessionTimeout(req.SessionTimeout))
	}
	if req.IdleTimeout > 0 {
		_ = rfc2865.IdleTimeout_Set(pkt, rfc2865.IdleTimeout(req.IdleTimeout))
	}
	if req.AcctInterimInterval > 0 {
		_ = rfc2869.AcctInterimInterval_Set(pkt, rfc2869.AcctInterimInterval(req.AcctInterimInterval))
	}
	if req.FilterID != "" {
		_ = rfc2865.FilterID_SetString(pkt, req.FilterID)
	}
	_ = rfc2869.EventTimestamp_Set(pkt, time.Now().UTC())
	if err := SetMessageAuthenticator(pkt); err != nil {
		return nil, err
	}

	resp, err := exchangeVerified(ctx, pkt, targetAddr, timeout, 1, false)
	if err != nil {
		return nil, fmt.Errorf("rfc5176 coa exchange (%s): %w", targetAddr, err)
	}

	out := &DisconnectResponse{
		Target:       targetAddr,
		Code:         resp.Code.String(),
		Accepted:     resp.Code == radius.CodeCoAACK,
		ReplyMessage: rfc2865.ReplyMessage_GetString(resp),
	}
	if ec, err := rfc3576.ErrorCause_Lookup(resp); err == nil {
		out.ErrorCause = uint32(ec)
		out.ErrorCauseText = ec.String()
	}
	return out, nil
}

package radiusclient

import (
	"bytes"
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
	"layeh.com/radius/rfc3576"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/store"
)

type liveMockKiller struct {
	mu          sync.Mutex
	tunnels     map[string]openvpn.ClientInfo // keyed by ClientID
	failKill    bool
	leaveAlive  bool
	kickedUsers []string
}

func (m *liveMockKiller) DisconnectClient(_ context.Context, clientID, username, realAddr, framedIP string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failKill {
		return 0, context.DeadlineExceeded
	}
	killed := 0
	for cid, cl := range m.tunnels {
		if clientID != "" && cid != clientID {
			continue
		}
		if realAddr != "" && cl.RealAddress != realAddr {
			continue
		}
		if framedIP != "" && cl.VirtualAddress != framedIP {
			continue
		}
		if username != "" && cl.Username != username {
			continue
		}
		m.kickedUsers = append(m.kickedUsers, cl.Username)
		killed++
		if !m.leaveAlive {
			delete(m.tunnels, cid)
		}
	}
	return killed, nil
}

func (m *liveMockKiller) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]openvpn.ClientInfo, 0, len(m.tunnels))
	for _, cl := range m.tunnels {
		out = append(out, cl)
	}
	return out, nil
}

func TestRadiusClientBlastRadiusPhoneWaitChallengeStateAndRFC5176(t *testing.T) {
	secret := "testing123"
	opaqueState := []byte{0x00, 0xfe, 0x01, 0xff, 0x7a, 0x00, 0x42, 0x10}

	// 1. Mock external RADIUS server (simulating push MFA phone_wait, code Access-Challenge, Blast-RADIUS tamper test, Accounting)
	extConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer extConn.Close()

	var authAttempts atomic.Int32
	var acctMu sync.Mutex
	var acctEvents []rfc2866.AcctStatusType
	var lastStopGigawords uint32

	extServer := &radius.PacketServer{
		SecretSource: radius.StaticSecretSource([]byte(secret)),
		Handler: radius.HandlerFunc(func(w radius.ResponseWriter, r *radius.Request) {
			switch r.Code {
			case radius.CodeAccessRequest:
				authAttempts.Add(1)
				raw, _ := r.Packet.MarshalBinary()
				present, valid := VerifyMessageAuthenticator(raw, r.Authenticator, r.Secret)
				if !present || !valid {
					t.Errorf("Access-Request missing/invalid Message-Authenticator")
				}
				// Verify Message-Authenticator is placed FIRST (Blast-RADIUS hardening)
				if len(r.Attributes) == 0 || r.Attributes[0].Type != rfc2869.MessageAuthenticator_Type {
					t.Errorf("expected Message-Authenticator as first attribute")
				}

				user := rfc2865.UserName_GetString(r.Packet)
				pass := rfc2865.UserPassword_GetString(r.Packet)
				state := rfc2865.State_Get(r.Packet)

				switch user {
				case "alice-push":
					// Simulate phone_wait push approval latency (150ms)
					time.Sleep(150 * time.Millisecond)
					if pass == "p@ss'with,chars" {
						resp := r.Response(radius.CodeAccessAccept)
						_ = rfc2865.Class_Set(resp, []byte{0xde, 0xad, 0xbe, 0xef})
						_ = rfc2865.FramedIPAddress_Set(resp, net.ParseIP("10.8.0.50"))
						_ = rfc2865.SessionTimeout_Set(resp, 3600)
						_ = SetMessageAuthenticator(resp)
						_ = w.Write(resp)
						return
					}
				case "alice-no-msgauth":
					// Missing Message-Authenticator on Access-Accept MUST be rejected!
					resp := r.Response(radius.CodeAccessAccept)
					_ = w.Write(resp)
					return
				case "alice-code":
					if len(state) == 0 && pass == "primary-pass" {
						resp := r.Response(radius.CodeAccessChallenge)
						_ = rfc2865.State_Set(resp, opaqueState)
						_ = rfc2865.ReplyMessage_SetString(resp, "Enter 6-digit code:")
						_ = rfc2869.Prompt_Set(resp, rfc2869.Prompt_Value_NoEcho)
						_ = SetMessageAuthenticator(resp)
						_ = w.Write(resp)
						return
					}
					// Step 2: must receive exact opaque binary State AND ONLY the OTP code (never primary-pass+code!)
					if bytes.Equal(state, opaqueState) && pass == "654321" {
						resp := r.Response(radius.CodeAccessAccept)
						_ = rfc2865.FramedIPAddress_Set(resp, net.ParseIP("10.8.0.60"))
						_ = SetMessageAuthenticator(resp)
						_ = w.Write(resp)
						return
					}
				}
				resp := r.Response(radius.CodeAccessReject)
				_ = rfc2865.ReplyMessage_SetString(resp, "Denied")
				_ = SetMessageAuthenticator(resp)
				_ = w.Write(resp)

			case radius.CodeAccountingRequest:
				st := rfc2866.AcctStatusType_Get(r.Packet)
				gw := uint32(rfc2869.AcctInputGigawords_Get(r.Packet))
				acctMu.Lock()
				acctEvents = append(acctEvents, st)
				if st == rfc2866.AcctStatusType_Value_Stop {
					lastStopGigawords = gw
				}
				acctMu.Unlock()
				_ = w.Write(r.Response(radius.CodeAccountingResponse))
			}
		}),
	}
	go extServer.Serve(extConn)
	defer extServer.Shutdown(context.Background())

	radCfg := config.RadiusConfig{
		Enabled:                     true,
		MFAMode:                     "phone_wait",
		AuthTimeoutSeconds:          5,
		AuthRetries:                 1,
		TimeoutSeconds:              3,
		Retries:                     2,
		RequireMessageAuthenticator: true,
		Authentication:              config.RadiusEndpoint{Server: extConn.LocalAddr().String(), Secret: secret},
		Accounting:                  config.RadiusEndpoint{Server: extConn.LocalAddr().String(), Secret: secret},
	}
	srvInfo := config.ServerInfoConfig{Identifier: "OpenVPN-Test", IpAddress: "10.10.10.123", PortType: "5", ServiceType: "2"}
	client := NewClient(radCfg, srvInfo)

	// 2a. Verified phone_wait Access-Accept with single attempt (no repeated push prompts!)
	authAttempts.Store(0)
	authResp, err := client.Authenticate(context.Background(), AuthRequest{
		Username:         "alice-push",
		Password:         "p@ss'with,chars",
		CallingStationID: "203.0.113.10",
	})
	if err != nil || !authResp.Accepted || authResp.FramedIPAddress != "10.8.0.50" || authResp.SessionTimeout != 3600 {
		t.Fatalf("verified phone_wait auth failed: resp=%+v err=%v", authResp, err)
	}
	if authAttempts.Load() != 1 {
		t.Fatalf("expected exactly 1 Access-Request (no duplicate push), got %d", authAttempts.Load())
	}

	// 2b. Missing Message-Authenticator on Access-Accept MUST be rejected (Blast-RADIUS defense!)
	if _, err := client.Authenticate(context.Background(), AuthRequest{Username: "alice-no-msgauth", Password: "pw"}); err == nil {
		t.Fatalf("expected Access-Accept without Message-Authenticator to be rejected")
	}

	// 2c. Separate code mode: Access-Challenge preserves exact binary opaque State bit-for-bit
	chalResp, err := client.Authenticate(context.Background(), AuthRequest{Username: "alice-code", Password: "primary-pass"})
	if err != nil || !chalResp.Challenged || !bytes.Equal(chalResp.State, opaqueState) || chalResp.EchoPrompt {
		t.Fatalf("expected Access-Challenge with exact opaque State, got %+v err=%v", chalResp, err)
	}
	step2Resp, err := client.Authenticate(context.Background(), AuthRequest{
		Username: "alice-code",
		Password: "654321",
		State:    chalResp.State,
	})
	if err != nil || !step2Resp.Accepted || step2Resp.FramedIPAddress != "10.8.0.60" {
		t.Fatalf("expected Access-Accept on code mode step 2, got %+v err=%v", step2Resp, err)
	}

	// 3. Accounting Start & Stop with 64-bit gigawords
	if err := client.SendAccounting(context.Background(), AcctRequest{
		Status: AcctStatusStart, SessionID: "sess-001", Username: "alice", FramedIPAddress: "10.8.0.50", CallingStationID: "203.0.113.10", ClassHex: authResp.ClassHex,
	}); err != nil {
		t.Fatalf("Accounting-Start failed: %v", err)
	}
	if err := client.SendAccounting(context.Background(), AcctRequest{
		Status: AcctStatusStop, SessionID: "sess-001", Username: "alice", FramedIPAddress: "10.8.0.50", InputOctets: (2 << 32) + 512, OutputOctets: 1024, SessionTime: 120, TerminateCause: "User-Request",
	}); err != nil {
		t.Fatalf("Accounting-Stop failed: %v", err)
	}
	acctMu.Lock()
	if len(acctEvents) != 2 || lastStopGigawords != 2 {
		t.Fatalf("unexpected accounting events=%v gigawords=%d", acctEvents, lastStopGigawords)
	}
	acctMu.Unlock()

	// 4. RFC 5176 DAS strict verification:
	//    - explicit allowlist (empty fails closed!)
	//    - Event-Timestamp freshness & replay protection
	//    - unsupported CoA -> CoA-NAK (405)
	//    - confirmed closure ONLY (NAK if kill fails or tunnel stays alive)
	//    - other user (bob) STAYS CONNECTED!
	st := store.NewMemoryStore()
	_, _ = st.StartSession(context.Background(), &store.Session{
		AcctSessionID: "sess-alice-1", ClientID: "203.0.113.10:54321", OpenVPNCID: "10",
		Username: "alice", FramedIP: "10.8.0.50", CallingStationID: "203.0.113.10",
	})
	_, _ = st.StartSession(context.Background(), &store.Session{
		AcctSessionID: "sess-bob-1", ClientID: "203.0.113.11:54322", OpenVPNCID: "11",
		Username: "bob", FramedIP: "10.8.0.51", CallingStationID: "203.0.113.11",
	})

	killer := &liveMockKiller{
		tunnels: map[string]openvpn.ClientInfo{
			"10": {ClientID: "10", Username: "alice", CommonName: "alice", RealAddress: "203.0.113.10:54321", VirtualAddress: "10.8.0.50"},
			"11": {ClientID: "11", Username: "bob", CommonName: "bob", RealAddress: "203.0.113.11:54322", VirtualAddress: "10.8.0.51"},
		},
	}
	dasConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dasConn.Close()

	// 4a. Empty AllowedClients MUST fail closed (timeout/discard)
	das := NewDASServer(
		config.RadiusDASConfig{Enabled: true, Secret: secret, AllowedClients: nil, ReplayWindowSeconds: 300, RequireMessageAuthenticator: true},
		srvInfo, st, killer, client,
	)
	go das.Serve(dasConn)
	defer das.Shutdown(context.Background())
	dasAddr := dasConn.LocalAddr().String()

	if _, err := SendDisconnect(context.Background(), dasAddr, secret, DisconnectRequest{AcctSessionID: "sess-alice-1"}, 400*time.Millisecond); err == nil {
		t.Fatalf("expected empty AllowedClients to fail closed and reject packet")
	}

	// Enable explicit allowlist 127.0.0.1
	das.UpdateConfig(config.RadiusDASConfig{
		Enabled: true, Secret: secret, AllowedClients: []string{"127.0.0.1"}, ReplayWindowSeconds: 300, RequireMessageAuthenticator: true,
	}, srvInfo, killer, client)

	// 4b. Stale Event-Timestamp (>300s old) -> Disconnect-NAK (404)
	staleResp, err := SendDisconnect(context.Background(), dasAddr, secret, DisconnectRequest{
		AcctSessionID:  "sess-alice-1",
		EventTimestamp: time.Now().Add(-15 * time.Minute),
	}, 2*time.Second)
	if err != nil || staleResp.Accepted || staleResp.ErrorCause != uint32(rfc3576.ErrorCause_Value_InvalidRequest) {
		t.Fatalf("expected 404 Invalid-Request for stale Event-Timestamp, got %+v err=%v", staleResp, err)
	}

	// 4c. Unsupported CoA-Request -> CoA-NAK (405 Unsupported-Service)
	coaResp, err := SendCoA(context.Background(), dasAddr, secret, CoARequest{
		AcctSessionID: "sess-alice-1", Username: "alice", SessionTimeout: 120,
	}, 2*time.Second)
	if err != nil || coaResp.Accepted || coaResp.Code != "CoA-NAK" || coaResp.ErrorCause != uint32(rfc3576.ErrorCause_Value_UnsupportedService) {
		t.Fatalf("expected CoA-NAK (405 Unsupported-Service), got %+v err=%v", coaResp, err)
	}

	// 4d. If live tunnel fails to close -> MUST return Disconnect-NAK (504), NEVER fake ACK!
	killer.mu.Lock()
	killer.leaveAlive = true
	killer.mu.Unlock()
	unclosedResp, err := SendDisconnect(context.Background(), dasAddr, secret, DisconnectRequest{
		AcctSessionID: "sess-alice-1", Username: "alice", FramedIPAddress: "10.8.0.50",
	}, 2*time.Second)
	if err != nil || unclosedResp.Accepted || unclosedResp.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotRemovable) {
		t.Fatalf("expected 504 Session-Context-Not-Removable when tunnel stays alive, got %+v err=%v", unclosedResp, err)
	}
	// Session must remain active in DB since closure was NOT confirmed
	stillActive, _ := st.GetSessionByAcctID(context.Background(), "sess-alice-1")
	if stillActive.Status != store.SessionStatusActive {
		t.Fatalf("expected unclosed session to remain active, got %s", stillActive.Status)
	}

	// 4e. Confirmed closure of alice -> Disconnect-ACK, AND bob STAYS CONNECTED!
	killer.mu.Lock()
	killer.leaveAlive = false
	killer.mu.Unlock()

	// Send raw Disconnect-Request packet AND replay the exact same wire bytes to verify replay rejection!
	pkt := radius.New(radius.CodeDisconnectRequest, []byte(secret))
	_ = rfc2866.AcctSessionID_SetString(pkt, "sess-alice-1")
	_ = rfc2865.UserName_SetString(pkt, "alice")
	_ = rfc2865.FramedIPAddress_Set(pkt, net.ParseIP("10.8.0.50"))
	_ = rfc2869.EventTimestamp_Set(pkt, time.Now().UTC())
	_ = SetMessageAuthenticator(pkt)

	ackPkt, err := exchangeVerified(context.Background(), pkt, dasAddr, 2*time.Second, 1, true)
	if err != nil || ackPkt.Code != radius.CodeDisconnectACK {
		t.Fatalf("expected Disconnect-ACK with valid Message-Authenticator, got %v err=%v", ackPkt, err)
	}

	// Verify exact replay of same packet is rejected with Disconnect-NAK (404)!
	replayPkt, err := exchangeVerified(context.Background(), pkt, dasAddr, 2*time.Second, 1, true)
	if err != nil || replayPkt.Code != radius.CodeDisconnectNAK || rfc3576.ErrorCause_Get(replayPkt) != rfc3576.ErrorCause_Value_InvalidRequest {
		t.Fatalf("expected Disconnect-NAK (404) on replayed packet, got %v err=%v", replayPkt, err)
	}

	// Verify alice is stopped AND bob is STILL CONNECTED both on live OpenVPN tunnel and in PostgreSQL/store!
	aliceSess, _ := st.GetSessionByAcctID(context.Background(), "sess-alice-1")
	bobSess, _ := st.GetSessionByAcctID(context.Background(), "sess-bob-1")
	liveClients, _ := killer.ListClients(context.Background())
	if aliceSess.Status != store.SessionStatusStopped || aliceSess.TerminateCause != "Admin-Reset" {
		t.Fatalf("expected alice stopped (Admin-Reset), got %+v", aliceSess)
	}
	if bobSess.Status != store.SessionStatusActive || len(liveClients) != 1 || liveClients[0].Username != "bob" {
		t.Fatalf("expected bob to STAY CONNECTED, got bobSess=%+v liveClients=%+v", bobSess, liveClients)
	}

	// 4f. Unknown Acct-Session-Id -> Disconnect-NAK (503 Session-Context-Not-Found)
	unknownResp, err := SendDisconnect(context.Background(), dasAddr, secret, DisconnectRequest{
		AcctSessionID: "sess-does-not-exist", Username: "bob",
	}, 2*time.Second)
	if err != nil || unknownResp.Accepted || unknownResp.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotFound) {
		t.Fatalf("expected 503 Session-Context-Not-Found for unknown Acct-Session-Id, got %+v err=%v", unknownResp, err)
	}
	// Bob MUST still be connected even though his username was sent with an unknown Acct-Session-Id!
	liveClientsAfter, _ := killer.ListClients(context.Background())
	if len(liveClientsAfter) != 1 || liveClientsAfter[0].Username != "bob" {
		t.Fatalf("unknown Acct-Session-Id must NEVER disconnect bob: live=%+v", liveClientsAfter)
	}
}

type flakyClosureKiller struct {
	mu         sync.Mutex
	tunnels    map[string]openvpn.ClientInfo
	listErr    error
	leaveAlive bool
	forceZero  bool
}

func (f *flakyClosureKiller) DisconnectClient(_ context.Context, cid, username, realAddr, framedIP string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.forceZero {
		return 0, nil
	}
	killed := 0
	for id, cl := range f.tunnels {
		if cid != "" && id != cid {
			continue
		}
		if realAddr != "" && cl.RealAddress != realAddr {
			continue
		}
		if framedIP != "" && cl.VirtualAddress != framedIP {
			continue
		}
		if username != "" && cl.Username != username && cl.CommonName != username {
			continue
		}
		killed++
		if !f.leaveAlive {
			delete(f.tunnels, id)
		}
	}
	return killed, nil
}

func (f *flakyClosureKiller) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]openvpn.ClientInfo, 0, len(f.tunnels))
	for _, cl := range f.tunnels {
		out = append(out, cl)
	}
	return out, nil
}

func TestRFC5176DASRequiresPositiveClosureEvidence(t *testing.T) {
	ctx := context.Background()
	const secret = "qa6-das-secret"

	var acctMu sync.Mutex
	var stopCount int
	acctSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer acctSrv.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := acctSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := radius.Parse(buf[:n], []byte(secret))
			if err != nil {
				continue
			}
			if rfc2866.AcctStatusType_Get(req) == rfc2866.AcctStatusType_Value_Stop {
				acctMu.Lock()
				stopCount++
				acctMu.Unlock()
			}
			resp := req.Response(radius.CodeAccountingResponse)
			raw, _ := resp.Encode()
			_, _ = acctSrv.WriteTo(raw, addr)
		}
	}()

	srvInfo := config.ServerInfoConfig{Identifier: "ovpn-qa6", IpAddress: "127.0.0.1"}
	radClient := NewClient(config.RadiusConfig{
		Enabled:        true,
		TimeoutSeconds: 2,
		Retries:        1,
		Accounting: config.RadiusEndpoint{
			Server: acctSrv.LocalAddr().String(), Secret: secret,
		},
	}, srvInfo)

	st := store.NewMemoryStore()
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-target", OpenVPNCID: "20", ClientID: "198.51.100.20:40001",
		Username: "alice", FramedIP: "10.8.0.20",
	})
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-peer", OpenVPNCID: "21", ClientID: "198.51.100.21:40002",
		Username: "carol", FramedIP: "10.8.0.21",
	})

	killer := &flakyClosureKiller{
		tunnels: map[string]openvpn.ClientInfo{
			"20": {ClientID: "20", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.20:40001", VirtualAddress: "10.8.0.20"},
			"21": {ClientID: "21", Username: "carol", CommonName: "carol", RealAddress: "198.51.100.21:40002", VirtualAddress: "10.8.0.21"},
		},
	}

	dasConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dasConn.Close()
	das := NewDASServer(
		config.RadiusDASConfig{Enabled: true, Secret: secret, AllowedClients: []string{"127.0.0.1"}, ReplayWindowSeconds: 300, RequireMessageAuthenticator: true},
		srvInfo, st, killer, radClient,
	)
	das.SetClosureVerifyPolicy(3, 15*time.Millisecond)
	go das.Serve(dasConn)
	defer das.Shutdown(context.Background())
	dasAddr := dasConn.LocalAddr().String()

	// Case 1: DB-backed — kill accepted (1), but ListClients FAILS -> MUST NAK 504, keep active, zero Stop!
	killer.mu.Lock()
	killer.listErr = context.DeadlineExceeded
	killer.mu.Unlock()
	resp, err := SendDisconnect(ctx, dasAddr, secret, DisconnectRequest{AcctSessionID: "sess-target", Username: "alice", EventTimestamp: time.Now().UTC().Add(-4 * time.Second)}, 3*time.Second)
	if err != nil || resp.Accepted || resp.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotRemovable) {
		t.Fatalf("expected NAK 504 when ListClients fails after kill, got %+v err=%v", resp, err)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-target"); s.Status != store.SessionStatusActive {
		t.Fatalf("session must stay active when ListClients fails, got %s", s.Status)
	}
	acctMu.Lock()
	if stopCount != 0 {
		t.Fatalf("expected 0 Accounting-Stop on management read failure, got %d", stopCount)
	}
	acctMu.Unlock()

	// Restore alice tunnel for remaining checks
	killer.mu.Lock()
	killer.listErr = nil
	killer.tunnels["20"] = openvpn.ClientInfo{ClientID: "20", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.20:40001", VirtualAddress: "10.8.0.20"}
	killer.leaveAlive = true
	killer.mu.Unlock()

	// Case 2: No-DB-row username-only fallback — target STILL listed after kill -> MUST NAK 504!
	dasNoDBConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dasNoDBConn.Close()
	dasNoDB := NewDASServer(
		config.RadiusDASConfig{Enabled: true, Secret: secret, AllowedClients: []string{"127.0.0.1"}, ReplayWindowSeconds: 300, RequireMessageAuthenticator: true},
		srvInfo, nil, killer, nil,
	)
	go dasNoDB.Serve(dasNoDBConn)
	defer dasNoDB.Shutdown(context.Background())

	respNoDBAlive, err := SendDisconnect(ctx, dasNoDBConn.LocalAddr().String(), secret, DisconnectRequest{Username: "alice"}, 3*time.Second)
	if err != nil || respNoDBAlive.Accepted || respNoDBAlive.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotRemovable) {
		t.Fatalf("no-DB fallback MUST NAK 504 when target remains listed, got %+v err=%v", respNoDBAlive, err)
	}

	// Case 3: No-DB-row username-only fallback — ListClients FAILS after kill -> MUST NAK 504!
	killer.mu.Lock()
	killer.leaveAlive = false
	killer.listErr = context.DeadlineExceeded
	killer.mu.Unlock()
	respNoDBErr, err := SendDisconnect(ctx, dasNoDBConn.LocalAddr().String(), secret, DisconnectRequest{Username: "alice"}, 3*time.Second)
	if err != nil || respNoDBErr.Accepted || respNoDBErr.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotRemovable) {
		t.Fatalf("no-DB fallback MUST NAK 504 when ListClients fails, got %+v err=%v", respNoDBErr, err)
	}

	// Restore alice and test Case 4: kill returns 0 -> NAK 503
	killer.mu.Lock()
	killer.listErr = nil
	killer.forceZero = true
	killer.tunnels["20"] = openvpn.ClientInfo{ClientID: "20", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.20:40001", VirtualAddress: "10.8.0.20"}
	killer.mu.Unlock()
	respZero, err := SendDisconnect(ctx, dasAddr, secret, DisconnectRequest{AcctSessionID: "sess-target", Username: "alice", EventTimestamp: time.Now().UTC().Add(-2 * time.Second)}, 3*time.Second)
	if err != nil || respZero.Accepted || respZero.ErrorCause != uint32(rfc3576.ErrorCause_Value_SessionContextNotFound) {
		t.Fatalf("expected NAK 503 when kill returns 0, got %+v err=%v", respZero, err)
	}

	// Case 5: Confirmed closure -> ACK, StopSession, Accounting-Stop, AND carol stays connected!
	killer.mu.Lock()
	killer.forceZero = false
	killer.mu.Unlock()
	respOK, err := SendDisconnect(ctx, dasAddr, secret, DisconnectRequest{AcctSessionID: "sess-target", Username: "alice", EventTimestamp: time.Now().UTC().Add(-1 * time.Second)}, 3*time.Second)
	if err != nil || !respOK.Accepted {
		t.Fatalf("expected Disconnect-ACK on positively confirmed closure, got %+v err=%v", respOK, err)
	}
	das.Shutdown(context.Background())
	if s, _ := st.GetSessionByAcctID(ctx, "sess-target"); s.Status != store.SessionStatusStopped {
		t.Fatalf("expected sess-target stopped after confirmed closure, got %s", s.Status)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-peer"); s.Status != store.SessionStatusActive {
		t.Fatalf("peer carol session MUST remain active, got %s", s.Status)
	}
	acctMu.Lock()
	if stopCount != 1 {
		t.Fatalf("expected exactly 1 Accounting-Stop after confirmed closure, got %d", stopCount)
	}
	acctMu.Unlock()
}

package plugin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/ldapauth"
	"gss.co.id/ovpn-radius/internal/openvpn"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

type stubRadius struct {
	mu      sync.Mutex
	handler func(ctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error)
	accts   []radiusclient.AcctRequest
}

func (s *stubRadius) Authenticate(ctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
	if s.handler != nil {
		return s.handler(ctx, req)
	}
	return &radiusclient.AuthResponse{Accepted: false, Rejected: true, Code: "Access-Reject", ReplyMessage: "denied"}, nil
}

func (s *stubRadius) SendAccounting(_ context.Context, req radiusclient.AcctRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accts = append(s.accts, req)
	return nil
}

type stubLDAP struct {
	calls  atomic.Int32
	accept bool
}

func (s *stubLDAP) Authenticate(_ context.Context, u, _ string) (*ldapauth.AuthResult, error) {
	s.calls.Add(1)
	if s.accept {
		return &ldapauth.AuthResult{Username: u, DN: "uid=" + u + ",ou=users,dc=example,dc=com", FullName: "LDAP User", Email: u + "@example.com"}, nil
	}
	return nil, errors.New("ldap invalid credentials")
}

type stubMgmt struct {
	mu      sync.Mutex
	clients []openvpn.ClientInfo
	kicked  []string
}

func (s *stubMgmt) DisconnectClient(_ context.Context, cid, username, realAddr, framedIP string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var kept []openvpn.ClientInfo
	killed := 0
	for _, cl := range s.clients {
		if (cid != "" && cl.ClientID == cid) || (realAddr != "" && cl.RealAddress == realAddr) {
			s.kicked = append(s.kicked, cl.Username)
			killed++
			continue
		}
		kept = append(kept, cl)
	}
	s.clients = kept
	return killed, nil
}

func (s *stubMgmt) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]openvpn.ClientInfo, len(s.clients))
	copy(cp, s.clients)
	return cp, nil
}

func TestPhoneWaitRadiusOnlyDeferredAndSessionTimeoutEnforcement(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.AuthPolicy = "radius_only"
	cfg.AuthOrder = []string{"radius"}
	cfg.Radius.MFAMode = "phone_wait"
	cfg.Radius.AuthTimeoutSeconds = 65
	cfg.LDAP.Enabled = true // Even if LDAP flag is on, radius_only MUST NEVER call LDAP!

	// Create local user alice (enabled) and bob (disabled) — verify case-insensitive block too!
	hash, _ := bcrypt.GenerateFromPassword([]byte("localpass"), bcrypt.MinCost)
	_, _ = st.CreateUser(ctx, &store.User{Username: "alice", PasswordHash: string(hash), AuthSource: store.AuthSourceLocal, Status: store.UserStatusActive, Enabled: true})
	_, _ = st.CreateUser(ctx, &store.User{Username: "bob", PasswordHash: string(hash), AuthSource: store.AuthSourceLocal, Status: store.UserStatusDisabled, Enabled: false})

	ld := &stubLDAP{accept: true}
	rad := &stubRadius{
		handler: func(ctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
			switch req.Username {
			case "alice":
				if req.Password == "good-pass" {
					return &radiusclient.AuthResponse{
						Accepted: true, Code: "Access-Accept", ClassHex: "0xaa11", FramedIPAddress: "10.8.0.77", SessionTimeout: 10,
					}, nil
				}
				return &radiusclient.AuthResponse{Accepted: false, Rejected: true, Code: "Access-Reject", ReplyMessage: "Push denied on phone"}, nil
			case "alice-challenge":
				// Unexpected Access-Challenge in phone_wait mode MUST be denied (never silently downgraded!)
				return &radiusclient.AuthResponse{Challenged: true, Code: "Access-Challenge", State: []byte{1, 2, 3}, ReplyMessage: "Enter OTP"}, nil
			default:
				return nil, errors.New("radius timeout (60s push expired)")
			}
		},
	}
	mgmt := &stubMgmt{}
	p := New(cfg, st, rad, ld, mgmt)

	tmpDir := t.TempDir()
	t.Setenv("untrusted_ip", "198.51.100.20")
	t.Setenv("untrusted_port", "45001")

	// 1. Case-insensitive disabled user "Bob" MUST be denied before RADIUS!
	credBob := filepath.Join(tmpDir, "cred-bob")
	_ = os.WriteFile(credBob, []byte("Bob\nlocalpass\n"), 0600)
	if dec := p.EvaluateAuth(ctx, credBob); dec.Accepted {
		t.Fatalf("expected disabled user 'Bob' (case mismatch) to be rejected")
	}

	// 2. RADIUS-only policy: wrong RADIUS password MUST NOT fall back to local bcrypt OR LDAP!
	credAliceLocal := filepath.Join(tmpDir, "cred-alice-local")
	_ = os.WriteFile(credAliceLocal, []byte("alice\nlocalpass\n"), 0600)
	if dec := p.EvaluateAuth(ctx, credAliceLocal); dec.Accepted {
		t.Fatalf("expected radius_only to deny without local/LDAP fallback")
	}
	if ld.calls.Load() != 0 {
		t.Fatalf("radius_only MUST NEVER call LDAP (got %d calls)", ld.calls.Load())
	}

	// 3. Unexpected Access-Challenge in phone_wait mode MUST be denied (never silently downgraded!)
	credChal := filepath.Join(tmpDir, "cred-chal")
	_ = os.WriteFile(credChal, []byte("alice-challenge\npw\n"), 0600)
	if dec := p.EvaluateAuth(ctx, credChal); dec.Accepted || dec.Challenged {
		t.Fatalf("expected unexpected Access-Challenge to be denied in phone_wait mode, got %+v", dec)
	}

	// 4. Deferred auth_pending_file (MUST stay empty for silent phone_wait!) & auth_control_file
	pendingFile := filepath.Join(tmpDir, "auth_pending")
	controlFile := filepath.Join(tmpDir, "auth_control")
	reasonFile := filepath.Join(tmpDir, "auth_failed_reason")
	_ = os.WriteFile(pendingFile, nil, 0600) // OpenVPN pre-creates empty 0-byte files
	_ = os.WriteFile(controlFile, nil, 0600)
	_ = os.WriteFile(reasonFile, nil, 0600)
	t.Setenv("auth_pending_file", pendingFile)
	// Blank pending method MUST be rejected per OpenVPN 2.7.10 ssl_verify.c
	if err := WriteAuthPendingSSO(pendingFile, 65, "", "", "crtext,openurl"); err == nil {
		t.Fatalf("expected blank auth_pending method to be rejected")
	}
	if pb, _ := os.ReadFile(pendingFile); len(pb) != 0 {
		t.Fatalf("expected auth_pending_file to remain empty (0 bytes), got %q", string(pb))
	}

	credAlice := filepath.Join(tmpDir, "cred-alice")
	_ = os.WriteFile(credAlice, []byte("alice\ngood-pass\n"), 0600)
	t.Setenv("auth_control_file", controlFile)
	t.Setenv("auth_failed_reason_file", reasonFile)

	if err := p.RunDeferredAuthWorker(ctx, credAlice); err != nil {
		t.Fatalf("RunDeferredAuthWorker(alice) failed: %v", err)
	}
	// Private cred file must be deleted by worker!
	if _, err := os.Stat(credAlice); !os.IsNotExist(err) {
		t.Fatalf("expected auth-worker to delete private cred file after reading")
	}
	cb, _ := os.ReadFile(controlFile)
	if strings.TrimSpace(string(cb)) != "1" {
		t.Fatalf("expected auth_control_file='1', got %q", string(cb))
	}

	// 5. Connect alice + active bob -> enforce Session-Timeout on alice ONLY -> bob stays connected!
	ccdFile := filepath.Join(tmpDir, "ccd-alice")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.6")
	t.Setenv("username", "alice")
	if err := p.HandleConnect(ctx, ccdFile); err != nil {
		t.Fatalf("HandleConnect failed: %v", err)
	}
	ccdBytes, _ := os.ReadFile(ccdFile)
	if !strings.Contains(string(ccdBytes), "ifconfig-push 10.8.0.77 255.255.255.0") {
		t.Fatalf("expected dynamic ifconfig-push, got %q", string(ccdBytes))
	}

	// Add a second active user (carol) who has NOT timed out
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-carol-ok", ClientID: "198.51.100.21:45002", Username: "carol", FramedIP: "10.8.0.78", SessionTimeout: 3600,
	})

	if aliceLive, err := st.GetLiveSessionByClientID(ctx, "198.51.100.20:45001"); err == nil && aliceLive != nil {
		st.SetSessionStartTime(aliceLive.AcctSessionID, time.Now().UTC().Add(-30*time.Second))
	}
	mgmt.clients = []openvpn.ClientInfo{
		{ClientID: "7", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.20:45001", VirtualAddress: "10.8.0.77", BytesReceived: 50000, BytesSent: 90000, ConnectedSince: time.Now().Add(-30 * time.Second)},
		{ClientID: "8", Username: "carol", CommonName: "carol", RealAddress: "198.51.100.21:45002", VirtualAddress: "10.8.0.78", BytesReceived: 12000, BytesSent: 24000, ConnectedSince: time.Now().Add(-5 * time.Second)},
	}

	if err := p.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions failed: %v", err)
	}

	// Alice (elapsed 30s >= SessionTimeout 10s) MUST be kicked with Accounting-Stop (Session-Timeout); carol MUST stay connected!
	if len(mgmt.kicked) != 1 || mgmt.kicked[0] != "alice" {
		t.Fatalf("expected only alice kicked on Session-Timeout, got %v", mgmt.kicked)
	}
	if len(mgmt.clients) != 1 || mgmt.clients[0].Username != "carol" {
		t.Fatalf("expected carol to remain connected, got %+v", mgmt.clients)
	}
	var foundTimeoutStop bool
	for _, a := range rad.accts {
		if a.Username == "alice" && a.Status == radiusclient.AcctStatusStop && a.TerminateCause == "Session-Timeout" {
			foundTimeoutStop = true
		}
	}
	if !foundTimeoutStop {
		t.Fatalf("expected Accounting-Stop with TerminateCause=Session-Timeout for alice, got %+v", rad.accts)
	}
}

func TestCodeModeAccessChallengePreservesExactOpaqueStateAndCRV1(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.AuthPolicy = "radius_only"
	cfg.Radius.MFAMode = "code"
	cfg.Radius.AuthTimeoutSeconds = 60

	opaqueState := []byte{0x00, 0xaa, 0xff, 0x10, 0x00, 0x99}
	var receivedStep2Password string
	var receivedStep2State []byte

	rad := &stubRadius{
		handler: func(ctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
			if len(req.State) == 0 && req.Password == "my-primary-pass" {
				return &radiusclient.AuthResponse{
					Challenged:   true,
					Code:         "Access-Challenge",
					State:        opaqueState,
					ReplyMessage: "Enter Authenticator Code:",
					EchoPrompt:   false,
				}, nil
			}
			receivedStep2Password = req.Password
			receivedStep2State = append([]byte(nil), req.State...)
			if bytes.Equal(req.State, opaqueState) && req.Password == "882211" {
				return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept", FramedIPAddress: "10.8.0.88"}, nil
			}
			return &radiusclient.AuthResponse{Accepted: false, Rejected: true, Code: "Access-Reject", ReplyMessage: "Bad code"}, nil
		},
	}

	p := New(cfg, st, rad, nil, nil)
	tmpDir := t.TempDir()
	t.Setenv("untrusted_ip", "203.0.113.99")
	t.Setenv("untrusted_port", "50001")

	// Step 1: primary username + password -> CRV1 challenge written to auth_failed_reason_file
	cred1 := filepath.Join(tmpDir, "cred1")
	_ = os.WriteFile(cred1, []byte("alice\nmy-primary-pass\n"), 0600)
	dec1 := p.EvaluateAuth(ctx, cred1)
	if dec1.Accepted || !dec1.Challenged || !strings.HasPrefix(dec1.ChallengeLine, "CRV1:R:") {
		t.Fatalf("expected CRV1:R challenge in code mode, got %+v", dec1)
	}

	parts := strings.SplitN(dec1.ChallengeLine, ":", 5)
	if len(parts) != 5 {
		t.Fatalf("malformed CRV1 challenge line: %q", dec1.ChallengeLine)
	}
	stateID := parts[2]

	// Step 2: client replies with CRV1::<state_id>::882211 -> exact opaque State sent + ONLY OTP code as User-Password!
	cred2 := filepath.Join(tmpDir, "cred2")
	_ = os.WriteFile(cred2, []byte("alice\nCRV1::"+stateID+"::882211\n"), 0600)
	dec2 := p.EvaluateAuth(ctx, cred2)
	if !dec2.Accepted || dec2.FramedIP != "10.8.0.88" {
		t.Fatalf("expected Access-Accept on CRV1 step 2, got %+v", dec2)
	}
	if receivedStep2Password != "882211" {
		t.Fatalf("code MUST NOT be appended to password; got User-Password=%q", receivedStep2Password)
	}
	if !bytes.Equal(receivedStep2State, opaqueState) {
		t.Fatalf("opaque State bytes mutated: got %x want %x", receivedStep2State, opaqueState)
	}

	// Step 3: replaying consumed state_id MUST fail!
	decReplay := p.EvaluateAuth(ctx, cred2)
	if decReplay.Accepted {
		t.Fatalf("replayed single-use CRV1 state_id MUST be rejected")
	}
}

func TestPhoneWaitNonBlockingConcurrencyDenialMatrixAccountingCorrelationAndNoSecretLogs(t *testing.T) {
	// Capture all logrus output to guarantee ZERO secrets (passwords/OTP codes) ever leak into logs.
	var logBuf bytes.Buffer
	origOut := logrus.StandardLogger().Out
	logrus.SetOutput(&logBuf)
	defer logrus.SetOutput(origOut)

	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.AuthPolicy = "radius_only"
	cfg.Radius.MFAMode = "phone_wait"
	cfg.Radius.AuthTimeoutSeconds = 65
	cfg.Radius.AuthRetries = 1

	const secretAlice = "SuperSecretAlicePass!9988"
	const secretBob = "SuperSecretBobPass!7766"

	rad := &stubRadius{
		handler: func(rctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
			switch req.Username {
			case "slow-alice":
				// Simulate 250ms mobile push approval wait
				select {
				case <-time.After(250 * time.Millisecond):
					return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept", FramedIPAddress: "10.8.0.101"}, nil
				case <-rctx.Done():
					return nil, rctx.Err()
				}
			case "fast-bob":
				return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept", FramedIPAddress: "10.8.0.102"}, nil
			case "deny-rejected":
				return &radiusclient.AuthResponse{Rejected: true, Code: "Access-Reject", ReplyMessage: "Push denied by user"}, nil
			case "deny-missing-device":
				return &radiusclient.AuthResponse{Rejected: true, Code: "Access-Reject", ReplyMessage: "No enrolled MFA device"}, nil
			case "deny-expired":
				return nil, errors.New("i/o timeout waiting for push approval (60s expired)")
			case "deny-cancelled":
				return nil, context.Canceled
			case "deny-backend":
				return nil, errors.New("connection refused")
			default:
				return &radiusclient.AuthResponse{Rejected: true, Code: "Access-Reject"}, nil
			}
		},
	}

	mgmt := &stubMgmt{}
	p := New(cfg, st, rad, nil, mgmt)
	tmpDir := t.TempDir()

	// 1. Concurrent non-blocking deferred auth: fast-bob completes while slow-alice waits for phone push!
	credSlow := filepath.Join(tmpDir, "cred-slow")
	credFast := filepath.Join(tmpDir, "cred-fast")
	_ = os.WriteFile(credSlow, []byte("slow-alice\n"+secretAlice+"\n"), 0600)
	_ = os.WriteFile(credFast, []byte("fast-bob\n"+secretBob+"\n"), 0600)

	var wg sync.WaitGroup
	var slowDone, fastDone time.Time
	var slowDec, fastDec AuthDecision

	wg.Add(2)
	go func() {
		defer wg.Done()
		slowDec = p.EvaluateAuth(ctx, credSlow)
		slowDone = time.Now()
	}()
	go func() {
		defer wg.Done()
		time.Sleep(15 * time.Millisecond)
		fastDec = p.EvaluateAuth(ctx, credFast)
		fastDone = time.Now()
	}()
	wg.Wait()

	if !slowDec.Accepted || !fastDec.Accepted {
		t.Fatalf("expected both concurrent users accepted: slow=%+v fast=%+v", slowDec, fastDec)
	}
	if !fastDone.Before(slowDone) {
		t.Fatalf("fast-bob MUST NOT be blocked by slow-alice phone_wait (fast=%v slow=%v)", fastDone, slowDone)
	}

	// 2. Full denial matrix: rejection, missing device, expiry, cancellation, backend failure -> ALL denied!
	for _, tc := range []string{"deny-rejected", "deny-missing-device", "deny-expired", "deny-cancelled", "deny-backend"} {
		cf := filepath.Join(tmpDir, "cred-"+tc)
		_ = os.WriteFile(cf, []byte(tc+"\n"+secretAlice+"\n"), 0600)
		dec := p.EvaluateAuth(ctx, cf)
		if dec.Accepted {
			t.Fatalf("expected %s to be denied, got %+v", tc, dec)
		}
	}

	// 3. Verify Accounting Start -> Interim -> Stop exact Acct-Session-Id correlation!
	t.Setenv("untrusted_ip", "198.51.100.55")
	t.Setenv("untrusted_port", "51055")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.102")
	t.Setenv("username", "fast-bob")
	t.Setenv("bytes_received", "4096")
	t.Setenv("bytes_sent", "8192")
	t.Setenv("time_duration", "120")

	if err := p.HandleConnect(ctx, filepath.Join(tmpDir, "ccd-bob")); err != nil {
		t.Fatalf("HandleConnect(fast-bob) failed: %v", err)
	}
	mgmt.clients = []openvpn.ClientInfo{
		{ClientID: "99", Username: "fast-bob", CommonName: "fast-bob", RealAddress: "198.51.100.55:51055", VirtualAddress: "10.8.0.102", BytesReceived: 2048, BytesSent: 4096, ConnectedSince: time.Now().Add(-60 * time.Second)},
	}
	if err := p.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions failed: %v", err)
	}
	if err := p.HandleDisconnect(ctx); err != nil {
		t.Fatalf("HandleDisconnect(fast-bob) failed: %v", err)
	}

	var startID, interimID, stopID string
	for _, a := range rad.accts {
		if a.Username != "fast-bob" {
			continue
		}
		switch a.Status {
		case radiusclient.AcctStatusStart:
			startID = a.SessionID
		case radiusclient.AcctStatusInterimUpdate:
			interimID = a.SessionID
		case radiusclient.AcctStatusStop:
			stopID = a.SessionID
		}
	}
	if startID == "" || startID != interimID || startID != stopID {
		t.Fatalf("Accounting Start/Interim/Stop MUST share exact Acct-Session-Id: start=%q interim=%q stop=%q", startID, interimID, stopID)
	}

	// 4. Verify ZERO secrets ever leaked into logs or stored audit logs!
	logsText := logBuf.String()
	for _, secret := range []string{secretAlice, secretBob} {
		if strings.Contains(logsText, secret) {
			t.Fatalf("SECRET LEAKED IN LOGS: found %q", secret)
		}
	}
	authLogs, _ := st.ListAuthLogs(ctx, "", 100)
	for _, al := range authLogs {
		if strings.Contains(al.Reason, secretAlice) || strings.Contains(al.Reason, secretBob) {
			t.Fatalf("SECRET LEAKED IN AUTH_LOGS: %+v", al)
		}
	}
}

type flakyPluginMgmt struct {
	mu           sync.Mutex
	clients      []openvpn.ClientInfo
	leaveAlive   bool
	listCalls    int
	failListAt   int // if >0, return error when listCalls >= failListAt
	kicked       []string
}

func (f *flakyPluginMgmt) DisconnectClient(_ context.Context, cid, username, realAddr, framedIP string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []openvpn.ClientInfo
	killed := 0
	for _, cl := range f.clients {
		if (cid != "" && cl.ClientID == cid) || (realAddr != "" && cl.RealAddress == realAddr) {
			f.kicked = append(f.kicked, cl.Username)
			killed++
			if f.leaveAlive {
				kept = append(kept, cl)
			}
			continue
		}
		kept = append(kept, cl)
	}
	f.clients = kept
	return killed, nil
}

func (f *flakyPluginMgmt) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.failListAt > 0 && f.listCalls >= f.failListAt {
		return nil, errors.New("management read error")
	}
	cp := make([]openvpn.ClientInfo, len(f.clients))
	copy(cp, f.clients)
	return cp, nil
}

func TestSessionTimeoutRequiresPositiveClosureEvidence(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Radius.Enabled = true
	cfg.Radius.AuthenticationOnly = false

	rad := &stubRadius{}
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-exp", OpenVPNCID: "31", ClientID: "198.51.100.31:50001",
		Username: "alice", FramedIP: "10.8.0.31", SessionTimeout: 10,
	})
	st.SetSessionStartTime("sess-exp", time.Now().UTC().Add(-30*time.Second))
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-ok", OpenVPNCID: "32", ClientID: "198.51.100.32:50002",
		Username: "carol", FramedIP: "10.8.0.32", SessionTimeout: 3600,
	})

	// Case 1: DisconnectClient returns 1, but alice REMAINS listed in ListClients -> MUST stay active, ZERO Stop!
	mgmt := &flakyPluginMgmt{
		leaveAlive: true,
		clients: []openvpn.ClientInfo{
			{ClientID: "31", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.31:50001", VirtualAddress: "10.8.0.31", ConnectedSince: time.Now().Add(-30 * time.Second)},
			{ClientID: "32", Username: "carol", CommonName: "carol", RealAddress: "198.51.100.32:50002", VirtualAddress: "10.8.0.32", ConnectedSince: time.Now().Add(-5 * time.Second)},
		},
	}
	p := New(cfg, st, rad, nil, mgmt)
	p.SetClosureVerifyPolicy(3, 15*time.Millisecond)
	if err := p.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions: %v", err)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-exp"); s.Status != store.SessionStatusActive {
		t.Fatalf("expired session MUST remain active when tunnel stays listed, got %s", s.Status)
	}
	for _, a := range rad.accts {
		if a.Username == "alice" && a.Status == radiusclient.AcctStatusStop {
			t.Fatalf("MUST NOT send Accounting-Stop while alice remains listed: %+v", a)
		}
	}

	// Case 2: DisconnectClient removes alice, but ListClients FAILS during confirmation -> MUST stay active, ZERO Stop!
	mgmt2 := &flakyPluginMgmt{
		failListAt: 2, // first ListClients succeeds to inspect active sessions; confirmation ListClients fails
		clients: []openvpn.ClientInfo{
			{ClientID: "31", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.31:50001", VirtualAddress: "10.8.0.31", ConnectedSince: time.Now().Add(-30 * time.Second)},
			{ClientID: "32", Username: "carol", CommonName: "carol", RealAddress: "198.51.100.32:50002", VirtualAddress: "10.8.0.32", ConnectedSince: time.Now().Add(-5 * time.Second)},
		},
	}
	p2 := New(cfg, st, rad, nil, mgmt2)
	p2.SetClosureVerifyPolicy(3, 15*time.Millisecond)
	if err := p2.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions (failList): %v", err)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-exp"); s.Status != store.SessionStatusActive {
		t.Fatalf("expired session MUST remain active when confirmation ListClients fails, got %s", s.Status)
	}
	for _, a := range rad.accts {
		if a.Username == "alice" && a.Status == radiusclient.AcctStatusStop {
			t.Fatalf("MUST NOT send Accounting-Stop when confirmation ListClients fails: %+v", a)
		}
	}

	// Case 3: Confirmed closure -> StopSession + Accounting-Stop(Session-Timeout), carol stays connected!
	mgmt3 := &flakyPluginMgmt{
		clients: []openvpn.ClientInfo{
			{ClientID: "31", Username: "alice", CommonName: "alice", RealAddress: "198.51.100.31:50001", VirtualAddress: "10.8.0.31", ConnectedSince: time.Now().Add(-30 * time.Second)},
			{ClientID: "32", Username: "carol", CommonName: "carol", RealAddress: "198.51.100.32:50002", VirtualAddress: "10.8.0.32", ConnectedSince: time.Now().Add(-5 * time.Second)},
		},
	}
	p3 := New(cfg, st, rad, nil, mgmt3)
	if err := p3.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions (confirmed): %v", err)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-exp"); s.Status != store.SessionStatusStopped || s.TerminateCause != "Session-Timeout" {
		t.Fatalf("expected sess-exp stopped(Session-Timeout), got %+v", s)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-ok"); s.Status != store.SessionStatusActive {
		t.Fatalf("expected carol active, got %+v", s)
	}
	foundStop := false
	for _, a := range rad.accts {
		if a.Username == "alice" && a.Status == radiusclient.AcctStatusStop && a.TerminateCause == "Session-Timeout" {
			foundStop = true
		}
	}
	if !foundStop {
		t.Fatalf("expected Accounting-Stop(Session-Timeout) after positive closure confirmation")
	}
}

func TestOpenVPN2710AuthPendingInteroperabilityAndHandoffErrors(t *testing.T) {
	tmpDir := t.TempDir()
	pendingFile := filepath.Join(tmpDir, "auth_pending")
	_ = os.WriteFile(pendingFile, nil, 0600)

	// 1. IV_SSO matching semantics (OpenVPN 2.7.10 ssl_verify.c check_auth_pending_method)
	if SupportsAuthPendingMethod("IV_SSO=openurl,webauth", "") {
		t.Fatalf("blank method must never match IV_SSO")
	}
	if SupportsAuthPendingMethod("IV_SSO=openurl,webauth", "crtext") {
		t.Fatalf("crtext must not match IV_SSO=openurl,webauth")
	}
	if !SupportsAuthPendingMethod("IV_VER=2.7.10\nIV_SSO=openurl,crtext\n", "crtext") {
		t.Fatalf("expected crtext to match multi-line peer_info IV_SSO")
	}

	// 2. WriteAuthPendingSSO rejects blank/unsupported methods and accepts valid advertised method
	if err := WriteAuthPendingSSO(pendingFile, 65, "", "Wait", "openurl,crtext"); err == nil {
		t.Fatalf("expected error on blank method")
	}
	if err := WriteAuthPendingSSO(pendingFile, 65, "crtext", "", "openurl,crtext"); err == nil {
		t.Fatalf("expected error on blank extra")
	}
	if err := WriteAuthPendingSSO(pendingFile, 0, "crtext", "Enter code", "openurl,crtext"); err == nil {
		t.Fatalf("expected error on non-positive timeout")
	}
	if err := WriteAuthPendingSSO(pendingFile, 65, "crtext", "Enter code", "openurl,webauth"); err == nil {
		t.Fatalf("expected error when method is absent from IV_SSO")
	}
	if err := WriteAuthPendingSSO(pendingFile, 65, "crtext", "Enter code", "openurl,crtext"); err != nil {
		t.Fatalf("expected valid IV_SSO method write to succeed, got %v", err)
	}
	got, _ := os.ReadFile(pendingFile)
	if string(got) != "65\ncrtext\nEnter code\n" {
		t.Fatalf("unexpected auth_pending_file content: %q", string(got))
	}

	// 3. StartDeferredAuthWorker MUST leave auth_pending_file untouched (0 bytes) in BOTH phone_wait and code modes!
	for _, mode := range []string{"phone_wait", "code"} {
		pFile := filepath.Join(tmpDir, "pending-"+mode)
		_ = os.WriteFile(pFile, nil, 0600)
		cred := filepath.Join(tmpDir, "cred-"+mode)
		_ = os.WriteFile(cred, []byte("alice\nsecret\n"), 0600)
		ctrl := filepath.Join(tmpDir, "ctrl-"+mode)
		_ = os.WriteFile(ctrl, nil, 0600) // OpenVPN pre-creates auth_control_file
		t.Setenv("auth_pending_file", pFile)
		t.Setenv("auth_control_file", ctrl)

		cfg := config.DefaultConfig()
		cfg.Radius.MFAMode = mode
		cfg.Radius.AuthTimeoutSeconds = 65
		p := New(cfg, store.NewMemoryStore(), &stubRadius{}, nil, nil)
		_ = p.StartDeferredAuthWorker(cred, "")
		pb, _ := os.ReadFile(pFile)
		if len(pb) != 0 {
			t.Fatalf("mode=%s MUST leave auth_pending_file empty (0 bytes) for OpenVPN 2.6.14/2.7.10, got %q", mode, string(pb))
		}
	}

	// 4. WriteDeferredResult & HandleAuth MUST propagate file write errors and missing CRV1 failed-reason path!
	if err := WriteDeferredResult("", "", AuthDecision{Accepted: true}); err == nil {
		t.Fatalf("expected error when auth_control_file is empty")
	}
	goodCtrl := filepath.Join(tmpDir, "good_ctrl")
	_ = os.WriteFile(goodCtrl, nil, 0600) // OpenVPN pre-creates auth_control_file
	if err := WriteDeferredResult(goodCtrl, "", AuthDecision{Accepted: false, Challenged: true, ChallengeLine: "CRV1:R,E:id:msg", Reason: "code required"}); err == nil {
		t.Fatalf("expected error when challenged decision lacks auth_failed_reason_file")
	}
	if cb, _ := os.ReadFile(goodCtrl); strings.TrimSpace(string(cb)) != "0" {
		t.Fatalf("expected fail-closed '0' in auth_control_file even on missing failed-reason path, got %q", string(cb))
	}
	badReason := filepath.Join(tmpDir, "missing-dir", "reason")
	if err := WriteDeferredResult(goodCtrl, badReason, AuthDecision{Accepted: false, Reason: "denied"}); err == nil {
		t.Fatalf("expected error when auth_failed_reason_file cannot be written")
	}
	if cb, _ := os.ReadFile(goodCtrl); strings.TrimSpace(string(cb)) != "0" {
		t.Fatalf("expected fail-closed '0' in auth_control_file on failed reason write, got %q", string(cb))
	}
	badCtrl := filepath.Join(tmpDir, "missing-dir", "ctrl")
	t.Setenv("auth_control_file", badCtrl)
	t.Setenv("auth_failed_reason_file", "")
	credOK := filepath.Join(tmpDir, "cred-ok")
	_ = os.WriteFile(credOK, []byte("alice\nok\n"), 0600)
	pAccept := New(config.DefaultConfig(), store.NewMemoryStore(), &stubRadius{
		handler: func(context.Context, radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
			return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept"}, nil
		},
	}, nil, nil)
	if err := pAccept.HandleAuth(context.Background(), credOK); err == nil {
		t.Fatalf("expected HandleAuth to propagate auth_control_file write failure even when RADIUS accepted")
	}
}

func TestDeferredCancellationLateApprovalLeavesZeroFilesAndZeroSessions(t *testing.T) {
	ctx := context.Background()

	// Case 1: phone_wait mode — OpenVPN unlinks control/pending/reason files while RADIUS wait is in flight,
	// then RADIUS returns Access-Accept AFTER client already failed!
	// Expected: ErrAuthControlGone, ZERO leftover files, ZERO sessions rows, Access-Reject audit log (NO Access-Accept!).
	t.Run("phone_wait_late_accept_discarded", func(t *testing.T) {
		tmpDir := t.TempDir()
		credDir := t.TempDir()
		ctrl := filepath.Join(tmpDir, "ovpn_acf")
		pending := filepath.Join(tmpDir, "ovpn_apf")
		reason := filepath.Join(tmpDir, "ovpn_afr")
		for _, f := range []string{ctrl, pending, reason} {
			if err := os.WriteFile(f, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		privCred := filepath.Join(credDir, "priv-cred")
		_ = os.WriteFile(privCred, []byte("alice\nsecret\n"), 0600)

		t.Setenv("auth_control_file", ctrl)
		t.Setenv("auth_pending_file", pending)
		t.Setenv("auth_failed_reason_file", reason)
		t.Setenv("untrusted_ip", "198.51.100.70")
		t.Setenv("untrusted_port", "51111")

		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.AuthPolicy = "radius_only"
		cfg.Radius.MFAMode = "phone_wait"
		cfg.Radius.AuthTimeoutSeconds = 65

		rad := &stubRadius{
			handler: func(_ context.Context, _ radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
				// Simulate OpenVPN cancelling handshake and removing all three temp files while phone approval is in flight
				_ = os.Remove(ctrl)
				_ = os.Remove(pending)
				_ = os.Remove(reason)
				// Late Access-Accept arrives anyway!
				return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept", FramedIPAddress: "10.8.0.70", SessionTimeout: 3600}, nil
			},
		}

		p := New(cfg, st, rad, nil, nil)
		err := p.RunDeferredAuthWorker(ctx, privCred)
		if !errors.Is(err, ErrAuthControlGone) {
			t.Fatalf("expected ErrAuthControlGone on late phone_wait approval, got %v", err)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("late worker MUST NOT recreate or leave files in tmp-dir, found %d: %+v", len(entries), entries)
		}
		if entries, _ := os.ReadDir(credDir); len(entries) != 0 {
			t.Fatalf("worker MUST delete private cred file immediately, found %d", len(entries))
		}
		if sess, _ := st.ListSessions(ctx, store.SessionFilter{}); len(sess) != 0 {
			t.Fatalf("late approval MUST NOT create connecting or active session rows, got %+v", sess)
		}
		logs, _ := st.ListAuthLogs(ctx, "", 10)
		if len(logs) == 0 || logs[0].Reply != "Access-Reject" {
			t.Fatalf("expected Access-Reject audit log for discarded late approval, got %+v", logs)
		}
	})

	// Case 2: code mode — Access-Challenge arrives after OpenVPN removes control/reason files.
	// Expected: ErrAuthControlGone, ZERO leftover files, challenge purged from auth_challenges!
	t.Run("code_late_challenge_purged", func(t *testing.T) {
		tmpDir := t.TempDir()
		ctrl := filepath.Join(tmpDir, "ovpn_acf")
		reason := filepath.Join(tmpDir, "ovpn_afr")
		_ = os.WriteFile(ctrl, nil, 0600)
		_ = os.WriteFile(reason, nil, 0600)
		privCred := filepath.Join(t.TempDir(), "priv-cred")
		_ = os.WriteFile(privCred, []byte("alice\nsecret\n"), 0600)

		t.Setenv("auth_control_file", ctrl)
		t.Setenv("auth_failed_reason_file", reason)
		t.Setenv("untrusted_ip", "198.51.100.71")
		t.Setenv("untrusted_port", "51112")

		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.AuthPolicy = "radius_only"
		cfg.Radius.MFAMode = "code"
		cfg.Radius.AuthTimeoutSeconds = 65

		rad := &stubRadius{
			handler: func(_ context.Context, _ radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
				_ = os.Remove(ctrl)
				_ = os.Remove(reason)
				return &radiusclient.AuthResponse{Challenged: true, Code: "Access-Challenge", State: []byte{0xaa, 0xbb}, ReplyMessage: "Code:"}, nil
			},
		}

		p := New(cfg, st, rad, nil, nil)
		err := p.RunDeferredAuthWorker(ctx, privCred)
		if !errors.Is(err, ErrAuthControlGone) {
			t.Fatalf("expected ErrAuthControlGone on late challenge delivery, got %v", err)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("expected 0 leftover files in tmp-dir, found %d", len(entries))
		}
		if sess, _ := st.ListSessions(ctx, store.SessionFilter{}); len(sess) != 0 {
			t.Fatalf("expected 0 session rows on undelivered challenge, got %+v", sess)
		}
		if cleaned, _ := st.CleanupAbandonedSessions(ctx, 0); cleaned != 0 {
			t.Fatalf("expected 0 abandoned sessions to remain")
		}
		logs, _ := st.ListAuthLogs(ctx, "", 10)
		if len(logs) == 0 || logs[0].Reply != "Access-Reject" || !strings.Contains(logs[0].Reason, "Challenge discarded") {
			t.Fatalf("expected discarded challenge Access-Reject audit log, got %+v", logs)
		}
	})
}

func TestSessionLifecycleAuthorizedConnectingActiveExpiryAndCorrelation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.AuthPolicy = "radius_only"
	cfg.Radius.Enabled = true
	cfg.Radius.AuthenticationOnly = false

	rad := &stubRadius{
		handler: func(_ context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
			return &radiusclient.AuthResponse{Accepted: true, Code: "Access-Accept", SessionTimeout: 3600}, nil
		},
	}
	p := New(cfg, st, rad, nil, nil)
	tmpDir := t.TempDir()

	// 1. Isolated component hook test (empty untrusted_ip / clientID) -> Authorized in auth_logs, ZERO session rows!
	t.Setenv("untrusted_ip", "")
	t.Setenv("untrusted_port", "")
	t.Setenv("trusted_ip", "")
	t.Setenv("trusted_port", "")
	t.Setenv("auth_control_file", "")
	credIso := filepath.Join(tmpDir, "cred-iso")
	_ = os.WriteFile(credIso, []byte("alice\nok\n"), 0600)
	if dec := p.EvaluateAuth(ctx, credIso); !dec.Accepted || dec.SessionTimeout != 3600 {
		t.Fatalf("expected isolated auth accepted with 3600s timeout, got %+v", dec)
	}
	if sess, _ := st.ListSessions(ctx, store.SessionFilter{}); len(sess) != 0 {
		t.Fatalf("isolated auth without client_id MUST NOT leave orphan session rows, got %+v", sess)
	}

	// 2. Real handshake (clientID set) -> "connecting" row, excluded from FindActiveSessions & CountActiveSessionsByUser!
	t.Setenv("untrusted_ip", "198.51.100.44")
	t.Setenv("untrusted_port", "52001")
	if dec := p.EvaluateAuth(ctx, credIso); !dec.Accepted {
		t.Fatalf("expected handshake auth accepted")
	}
	connList, _ := st.ListSessions(ctx, store.SessionFilter{Status: store.SessionStatusConnecting})
	if len(connList) != 1 || connList[0].Status != store.SessionStatusConnecting || connList[0].SessionTimeout != 3600 {
		t.Fatalf("expected 1 connecting session with 3600s timeout, got %+v", connList)
	}
	if active, _ := st.FindActiveSessions(ctx, "", "alice", ""); len(active) != 0 {
		t.Fatalf("connecting row MUST be excluded from FindActiveSessions, got %+v", active)
	}
	if cnt, _ := st.CountActiveSessionsByUser(ctx, "alice"); cnt != 0 {
		t.Fatalf("connecting row MUST NOT count as live tunnel, got %d", cnt)
	}

	// 3. Aborted handshake before client-connect -> HandleDisconnect removes connecting row with ZERO Accounting-Stop!
	t.Setenv("username", "alice")
	if err := p.HandleDisconnect(ctx); err != nil {
		t.Fatalf("HandleDisconnect on connecting row failed: %v", err)
	}
	if sess, _ := st.ListSessions(ctx, store.SessionFilter{}); len(sess) != 0 {
		t.Fatalf("expected connecting row deleted on abort, got %+v", sess)
	}
	for _, a := range rad.accts {
		if a.Status == radiusclient.AcctStatusStop {
			t.Fatalf("MUST NOT send Accounting-Stop for aborted connecting row: %+v", a)
		}
	}

	// 4. Normal connect flow: connecting -> HandleConnect promotes to active with SessionTimeout=3600 preserved,
	//    and a different username on the same clientID does NOT hijack alice's connecting row!
	if dec := p.EvaluateAuth(ctx, credIso); !dec.Accepted {
		t.Fatalf("expected auth accepted for connect promotion")
	}
	t.Setenv("username", "bob")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.99")
	if err := p.HandleConnect(ctx, filepath.Join(tmpDir, "ccd-bob")); err != nil {
		t.Fatalf("HandleConnect(bob) failed: %v", err)
	}
	allConn, _ := st.ListSessions(ctx, store.SessionFilter{Status: store.SessionStatusConnecting})
	if len(allConn) != 1 || allConn[0].Username != "alice" {
		t.Fatalf("different user MUST NOT hijack alice's connecting row, got %+v", allConn)
	}
	// Now alice connects cleanly
	t.Setenv("username", "alice")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.44")
	if err := p.HandleConnect(ctx, filepath.Join(tmpDir, "ccd-alice")); err != nil {
		t.Fatalf("HandleConnect(alice) failed: %v", err)
	}
	activeAlice, _ := st.FindActiveSessions(ctx, "", "alice", "10.8.0.44")
	if len(activeAlice) != 1 || activeAlice[0].Status != store.SessionStatusActive || activeAlice[0].SessionTimeout != 3600 {
		t.Fatalf("expected alice promoted to active with 3600s timeout, got %+v", activeAlice)
	}

	// 5. CleanupAbandonedSessions prunes connecting rows with empty client_id or older than TTL
	_, _ = st.StartSession(ctx, &store.Session{AcctSessionID: "keep-active", ClientID: "198.51.100.99:9999", Username: "keep", FramedIP: "10.8.0.98"})
	if err := p.SyncInterimSessions(ctx); err != nil {
		t.Fatalf("SyncInterimSessions nil mgmt failed: %v", err)
	}
	if _, err := st.GetSessionByAcctID(ctx, "keep-active"); err != nil {
		t.Fatalf("active session must survive abandoned cleanup")
	}
}

type groupAwareLDAP struct {
	calls atomic.Int32
}

func (g *groupAwareLDAP) Authenticate(_ context.Context, username, password string) (*ldapauth.AuthResult, error) {
	g.calls.Add(1)
	if username == "ldap-member" && password == "ValidLDAPPass!1" {
		return &ldapauth.AuthResult{
			Username: "ldap-member",
			DN:       "uid=ldap-member,ou=users,dc=example,dc=com",
			FullName: "LDAP Group Member",
			Email:    "ldap-member@example.com",
		}, nil
	}
	if username == "ldap-nonmember" && password == "ValidLDAPPass!1" {
		return nil, errors.New("user is not a member of required LDAP group")
	}
	return nil, errors.New("invalid LDAP credentials")
}

func TestLDAPOnlyDeferredTunnelEstablishmentRejectionsAndRadiusOnlyIsolation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.AuthPolicy = "chain"
	cfg.AuthOrder = []string{"ldap"}
	cfg.Radius.Enabled = false
	cfg.Radius.AuthenticationOnly = true // LDAP-only, no RADIUS, no MFA
	cfg.LDAP.Enabled = true
	cfg.LDAP.AutoProvision = true
	cfg.LDAP.DirectoryType = "openldap"

	ldapStub := &groupAwareLDAP{}
	p := New(cfg, st, &stubRadius{}, ldapStub, nil)
	tmpDir := t.TempDir()

	// Helper running deferred auth worker with pre-created OpenVPN 2.6.14 files
	runCase := func(name, user, pass, clientPort string, unlinkBeforeDone bool) (ctrlVal string, pendingLen int, err error) {
		caseDir := filepath.Join(tmpDir, name)
		_ = os.MkdirAll(caseDir, 0700)
		ctrl := filepath.Join(caseDir, "acf")
		pending := filepath.Join(caseDir, "apf")
		reason := filepath.Join(caseDir, "afr")
		for _, f := range []string{ctrl, pending, reason} {
			_ = os.WriteFile(f, nil, 0600)
		}
		cred := filepath.Join(t.TempDir(), "cred-"+name)
		_ = os.WriteFile(cred, []byte(user+"\n"+pass+"\n"), 0600)

		t.Setenv("auth_control_file", ctrl)
		t.Setenv("auth_pending_file", pending)
		t.Setenv("auth_failed_reason_file", reason)
		t.Setenv("untrusted_ip", "198.51.100.88")
		t.Setenv("untrusted_port", clientPort)

		if unlinkBeforeDone {
			_ = os.Remove(ctrl)
		}
		err = p.RunDeferredAuthWorker(ctx, cred)
		if cb, rerr := os.ReadFile(ctrl); rerr == nil {
			ctrlVal = strings.TrimSpace(string(cb))
		}
		if pb, rerr := os.ReadFile(pending); rerr == nil {
			pendingLen = len(pb)
		}
		return ctrlVal, pendingLen, err
	}

	// 1. Valid LDAP group member -> auth_pending_file stays 0 bytes, auth_control_file="1",
	//    connecting row promoted by HandleConnect to active tunnel (AuthSource="ldap")!
	ctrlVal, pendLen, err := runCase("member", "ldap-member", "ValidLDAPPass!1", "53001", false)
	if err != nil || ctrlVal != "1" || pendLen != 0 {
		t.Fatalf("LDAP group member expected accept with 0-byte pending file, got ctrl=%q pendLen=%d err=%v", ctrlVal, pendLen, err)
	}
	t.Setenv("untrusted_ip", "198.51.100.88")
	t.Setenv("untrusted_port", "53001")
	t.Setenv("username", "ldap-member")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.90")
	if err := p.HandleConnect(ctx, filepath.Join(tmpDir, "ccd-ldap")); err != nil {
		t.Fatalf("HandleConnect(ldap-member) failed: %v", err)
	}
	active, _ := st.FindActiveSessions(ctx, "", "ldap-member", "10.8.0.90")
	if len(active) != 1 || active[0].Status != store.SessionStatusActive || active[0].AuthSource != "ldap" {
		t.Fatalf("expected active LDAP tunnel session, got %+v", active)
	}
	if err := p.HandleDisconnect(ctx); err != nil {
		t.Fatalf("HandleDisconnect(ldap-member) failed: %v", err)
	}

	// 2. Valid user but non-member -> denied, 0-byte pending file, ZERO active or connecting sessions!
	ctrlVal, pendLen, err = runCase("nonmember", "ldap-nonmember", "ValidLDAPPass!1", "53002", false)
	if err == nil || ctrlVal != "0" || pendLen != 0 {
		t.Fatalf("LDAP non-member expected deny with ctrl=0 and 0-byte pending file, got ctrl=%q pendLen=%d err=%v", ctrlVal, pendLen, err)
	}
	if sess, _ := st.FindActiveSessions(ctx, "", "ldap-nonmember", ""); len(sess) != 0 {
		t.Fatalf("non-member must have zero active sessions, got %+v", sess)
	}
	if conn, _ := st.ListSessions(ctx, store.SessionFilter{Username: "ldap-nonmember", Status: store.SessionStatusConnecting}); len(conn) != 0 {
		t.Fatalf("non-member must have zero connecting sessions, got %+v", conn)
	}

	// 3. Wrong password -> denied, 0-byte pending file, ZERO active or connecting sessions!
	ctrlVal, pendLen, err = runCase("badpw", "ldap-member", "WrongPass!", "53003", false)
	if err == nil || ctrlVal != "0" || pendLen != 0 {
		t.Fatalf("LDAP wrong password expected deny with ctrl=0 and 0-byte pending file, got ctrl=%q pendLen=%d err=%v", ctrlVal, pendLen, err)
	}
	if sess, _ := st.FindActiveSessions(ctx, "", "ldap-member", ""); len(sess) != 0 {
		t.Fatalf("wrong password must leave zero active sessions, got %+v", sess)
	}

	// 4. Cancelled handshake before LDAP worker runs -> ErrAuthControlGone, ZERO new session rows!
	if _, _, err := runCase("cancelled", "ldap-member", "ValidLDAPPass!1", "53004", true); !errors.Is(err, ErrAuthControlGone) {
		t.Fatalf("expected ErrAuthControlGone on cancelled LDAP handshake, got %v", err)
	}
	if conn, _ := st.ListSessions(ctx, store.SessionFilter{Status: store.SessionStatusConnecting}); len(conn) != 0 {
		t.Fatalf("cancelled LDAP handshake must leave zero connecting rows, got %+v", conn)
	}

	// 5. Preserve radius_only isolation: even with LDAP enabled and AuthOrder=["ldap","radius"], ZERO LDAP calls!
	beforeCalls := ldapStub.calls.Load()
	cfgRadOnly := config.DefaultConfig()
	cfgRadOnly.AuthPolicy = "radius_only"
	cfgRadOnly.AuthOrder = []string{"ldap", "radius"}
	cfgRadOnly.LDAP.Enabled = true
	cfgRadOnly.Radius.Enabled = true
	pRadOnly := New(cfgRadOnly, st, &stubRadius{}, ldapStub, nil)
	credRad := filepath.Join(t.TempDir(), "cred-radonly")
	_ = os.WriteFile(credRad, []byte("ldap-member\nValidLDAPPass!1\n"), 0600)
	t.Setenv("auth_control_file", "")
	if dec := pRadOnly.EvaluateAuth(ctx, credRad); dec.Accepted {
		t.Fatalf("radius_only MUST deny when RADIUS rejects even with valid LDAP credentials")
	}
	if ldapStub.calls.Load() != beforeCalls {
		t.Fatalf("radius_only MUST NEVER invoke LDAP (before=%d after=%d)", beforeCalls, ldapStub.calls.Load())
	}
}

type barrierRadius struct {
	mu            sync.Mutex
	accts         []radiusclient.AcctRequest
	startEntered  chan struct{}
	releaseStart  chan struct{}
	startOnce     sync.Once
	blockOnStart  bool
	sessionTimout int
}

func (b *barrierRadius) Authenticate(_ context.Context, _ radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
	return &radiusclient.AuthResponse{Accepted: true, SessionTimeout: b.sessionTimout}, nil
}

func (b *barrierRadius) SendAccounting(_ context.Context, req radiusclient.AcctRequest) error {
	if b.blockOnStart && req.Status == radiusclient.AcctStatusStart {
		b.startOnce.Do(func() { close(b.startEntered) })
		<-b.releaseStart
	}
	b.mu.Lock()
	b.accts = append(b.accts, req)
	b.mu.Unlock()
	return nil
}

func (b *barrierRadius) snapshot() []radiusclient.AcctRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]radiusclient.AcctRequest, len(b.accts))
	copy(cp, b.accts)
	return cp
}

type delayedTeardownMgmt struct {
	mu            sync.Mutex
	clients       []openvpn.ClientInfo
	kills         int
	directKills   []string
	closeOnDirect bool
	removeAfter   time.Duration
	removeAt      time.Time
	listErr       error
}

func (m *delayedTeardownMgmt) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	if !m.removeAt.IsZero() && time.Now().After(m.removeAt) {
		var kept []openvpn.ClientInfo
		for _, cl := range m.clients {
			if cl.Username != "expiring-alice" {
				kept = append(kept, cl)
			}
		}
		m.clients = kept
	}
	cp := make([]openvpn.ClientInfo, len(m.clients))
	copy(cp, m.clients)
	return cp, nil
}

func (m *delayedTeardownMgmt) DisconnectClient(_ context.Context, cid, user, realAddr, virtAddr string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.kills++
	if m.removeAfter > 0 {
		m.removeAt = time.Now().Add(m.removeAfter)
		return 1, nil
	}
	var kept []openvpn.ClientInfo
	killed := 0
	for _, cl := range m.clients {
		if (cid != "" && cl.ClientID == cid) || (realAddr != "" && cl.RealAddress == realAddr) {
			killed++
			continue
		}
		kept = append(kept, cl)
	}
	m.clients = kept
	return killed, nil
}

func (m *delayedTeardownMgmt) KillByTarget(_ context.Context, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.directKills = append(m.directKills, target)
	if m.closeOnDirect {
		var kept []openvpn.ClientInfo
		for _, cl := range m.clients {
			if cl.RealAddress != target {
				kept = append(kept, cl)
			}
		}
		m.clients = kept
	}
	return nil
}

func TestSessionTimeoutEnforcedAtExactDeadlineIndependentOfInterimTimer(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Radius.Enabled = true
	cfg.Radius.AuthenticationOnly = false
	cfg.OpenVPN.InterimSyncSeconds = 20 // Unaligned 20s interim timer MUST NOT delay expiry!

	rad := &barrierRadius{sessionTimout: 2}
	now := time.Now().UTC()
	mgmt := &delayedTeardownMgmt{
		clients: []openvpn.ClientInfo{
			{ClientID: "10", Username: "expiring-alice", CommonName: "expiring-alice", RealAddress: "198.51.100.10:51001", VirtualAddress: "10.8.0.10", ConnectedSince: now.Add(-45 * time.Second)},
			{ClientID: "11", Username: "unaffected-bob", CommonName: "unaffected-bob", RealAddress: "198.51.100.11:51002", VirtualAddress: "10.8.0.11", ConnectedSince: now.Add(-10 * time.Second)},
		},
	}
	p := New(cfg, st, rad, nil, mgmt)
	p.SetClosureVerifyPolicy(10, 15*time.Millisecond)

	// Start active sessions: alice has 45s pre-connect offset on ConnectedSince but only 0.2s elapsed since activation!
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-alice-exact", OpenVPNCID: "10", ClientID: "198.51.100.10:51001",
		Username: "expiring-alice", FramedIP: "10.8.0.10", SessionTimeout: 2,
	})
	st.SetSessionStartTime("sess-alice-exact", now.Add(-200*time.Millisecond))
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-bob-long", OpenVPNCID: "11", ClientID: "198.51.100.11:51002",
		Username: "unaffected-bob", FramedIP: "10.8.0.11", SessionTimeout: 3600,
	})

	// 1. Before authorized deadline (despite ConnectedSince = -45s >> 2s!), alice MUST stay connected!
	wait, err := p.EnforceSessionTimeouts(ctx)
	if err != nil {
		t.Fatalf("EnforceSessionTimeouts before deadline failed: %v", err)
	}
	if wait > 1*time.Second {
		t.Fatalf("expected deadline wakeup <= 1s, got %v", wait)
	}
	if s, _ := st.GetSessionByAcctID(ctx, "sess-alice-exact"); s.Status != store.SessionStatusActive {
		t.Fatalf("handshake time before client-connect must not prematurely expire alice, got %s", s.Status)
	}

	// 2. Once StartTime + SessionTimeout elapses (still far before InterimSyncSeconds=20!), alice disconnects immediately
	//    and bob remains unaffected!
	st.SetSessionStartTime("sess-alice-exact", time.Now().UTC().Add(-2050*time.Millisecond))
	if _, err := p.EnforceSessionTimeouts(ctx); err != nil {
		t.Fatalf("EnforceSessionTimeouts at deadline failed: %v", err)
	}
	sAlice, _ := st.GetSessionByAcctID(ctx, "sess-alice-exact")
	if sAlice.Status != store.SessionStatusStopped || sAlice.TerminateCause != "Session-Timeout" {
		t.Fatalf("expected alice stopped with Session-Timeout, got %+v", sAlice)
	}
	sBob, _ := st.GetSessionByAcctID(ctx, "sess-bob-long")
	if sBob.Status != store.SessionStatusActive {
		t.Fatalf("expected bob unaffected and active, got %+v", sBob)
	}
	rem, _ := mgmt.ListClients(ctx)
	if len(rem) != 1 || rem[0].Username != "unaffected-bob" {
		t.Fatalf("expected only bob left in management list, got %+v", rem)
	}
	foundStop := false
	for _, a := range rad.snapshot() {
		if a.SessionID == "sess-alice-exact" && a.Status == radiusclient.AcctStatusStop && a.TerminateCause == "Session-Timeout" {
			foundStop = true
		}
		if a.SessionID == "sess-bob-long" && a.Status == radiusclient.AcctStatusStop {
			t.Fatalf("must never send Stop for unaffected bob: %+v", a)
		}
	}
	if !foundStop {
		t.Fatalf("expected Accounting-Stop(Session-Timeout) for alice, got %+v", rad.snapshot())
	}
}

func TestSessionTimeoutDelayedTeardownNoPrematureStopAndSingleStopCause(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.Radius.Enabled = true
	cfg.Radius.AuthenticationOnly = false

	rad := &barrierRadius{}
	// Simulate OpenVPN 2.6.14 client-kill delayed exit (still listed for 100ms, then closed cleanly on targeted kill fallback)
	mgmt := &delayedTeardownMgmt{
		closeOnDirect: true,
		removeAfter:   10 * time.Second,
		clients: []openvpn.ClientInfo{
			{ClientID: "20", Username: "expiring-alice", CommonName: "expiring-alice", RealAddress: "198.51.100.20:51001", VirtualAddress: "10.8.0.20"},
			{ClientID: "21", Username: "unaffected-bob", CommonName: "unaffected-bob", RealAddress: "198.51.100.21:51002", VirtualAddress: "10.8.0.21"},
		},
	}
	p := New(cfg, st, rad, nil, mgmt)
	p.SetClosureVerifyPolicy(10, 15*time.Millisecond)

	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-delay", OpenVPNCID: "20", ClientID: "198.51.100.20:51001",
		Username: "expiring-alice", FramedIP: "10.8.0.20", SessionTimeout: 2,
	})
	st.SetSessionStartTime("sess-delay", time.Now().UTC().Add(-3*time.Second))
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-bob", OpenVPNCID: "21", ClientID: "198.51.100.21:51002",
		Username: "unaffected-bob", FramedIP: "10.8.0.21", SessionTimeout: 3600,
	})

	// Run EnforceSessionTimeouts concurrently with HandleDisconnect (simulating OpenVPN --client-disconnect firing mid-teardown)
	t.Setenv("untrusted_ip", "198.51.100.20")
	t.Setenv("untrusted_port", "51001")
	t.Setenv("username", "expiring-alice")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.20")
	t.Setenv("time_duration", "3")
	t.Setenv("bytes_received", "2048")
	t.Setenv("bytes_sent", "4096")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = p.EnforceSessionTimeouts(ctx)
	}()
	go func() {
		defer wg.Done()
		time.Sleep(15 * time.Millisecond)
		_ = p.HandleDisconnect(ctx)
	}()
	wg.Wait()

	sAlice, _ := st.GetSessionByAcctID(ctx, "sess-delay")
	if sAlice.Status != store.SessionStatusStopped || sAlice.TerminateCause != "Session-Timeout" {
		t.Fatalf("expected TerminateCause=Session-Timeout (never mislabeled User-Request), got %+v", sAlice)
	}
	sBob, _ := st.GetSessionByAcctID(ctx, "sess-bob")
	if sBob.Status != store.SessionStatusActive {
		t.Fatalf("expected bob unaffected, got %+v", sBob)
	}
	stopCount := 0
	for _, a := range rad.snapshot() {
		if a.SessionID == "sess-delay" && a.Status == radiusclient.AcctStatusStop {
			stopCount++
			if a.TerminateCause != "Session-Timeout" {
				t.Fatalf("Accounting-Stop must carry Session-Timeout, got %+v", a)
			}
		}
	}
	if stopCount != 1 {
		t.Fatalf("expected EXACTLY ONE Accounting-Stop for sess-delay, got %d (%+v)", stopCount, rad.snapshot())
	}
}

func TestAccountingStartStrictlyPrecedesInterimAcrossSyncTickRaces(t *testing.T) {
	ctx := context.Background()

	// Subtest A: SyncInterimSessions ticks BEFORE HandleConnect finishes startup (window 2A)
	t.Run("SyncTickBeforeHandleConnect", func(t *testing.T) {
		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.AuthPolicy = "radius_only"
		cfg.Radius.Enabled = true
		cfg.Radius.AuthenticationOnly = false

		rad := &barrierRadius{sessionTimout: 120}
		now := time.Now().UTC()
		mgmt := &delayedTeardownMgmt{
			clients: []openvpn.ClientInfo{
				{ClientID: "1", Username: "otp-alice", CommonName: "otp-alice", RealAddress: "198.51.100.41:51194", VirtualAddress: "10.8.0.41", ConnectedSince: now.Add(-1 * time.Second), BytesReceived: 1200, BytesSent: 1800},
				{ClientID: "2", Username: "active-bob", CommonName: "active-bob", RealAddress: "198.51.100.42:51194", VirtualAddress: "10.8.0.42", ConnectedSince: now.Add(-60 * time.Second), BytesReceived: 5000, BytesSent: 9000},
			},
		}
		p := New(cfg, st, rad, nil, mgmt)
		_, _ = st.StartSession(ctx, &store.Session{
			AcctSessionID: "sess-bob-live", OpenVPNCID: "2", ClientID: "198.51.100.42:51194",
			Username: "active-bob", FramedIP: "10.8.0.42", SessionTimeout: 3600,
		})

		tmp := t.TempDir()
		cred := filepath.Join(tmp, "cred-otp")
		_ = os.WriteFile(cred, []byte("otp-alice\nValidOTP!1\n"), 0600)
		t.Setenv("untrusted_ip", "198.51.100.41")
		t.Setenv("untrusted_port", "51194")
		t.Setenv("username", "otp-alice")
		t.Setenv("ifconfig_pool_remote_ip", "10.8.0.41")

		// 1. Auth commits connecting row for otp-alice
		if dec := p.EvaluateAuth(ctx, cred); !dec.Accepted {
			t.Fatalf("expected otp-alice accepted")
		}
		// 2. SyncInterimSessions ticks BEFORE HandleConnect runs!
		if err := p.SyncInterimSessions(ctx); err != nil {
			t.Fatalf("pre-connect SyncInterimSessions: %v", err)
		}
		// Verify otp-alice stayed connecting (not promoted!) and received ZERO Interim-Update
		connRows, _ := st.ListSessions(ctx, store.SessionFilter{Username: "otp-alice", Status: store.SessionStatusConnecting})
		if len(connRows) != 1 {
			t.Fatalf("otp-alice must remain connecting until HandleConnect, got %+v", connRows)
		}
		// 3. HandleConnect runs and sends Start
		if err := p.HandleConnect(ctx, filepath.Join(tmp, "ccd")); err != nil {
			t.Fatalf("HandleConnect: %v", err)
		}
		// 4. Next SyncInterimSessions tick sends Interim-Update for both otp-alice and active-bob
		if err := p.SyncInterimSessions(ctx); err != nil {
			t.Fatalf("post-connect SyncInterimSessions: %v", err)
		}
		// 5. Disconnect otp-alice
		t.Setenv("bytes_received", "4096")
		t.Setenv("bytes_sent", "8192")
		t.Setenv("time_duration", "25")
		if err := p.HandleDisconnect(ctx); err != nil {
			t.Fatalf("HandleDisconnect: %v", err)
		}

		var aliceSeq []string
		var aliceSID string
		bobInterims := 0
		for _, a := range rad.snapshot() {
			if a.Username == "otp-alice" {
				if aliceSID == "" {
					aliceSID = a.SessionID
				} else if a.SessionID != aliceSID {
					t.Fatalf("mismatched Acct-Session-Id for otp-alice: %s vs %s", aliceSID, a.SessionID)
				}
				aliceSeq = append(aliceSeq, string(a.Status))
			} else if a.Username == "active-bob" && a.Status == radiusclient.AcctStatusInterimUpdate {
				bobInterims++
			}
		}
		if len(aliceSeq) != 3 || aliceSeq[0] != "start" || aliceSeq[1] != "interim" || aliceSeq[2] != "stop" {
			t.Fatalf("expected strictly [start interim stop] for otp-alice, got %v", aliceSeq)
		}
		if bobInterims != 2 {
			t.Fatalf("expected unaffected active-bob to receive 2 Interim-Updates, got %d", bobInterims)
		}
	})

	// Subtest B: SyncInterimSessions ticks WHILE HandleConnect's Start packet is in-flight (window 2B)
	t.Run("SyncTickWhileStartInFlight", func(t *testing.T) {
		st := store.NewMemoryStore()
		cfg := config.DefaultConfig()
		cfg.AuthPolicy = "radius_only"
		cfg.Radius.Enabled = true
		cfg.Radius.AuthenticationOnly = false

		rad := &barrierRadius{
			sessionTimout: 120,
			blockOnStart:  true,
			startEntered:  make(chan struct{}),
			releaseStart:  make(chan struct{}),
		}
		mgmt := &delayedTeardownMgmt{
			clients: []openvpn.ClientInfo{
				{ClientID: "9", Username: "otp-race", CommonName: "otp-race", RealAddress: "198.51.100.49:51194", VirtualAddress: "10.8.0.49", ConnectedSince: time.Now().UTC()},
			},
		}
		p := New(cfg, st, rad, nil, mgmt)

		tmp := t.TempDir()
		cred := filepath.Join(tmp, "cred-race")
		_ = os.WriteFile(cred, []byte("otp-race\nValidOTP!1\n"), 0600)
		t.Setenv("untrusted_ip", "198.51.100.49")
		t.Setenv("untrusted_port", "51194")
		t.Setenv("username", "otp-race")
		t.Setenv("ifconfig_pool_remote_ip", "10.8.0.49")

		_ = p.EvaluateAuth(ctx, cred)

		connectDone := make(chan error, 1)
		go func() {
			connectDone <- p.HandleConnect(ctx, filepath.Join(tmp, "ccd-race"))
		}()
		<-rad.startEntered
		// While Start is in-flight (AcctStartPending == true), SyncInterimSessions MUST NOT emit Interim-Update!
		if err := p.SyncInterimSessions(ctx); err != nil {
			t.Fatalf("SyncInterimSessions mid-Start: %v", err)
		}
		close(rad.releaseStart)
		if err := <-connectDone; err != nil {
			t.Fatalf("HandleConnect failed: %v", err)
		}
		// Now Start is acknowledged -> next tick sends Interim-Update!
		if err := p.SyncInterimSessions(ctx); err != nil {
			t.Fatalf("SyncInterimSessions post-Start: %v", err)
		}
		var seq []string
		for _, a := range rad.snapshot() {
			seq = append(seq, string(a.Status))
		}
		if len(seq) != 2 || seq[0] != "start" || seq[1] != "interim" {
			t.Fatalf("expected strictly [start interim] across in-flight Start race, got %v", seq)
		}
	})
}

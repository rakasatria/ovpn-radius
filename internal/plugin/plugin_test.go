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

	// 4. Deferred auth_pending_file & auth_control_file (no OTP/OK prompt in phone_wait!)
	pendingFile := filepath.Join(tmpDir, "auth_pending")
	controlFile := filepath.Join(tmpDir, "auth_control")
	reasonFile := filepath.Join(tmpDir, "auth_failed_reason")
	if err := WriteDeferredPending(pendingFile, 65); err != nil {
		t.Fatal(err)
	}
	pb, _ := os.ReadFile(pendingFile)
	if string(pb) != "65\n\n\n" {
		t.Fatalf("expected silent 65s pending file with no OTP/OK prompt, got %q", string(pb))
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

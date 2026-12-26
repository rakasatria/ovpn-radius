//go:build screenshots

package portal

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
	"gss.co.id/ovpn-radius/internal/pki"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

const chromeBin = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

func TestCaptureScreenshots(t *testing.T) {
	outDir := filepath.Join("..", "..", "docs", "screenshots")
	if err := os.MkdirAll(outDir, 0755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	box, _ := secretbox.New("demo-screenshot-master-key-32bytes")

	// 1. Capture First-Run Setup Page
	stSetup := store.NewMemoryStore()
	cfgSetup := config.DefaultConfig()
	cfgSetup.Radius.Authentication.Server = "10.10.10.124:1812"
	cfgSetup.Radius.Accounting.Server = "10.10.10.124:1813"
	cfgSetup.ServerInfo.IpAddress = "10.10.10.123"
	srvSetup := NewServer(cfgSetup, stSetup, box, radiusclient.NewClient(cfgSetup.Radius, cfgSetup.ServerInfo), pki.NewManager(cfgSetup.PKI, cfgSetup.OpenVPN, stSetup))
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs1 := &http.Server{Handler: srvSetup.Handler()}
	go hs1.Serve(ln1)
	captureChrome(t, fmt.Sprintf("http://%s/setup", ln1.Addr().String()), filepath.Join(outDir, "setup.png"), "1440,1440")
	hs1.Close()

	// 2. Capture Populated Authenticated Portal Pages
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.SetupCompleted = true
	cfg.ServerInfo.Identifier = "OpenVPN-CE-01"
	cfg.ServerInfo.IpAddress = "10.10.10.123"
	cfg.Radius.Enabled = true
	cfg.Radius.Authentication.Server = "10.10.10.124:1812"
	cfg.Radius.Authentication.Secret = "s3cr3t"
	cfg.Radius.Accounting.Server = "10.10.10.124:1813"
	cfg.Radius.Accounting.Secret = "s3cr3t"
	cfg.Radius.Disconnect.Enabled = true
	cfg.Radius.Disconnect.ListenAddr = ":3799"
	cfg.Radius.Disconnect.Secret = "s3cr3t"
	cfg.Radius.Disconnect.AllowedClients = []string{"127.0.0.1", "10.10.10.124"}
	cfg.LDAP.Enabled = true
	cfg.LDAP.DirectoryType = "openldap"
	cfg.LDAP.URL = "ldaps://openldap.corp.local:636"
	cfg.LDAP.BaseDN = "ou=users,dc=example,dc=com"
	cfg.LDAP.BindDN = "cn=admin,dc=example,dc=com"
	cfg.LDAP.BindPassword = "ldappass"
	cfg.LDAP.GroupDN = "cn=vpn-users,ou=groups,dc=example,dc=com"
	_ = config.SaveToStore(ctx, st, box, cfg)

	adminHash, _ := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.MinCost)
	_ = st.UpsertAdminUser(ctx, "admin", string(adminHash))

	userHash, _ := bcrypt.GenerateFromPassword([]byte("vpnpass"), bcrypt.MinCost)
	alice, _ := st.CreateUser(ctx, &store.User{
		Username: "alice", PasswordHash: string(userHash), AuthSource: store.AuthSourceLocal,
		FullName: "Alice Tan", Email: "alice@example.com", Status: store.UserStatusActive, Enabled: true,
		FramedIP: "10.8.0.50", SessionTimeout: 28800, MaxSessions: 2, ClassName: "engineering",
		Notes: "Lead SRE — static VPN IP & PQC ML-DSA-65 cert",
	})
	_, _ = st.CreateUser(ctx, &store.User{
		Username: "bob", AuthSource: store.AuthSourceLDAP,
		FullName: "Bob Santoso", Email: "bob@example.com", Status: store.UserStatusActive, Enabled: true,
		FramedIP: "10.8.0.51", MaxSessions: 1, ClassName: "devops",
	})
	_, _ = st.CreateUser(ctx, &store.User{
		Username: "charlie", PasswordHash: string(userHash), AuthSource: store.AuthSourceLocal,
		FullName: "Charlie Pratama", Email: "charlie@example.com", Status: store.UserStatusDisabled, Enabled: false,
		FramedIP: "10.8.0.52", MaxSessions: 1,
	})
	archivedTime := time.Now().Add(-48 * time.Hour).UTC()
	_, _ = st.CreateUser(ctx, &store.User{
		Username: "diana.former", AuthSource: store.AuthSourceLDAP,
		FullName: "Diana Kusuma", Email: "diana@example.com", Status: store.UserStatusArchived, Enabled: false,
		ArchivedAt: &archivedTime, Notes: "Offboarded contractor — reactivate if returning",
	})

	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "6d2a49f1-82b4-4f10-a91e-100000000001", ClientID: "203.0.113.45:51420",
		Username: "alice", AuthSource: "radius", NASIP: "10.10.10.123", NASIdentifier: "OpenVPN-CE-01",
		FramedIP: "10.8.0.50", CallingStationID: "203.0.113.45", InputOctets: 148920320, OutputOctets: 512340110,
	})
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "6d2a49f1-82b4-4f10-a91e-000000000099", ClientID: "203.0.113.45:41010",
		Username: "alice", AuthSource: "radius", NASIP: "10.10.10.123", NASIdentifier: "OpenVPN-CE-01",
		FramedIP: "10.8.0.50", CallingStationID: "203.0.113.45",
	})
	_ = st.StopSession(ctx, "6d2a49f1-82b4-4f10-a91e-000000000099", 7420, 88400100, 290100400, "User-Request")
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "9c8b11e4-12a1-43a2-b78c-100000000002", ClientID: "198.51.100.77:60211",
		Username: "bob", AuthSource: "ldap", NASIP: "10.10.10.123", NASIdentifier: "OpenVPN-CE-01",
		FramedIP: "10.8.0.51", CallingStationID: "198.51.100.77", InputOctets: 42190200, OutputOctets: 118420900,
	})

	_ = st.InsertAuthLog(ctx, &store.AuthLog{Username: "charlie", AuthSource: "local", CallingStationID: "192.0.2.88", Reply: "Access-Reject", Reason: "User disabled in portal"})
	_ = st.InsertAuthLog(ctx, &store.AuthLog{Username: "bob", AuthSource: "ldap", CallingStationID: "198.51.100.77", Reply: "Access-Accept", Reason: "Authenticated via ldap"})
	_ = st.InsertAuthLog(ctx, &store.AuthLog{Username: "alice", AuthSource: "radius", CallingStationID: "203.0.113.45", Reply: "Access-Accept", Reason: "Authenticated via radius"})

	_, _ = st.CreateNASClient(ctx, &store.NASClient{
		Name: "ovpn-edge-sg-01", IPAddress: "10.10.10.123", Secret: "s3cr3t", CoAPort: 3799,
		Description: "Primary OpenVPN CE PQC Gateway (Singapore)", Enabled: true,
	})
	_, _ = st.CreateNASClient(ctx, &store.NASClient{
		Name: "ovpn-edge-jkt-02", IPAddress: "10.10.20.123", Secret: "s3cr3t", CoAPort: 3799,
		Description: "Secondary OpenVPN CE PQC Gateway (Jakarta)", Enabled: true,
	})

	pkiMgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, st)
	if _, err := pkiMgr.InitCA(ctx, "OpenVPN PQC Root CA", "ML-DSA-65", 3650); err != nil {
		t.Fatal(err)
	}
	_, _ = pkiMgr.IssueCertificate(ctx, store.CertTypeServer, "vpn.example.com", "", nil, "ML-DSA-65", []string{"vpn.example.com", "10.10.10.123"}, 825)
	aliceID := alice.ID
	_, _ = pkiMgr.IssueCertificate(ctx, store.CertTypeClient, "alice", "alice", &aliceID, "ML-DSA-65", nil, 825)
	_, _ = pkiMgr.IssueCertificate(ctx, store.CertTypeClient, "bob", "bob", nil, "ML-DSA-87", nil, 825)

	srv := NewServer(cfg, st, box, radiusclient.NewClient(cfg.Radius, cfg.ServerInfo), pkiMgr)
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	cookieVal := loginCookie(t, srv.Handler())
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookieVal})
		srv.Handler().ServeHTTP(w, r)
	})
	hs2 := &http.Server{Handler: wrapped}
	go hs2.Serve(ln2)
	defer hs2.Close()

	base := fmt.Sprintf("http://%s", ln2.Addr().String())
	captureChrome(t, base+"/ui/overview", filepath.Join(outDir, "overview.png"), "1440,920")
	captureChrome(t, base+"/ui/users?status=non_archived", filepath.Join(outDir, "users.png"), "1440,860")
	captureChrome(t, fmt.Sprintf("%s/ui/users/%d", base, alice.ID), filepath.Join(outDir, "client-detail.png"), "1440,1520")
	captureChrome(t, base+"/ui/users?status=archived", filepath.Join(outDir, "users-archived.png"), "1440,820")
	captureChrome(t, base+"/ui/sessions?status=active", filepath.Join(outDir, "sessions-rfc5176.png"), "1440,880")
	captureChrome(t, base+"/ui/pki", filepath.Join(outDir, "pki-pqc.png"), "1440,1120")
	captureChrome(t, base+"/ui/ldap", filepath.Join(outDir, "ldap.png"), "1440,1040")
}

func loginCookie(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: h}
	go s.Serve(ln)
	defer s.Close()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.PostForm(fmt.Sprintf("http://%s/login", ln.Addr().String()), url.Values{
		"username": {"admin"},
		"password": {"admin123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookieName {
			return ck.Value
		}
	}
	t.Fatal("no session cookie returned")
	return ""
}

func captureChrome(t *testing.T, targetURL, outPath, winSize string) {
	t.Helper()
	cmd := exec.Command(chromeBin,
		"--headless=new",
		"--disable-gpu",
		"--hide-scrollbars",
		"--window-size="+winSize,
		"--screenshot="+outPath,
		targetURL,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("chrome capture %s failed: %v\n%s", targetURL, err, string(out))
	}
	t.Logf("Captured %s", outPath)
}

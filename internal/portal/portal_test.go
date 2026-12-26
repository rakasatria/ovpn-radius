package portal

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/pki"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

type portalMockKiller struct {
	mu      sync.Mutex
	tunnels map[string]openvpn.ClientInfo
}

func (k *portalMockKiller) DisconnectClient(_ context.Context, cid, username, realAddr, framedIP string) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	killed := 0
	for id, cl := range k.tunnels {
		if (cid != "" && id != cid) || (realAddr != "" && cl.RealAddress != realAddr) || (framedIP != "" && cl.VirtualAddress != framedIP) || (username != "" && cl.Username != username) {
			continue
		}
		delete(k.tunnels, id)
		killed++
	}
	return killed, nil
}

func (k *portalMockKiller) ListClients(_ context.Context) ([]openvpn.ClientInfo, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]openvpn.ClientInfo, 0, len(k.tunnels))
	for _, cl := range k.tunnels {
		out = append(out, cl)
	}
	return out, nil
}

func TestPortalSetupSecurityArchiveReactivateAndConfirmedRFC5176Disconnect(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	box, _ := secretbox.New("test-master-key-portal-32-bytes!!")
	cfg := config.DefaultConfig()
	cfg.Radius.Disconnect.Enabled = true
	cfg.Radius.Disconnect.Secret = "das-secret"
	cfg.Radius.Disconnect.AllowedClients = []string{"127.0.0.1"}

	killer := &portalMockKiller{tunnels: map[string]openvpn.ClientInfo{}}

	dasConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dasConn.Close()
	das := radiusclient.NewDASServer(cfg.Radius.Disconnect, cfg.ServerInfo, st, killer, nil)
	go das.Serve(dasConn)
	defer das.Shutdown(ctx)

	pkiMgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, st)
	srv := NewServer(cfg, st, box, radiusclient.NewClient(cfg.Radius, cfg.ServerInfo), pkiMgr)
	srv.SetLocalDASAddr(dasConn.LocalAddr().String())
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	httpClient := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	// 1. First-run root redirects to /setup
	resp, err := httpClient.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/setup" {
		t.Fatalf("expected redirect to /setup, got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. Cross-origin CSRF POST must be rejected with 403!
	csrfReq, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader("admin_username=evil"))
	csrfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfReq.Header.Set("Origin", "https://attacker.example")
	csrfResp, err := httpClient.Do(csrfReq)
	if err != nil || csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-origin POST, got status=%v err=%v", csrfResp.StatusCode, err)
	}

	// 3. Submit valid Initial Setup form
	form := url.Values{
		"admin_username":      {"admin"},
		"admin_password":      {"StrongPass123!"},
		"nas_identifier":      {"OpenVPN-CE-01"},
		"nas_ip":              {"10.10.10.123"},
		"auth_policy":         {"radius_only"},
		"radius_enabled":      {"on"},
		"radius_mfa_mode":     {"phone_wait"},
		"radius_auth_server":  {"10.10.10.124:1812"},
		"radius_auth_secret":  {"rad-secret"},
		"das_enabled":         {"on"},
		"das_listen_addr":     {":3799"},
		"das_secret":          {"das-secret"},
		"das_allowed_clients": {"127.0.0.1"},
	}
	setupReq, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader(form.Encode()))
	setupReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	setupReq.Header.Set("HX-Request", "true")
	resp, err = httpClient.Do(setupReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("HX-Redirect") != "/ui/overview" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("setup failed: status=%d hx=%s body=%s", resp.StatusCode, resp.Header.Get("HX-Redirect"), string(body))
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on response")
	}
	cookie := resp.Cookies()[0]

	doReq := func(method, path string, formVals url.Values) (*http.Response, string) {
		var body io.Reader
		if formVals != nil {
			body = strings.NewReader(formVals.Encode())
		}
		req, _ := http.NewRequest(method, ts.URL+path, body)
		req.AddCookie(cookie)
		req.Header.Set("HX-Request", "true")
		if formVals != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		r, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, string(b)
	}

	// 4. Verify NAS secrets are NEVER leaked in GET /api/nas!
	_, _ = st.CreateNASClient(ctx, &store.NASClient{Name: "edge-1", IPAddress: "10.10.10.123", Secret: "TOP-SECRET-NAS", CoAPort: 3799, Enabled: true})
	nasReq, _ := http.NewRequest("GET", ts.URL+"/api/nas", nil)
	nasReq.AddCookie(cookie)
	nasResp, _ := httpClient.Do(nasReq)
	nasBody, _ := io.ReadAll(nasResp.Body)
	if strings.Contains(string(nasBody), "TOP-SECRET-NAS") {
		t.Fatalf("NAS secret leaked in GET /api/nas response!")
	}

	// 5. Create User -> Disable -> Archive -> Make Active Again -> Client Detail View
	doReq("POST", "/ui/users", url.Values{
		"username":    {"alice"},
		"auth_source": {"local"},
		"password":    {"alice12345"},
		"full_name":   {"Alice Tan"},
		"framed_ip":   {"10.8.0.50"},
	})
	u, err := st.GetUserByUsername(ctx, "alice")
	if err != nil || u.Status != store.UserStatusActive {
		t.Fatalf("expected active alice, got %+v err=%v", u, err)
	}

	// Disable -> Archive -> Make Active Again
	userPath := fmt.Sprintf("/ui/users/%d", u.ID)
	doReq("POST", userPath+"/disable", nil)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if u.Status != store.UserStatusDisabled || u.Enabled {
		t.Fatalf("expected disabled status, got %+v", u)
	}
	doReq("POST", userPath+"/archive", nil)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if u.Status != store.UserStatusArchived || u.ArchivedAt == nil {
		t.Fatalf("expected archived status, got %+v", u)
	}
	doReq("POST", userPath+"/activate?status=archived", nil)
	u, _ = st.GetUserByUsername(ctx, "alice")
	if u.Status != store.UserStatusActive || !u.Enabled || u.ArchivedAt != nil {
		t.Fatalf("expected reactivated user alice, got %+v", u)
	}

	// Client detail page
	_, detailHTML := doReq("GET", userPath, nil)
	for _, want := range []string{"Disable VPN", "Client Profile", "Client PQC Certificates", "Connection History", "Client Authentication Logs"} {
		if !strings.Contains(detailHTML, want) {
			t.Fatalf("client detail page missing %q", want)
		}
	}

	// 6. Live session + Confirmed RFC 5176 Disconnect -> Disconnect-ACK + bob stays connected!
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-portal-alice", OpenVPNCID: "20", Username: "alice", FramedIP: "10.8.0.50", ClientID: "203.0.113.5:55555",
	})
	_, _ = st.StartSession(ctx, &store.Session{
		AcctSessionID: "sess-portal-bob", OpenVPNCID: "21", Username: "bob", FramedIP: "10.8.0.51", ClientID: "203.0.113.6:55556",
	})
	killer.mu.Lock()
	killer.tunnels["20"] = openvpn.ClientInfo{ClientID: "20", Username: "alice", RealAddress: "203.0.113.5:55555", VirtualAddress: "10.8.0.50"}
	killer.tunnels["21"] = openvpn.ClientInfo{ClientID: "21", Username: "bob", RealAddress: "203.0.113.6:55556", VirtualAddress: "10.8.0.51"}
	killer.mu.Unlock()

	_, sessHTML := doReq("POST", "/ui/sessions/disconnect", url.Values{
		"acct_session_id": {"sess-portal-alice"},
		"username":        {"alice"},
		"framed_ip":       {"10.8.0.50"},
	})
	if !strings.Contains(sessHTML, "Disconnect-ACK") {
		t.Fatalf("expected confirmed Disconnect-ACK in UI response, got: %s", sessHTML)
	}
	remaining, _ := killer.ListClients(ctx)
	if len(remaining) != 1 || remaining[0].Username != "bob" {
		t.Fatalf("expected bob to remain connected after alice disconnect, got %+v", remaining)
	}
}

package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/pki"
	"gss.co.id/ovpn-radius/internal/plugin"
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
		"admin_username":         {"admin"},
		"admin_password":         {"StrongPass123!"},
		"admin_password_confirm": {"StrongPass123!"},
		"nas_identifier":         {"OpenVPN-CE-01"},
		"nas_ip":                 {"10.10.10.123"},
		"auth_policy":            {"radius_only"},
		"radius_enabled":         {"on"},
		"radius_mfa_mode":        {"phone_wait"},
		"radius_auth_server":     {"10.10.10.124:1812"},
		"radius_auth_secret":     {"rad-secret"},
		"das_enabled":            {"on"},
		"das_listen_addr":        {":3799"},
		"das_secret":             {"das-secret"},
		"das_allowed_clients":    {"127.0.0.1"},
	}
	setupReq, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader(form.Encode()))
	setupReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	setupReq.Header.Set("HX-Request", "true")
	resp, err = httpClient.Do(setupReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("HX-Redirect") != "/ui/overview?setup=complete" {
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

func TestGuidedSetupValidationNoSecretEchoAndPreservesExistingAdmins(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	box, _ := secretbox.New("setup-wizard-test-master-key-32bytes")
	cfg := config.DefaultConfig()
	srv := NewServer(cfg, st, box, radiusclient.NewClient(cfg.Radius, cfg.ServerInfo), pki.NewManager(cfg.PKI, cfg.OpenVPN, st))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. GET /setup shows guided wizard with explicit Create portal administrator & readiness (no static ENV badges)
	resp, err := client.Get(ts.URL + "/setup")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(bodyBytes)
	for _, want := range []string{"Create portal administrator", "Step 1 of 4", "Approve on phone", "Verification code"} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /setup missing %q", want)
		}
	}
	if strings.Contains(body, "ENV 1/2") || strings.Contains(body, "ENV 2/2") {
		t.Fatalf("GET /setup should show actual readiness, not static ENV badges")
	}

	// 2. Submit missing username + mismatched password + secrets -> 400, inline errors, preserves non-secret edits, NEVER echoes secrets!
	const secretPw = "NeverEchoAdminPass!88"
	const secretRad = "NeverEchoRadiusSec!77"
	badForm := url.Values{
		"admin_username":         {""},
		"admin_password":         {secretPw},
		"admin_password_confirm": {"DifferentPass!99"},
		"nas_identifier":         {"Custom-Gateway-09"},
		"nas_ip":                 {"10.20.30.40"},
		"radius_auth_secret":     {secretRad},
	}
	reqBad, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader(badForm.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badResp, err := client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	badBodyBytes, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	badBody := string(badBodyBytes)
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid setup, got %d", badResp.StatusCode)
	}
	if !strings.Contains(badBody, "Enter a portal administrator username.") || !strings.Contains(badBody, "Passwords do not match.") {
		t.Fatalf("expected inline validation errors for missing username and mismatched password")
	}
	if !strings.Contains(badBody, "Custom-Gateway-09") || !strings.Contains(badBody, "10.20.30.40") {
		t.Fatalf("expected non-secret edits to be preserved on validation error")
	}
	for _, forbidden := range []string{secretPw, "DifferentPass!99", secretRad} {
		if strings.Contains(badBody, forbidden) {
			t.Fatalf("SECRET ECHOED IN SETUP ERROR RESPONSE: %q", forbidden)
		}
	}

	// 3. Complete valid setup
	goodForm := url.Values{
		"admin_username":         {"ops-lead"},
		"admin_password":         {"LeadStrongPass!2026"},
		"admin_password_confirm": {"LeadStrongPass!2026"},
		"nas_identifier":         {"Custom-Gateway-09"},
		"nas_ip":                 {"10.20.30.40"},
		"auth_policy":            {"radius_only"},
		"radius_mfa_mode":        {"phone_wait"},
		"radius_auth_timeout":    {"65"},
	}
	reqGood, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader(goodForm.Encode()))
	reqGood.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodResp, err := client.Do(reqGood)
	if err != nil {
		t.Fatal(err)
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusSeeOther || goodResp.Header.Get("Location") != "/ui/overview?setup=complete" {
		t.Fatalf("expected redirect to /ui/overview?setup=complete, got %d %s", goodResp.StatusCode, goodResp.Header.Get("Location"))
	}
	leadCookie := goodResp.Cookies()[0]

	// 4. Existing install MUST be protected from repeated bootstrap (GET redirects, POST 403)
	reGet, _ := client.Get(ts.URL + "/setup")
	if reGet.StatusCode != http.StatusSeeOther || reGet.Header.Get("Location") != "/login" {
		t.Fatalf("expected unauthenticated GET /setup after bootstrap to redirect to /login, got %d %s", reGet.StatusCode, reGet.Header.Get("Location"))
	}
	rePostReq, _ := http.NewRequest("POST", ts.URL+"/setup", strings.NewReader(goodForm.Encode()))
	rePostReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rePost, _ := client.Do(rePostReq)
	if rePost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on repeated POST /setup, got %d", rePost.StatusCode)
	}

	// 5. General /ui/setup config save MUST NEVER create or overwrite admin accounts!
	origAdmin, err := st.GetAdminByUsername(ctx, "ops-lead")
	if err != nil {
		t.Fatalf("expected ops-lead admin: %v", err)
	}
	saveCfgForm := url.Values{
		"admin_username":         {"hijack-admin"},
		"admin_password":         {"HijackPass!9999"},
		"admin_password_confirm": {"HijackPass!9999"},
		"nas_identifier":         {"Updated-GW-10"},
		"nas_ip":                 {"10.20.30.41"},
		"auth_policy":            {"radius_only"},
	}
	saveReq, _ := http.NewRequest("POST", ts.URL+"/ui/setup", strings.NewReader(saveCfgForm.Encode()))
	saveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	saveReq.AddCookie(leadCookie)
	saveResp, err := client.Do(saveReq)
	if err != nil {
		t.Fatal(err)
	}
	saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /ui/setup save, got %d", saveResp.StatusCode)
	}
	if _, err := st.GetAdminByUsername(ctx, "hijack-admin"); err == nil {
		t.Fatalf("general /ui/setup save MUST NOT create a new admin account!")
	}
	afterAdmin, _ := st.GetAdminByUsername(ctx, "ops-lead")
	if afterAdmin.PasswordHash != origAdmin.PasswordHash || afterAdmin.SessionVersion != origAdmin.SessionVersion {
		t.Fatalf("general /ui/setup save MUST NOT overwrite existing admin credentials or session version!")
	}
}

func TestAdminLifecycleSessionInvalidationConcurrencyLastAdminAndAudit(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	box, _ := secretbox.New("admin-lifecycle-master-key-32bytes")
	cfg := config.DefaultConfig()
	cfg.SetupCompleted = true

	// Seed an existing legacy-upgraded admin (simulating preserved existing admin & credentials on upgrade)
	legacyHash, _ := bcrypt.GenerateFromPassword([]byte("LegacyAdminPass!1"), bcrypt.MinCost)
	if err := st.EnsureAdminUser(ctx, "primary-admin", string(legacyHash)); err != nil {
		t.Fatalf("EnsureAdminUser failed: %v", err)
	}

	srv := NewServer(cfg, st, box, radiusclient.NewClient(cfg.Radius, cfg.ServerInfo), pki.NewManager(cfg.PKI, cfg.OpenVPN, st))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	loginAs := func(u, pw string) (*http.Response, *http.Cookie) {
		f := url.Values{"username": {u}, "password": {pw}}
		req, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var ck *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookieName {
				ck = c
			}
		}
		return resp, ck
	}

	checkAPI := func(ck *http.Cookie) int {
		req, _ := http.NewRequest("GET", ts.URL+"/api/me", nil)
		if ck != nil {
			req.AddCookie(ck)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Existing preserved admin can log in immediately
	r1, primaryCookie := loginAs("primary-admin", "LegacyAdminPass!1")
	if r1.StatusCode != http.StatusSeeOther || primaryCookie == nil {
		t.Fatalf("preserved admin login failed: status=%d", r1.StatusCode)
	}
	if code := checkAPI(primaryCookie); code != http.StatusOK {
		t.Fatalf("expected 200 for primary-admin /api/me, got %d", code)
	}

	// 2. Reject mismatched password & duplicate username when creating a second admin
	postUI := func(ck *http.Cookie, path string, vals url.Values) (int, string) {
		var body io.Reader
		if vals != nil {
			body = strings.NewReader(vals.Encode())
		}
		req, _ := http.NewRequest("POST", ts.URL+path, body)
		req.AddCookie(ck)
		req.Header.Set("HX-Request", "true")
		if vals != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	const ops2Secret = "OpsTwoInitialPass!22"
	code, htmlErr := postUI(primaryCookie, "/ui/admins", url.Values{
		"username":         {"ops2"},
		"role":             {"admin"},
		"password":         {ops2Secret},
		"password_confirm": {"WrongConfirm!22"},
	})
	if code != http.StatusBadRequest || strings.Contains(htmlErr, ops2Secret) {
		t.Fatalf("expected 400 and no secret echo on mismatched confirm, got code=%d", code)
	}

	// Create ops2 cleanly
	code, _ = postUI(primaryCookie, "/ui/admins", url.Values{
		"username":         {"ops2"},
		"role":             {"admin"},
		"password":         {ops2Secret},
		"password_confirm": {ops2Secret},
	})
	if code != http.StatusOK {
		t.Fatalf("expected 200 creating ops2, got %d", code)
	}

	// Duplicate creation (case-insensitive OPS2) MUST be rejected with 409!
	dupCode, _ := postUI(primaryCookie, "/ui/admins", url.Values{
		"username":         {"OPS2"},
		"role":             {"admin"},
		"password":         {"AnotherPass!33"},
		"password_confirm": {"AnotherPass!33"},
	})
	if dupCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate admin OPS2, got %d", dupCode)
	}

	// 3. Second admin logs in
	r2, ops2Cookie1 := loginAs("ops2", ops2Secret)
	if r2.StatusCode != http.StatusSeeOther || ops2Cookie1 == nil {
		t.Fatalf("expected ops2 login success, got %d", r2.StatusCode)
	}
	if checkAPI(ops2Cookie1) != http.StatusOK {
		t.Fatalf("expected ops2 session active")
	}
	ops2Rec, _ := st.GetAdminByUsername(ctx, "ops2")
	primaryRec, _ := st.GetAdminByUsername(ctx, "primary-admin")

	// 4. Prevent self-lockout: primary-admin cannot disable itself!
	selfCode, _ := postUI(primaryCookie, fmt.Sprintf("/ui/admins/%d/disable", primaryRec.ID), nil)
	if selfCode != http.StatusConflict {
		t.Fatalf("expected 409 preventing self-lockout, got %d", selfCode)
	}

	// 5. Reset ops2 password -> invalidates ops2Cookie1 immediately!
	const ops2NewSecret = "OpsTwoRotatedPass!44"
	rstCode, _ := postUI(primaryCookie, fmt.Sprintf("/ui/admins/%d/password", ops2Rec.ID), url.Values{
		"password":         {ops2NewSecret},
		"password_confirm": {ops2NewSecret},
	})
	if rstCode != http.StatusOK {
		t.Fatalf("expected 200 resetting ops2 password, got %d", rstCode)
	}
	if checkAPI(ops2Cookie1) != http.StatusUnauthorized {
		t.Fatalf("ops2 session MUST be immediately invalidated after password reset!")
	}
	// Sign in fresh with new password
	r2New, ops2Cookie2 := loginAs("ops2", ops2NewSecret)
	if r2New.StatusCode != http.StatusSeeOther || ops2Cookie2 == nil {
		t.Fatalf("expected ops2 login with rotated password, got %d", r2New.StatusCode)
	}

	// 6. Disable ops2 -> invalidates ops2Cookie2 immediately AND blocks new logins!
	disCode, _ := postUI(primaryCookie, fmt.Sprintf("/ui/admins/%d/disable", ops2Rec.ID), nil)
	if disCode != http.StatusOK {
		t.Fatalf("expected 200 disabling ops2, got %d", disCode)
	}
	if checkAPI(ops2Cookie2) != http.StatusUnauthorized {
		t.Fatalf("ops2 active session MUST be immediately invalidated on disable!")
	}
	rDisabled, _ := loginAs("ops2", ops2NewSecret)
	if rDisabled.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled admin MUST NOT be allowed to log in, got %d", rDisabled.StatusCode)
	}

	// 7. Re-enable ops2 -> old ops2Cookie2 MUST STILL BE INVALID (no automatic restoration), fresh login works!
	enCode, _ := postUI(primaryCookie, fmt.Sprintf("/ui/admins/%d/enable", ops2Rec.ID), nil)
	if enCode != http.StatusOK {
		t.Fatalf("expected 200 re-enabling ops2, got %d", enCode)
	}
	if checkAPI(ops2Cookie2) != http.StatusUnauthorized {
		t.Fatalf("re-enabling ops2 MUST NEVER automatically restore pre-disable session!")
	}
	rFresh, ops2Cookie3 := loginAs("ops2", ops2NewSecret)
	if rFresh.StatusCode != http.StatusSeeOther || ops2Cookie3 == nil || checkAPI(ops2Cookie3) != http.StatusOK {
		t.Fatalf("expected re-enabled ops2 to sign in fresh")
	}

	// 8. Concurrent last-active-admin race test: primary-admin disables ops2 while ops2 simultaneously disables primary-admin!
	// Exactly ONE must succeed and ONE must fail with 409 Conflict — NEVER leaving 0 active admins!
	var wg sync.WaitGroup
	var codeA, codeB int
	wg.Add(2)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/admins/%d/disable", ts.URL, ops2Rec.ID), bytes.NewReader(nil))
		req.AddCookie(primaryCookie)
		resp, err := client.Do(req)
		if err == nil {
			codeA = resp.StatusCode
			resp.Body.Close()
		}
	}()
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/admins/%d/disable", ts.URL, primaryRec.ID), bytes.NewReader(nil))
		req.AddCookie(ops2Cookie3)
		resp, err := client.Do(req)
		if err == nil {
			codeB = resp.StatusCode
			resp.Body.Close()
		}
	}()
	wg.Wait()

	allAdmins, _ := st.ListAdmins(ctx, "")
	activeAfter := 0
	for _, a := range allAdmins {
		if a.Status == store.AdminStatusActive {
			activeAfter++
		}
	}
	if activeAfter < 1 {
		t.Fatalf("CONCURRENT RACE VIOLATION: 0 active admins remain! (codeA=%d codeB=%d)", codeA, codeB)
	}
	if !((codeA == http.StatusOK && (codeB == http.StatusConflict || codeB == http.StatusUnauthorized)) ||
		(codeB == http.StatusOK && (codeA == http.StatusConflict || codeA == http.StatusUnauthorized))) {
		t.Fatalf("expected exactly one concurrent disable to win and one to be rejected, got codeA=%d codeB=%d", codeA, codeB)
	}

	// 9. Audit logs MUST record actor, target, action, result, timestamp, and NEVER contain any password/secret!
	auditLogs, err := st.ListAdminAuditLogs(ctx, "", 100)
	if err != nil || len(auditLogs) < 5 {
		t.Fatalf("expected admin audit logs, got len=%d err=%v", len(auditLogs), err)
	}
	auditJSON, _ := json.Marshal(auditLogs)
	auditStr := string(auditJSON)
	for _, secret := range []string{"LegacyAdminPass!1", ops2Secret, ops2NewSecret, "WrongConfirm!22"} {
		if strings.Contains(auditStr, secret) {
			t.Fatalf("SECRET LEAKED IN ADMIN AUDIT LOG: %q", secret)
		}
	}
	foundCreate, foundReset, foundDisable, foundEnable := false, false, false, false
	for _, l := range auditLogs {
		if l.Action == "admin.create" && l.TargetUsername == "ops2" && l.Result == "success" {
			foundCreate = true
		}
		if l.Action == "admin.password_reset" && l.TargetUsername == "ops2" && l.Result == "success" {
			foundReset = true
		}
		if l.Action == "admin.disable" && l.TargetUsername == "ops2" && l.Result == "success" {
			foundDisable = true
		}
		if l.Action == "admin.enable" && l.TargetUsername == "ops2" && l.Result == "success" {
			foundEnable = true
		}
	}
	if !foundCreate || !foundReset || !foundDisable || !foundEnable {
		t.Fatalf("missing expected admin audit entries: create=%v reset=%v disable=%v enable=%v", foundCreate, foundReset, foundDisable, foundEnable)
	}
}

type faultInjectingStore struct {
	*store.MemoryStore
	failBootstrap bool
	failAudit     bool
	failOverview  bool
}

func (f *faultInjectingStore) BootstrapFirstAdmin(ctx context.Context, username, passwordHash, role, settingKey, settingValue string) (*store.AdminUser, error) {
	if f.failBootstrap {
		return nil, errors.New("synthetic transaction failure")
	}
	return f.MemoryStore.BootstrapFirstAdmin(ctx, username, passwordHash, role, settingKey, settingValue)
}

func (f *faultInjectingStore) InsertAdminAuditLog(ctx context.Context, entry *store.AdminAuditLog) error {
	if f.failAudit {
		return errors.New("synthetic audit write failure")
	}
	return f.MemoryStore.InsertAdminAuditLog(ctx, entry)
}

func (f *faultInjectingStore) GetDashboardStats(ctx context.Context) (*store.DashboardStats, error) {
	if f.failOverview {
		return nil, errors.New("synthetic stats read failure")
	}
	return f.MemoryStore.GetDashboardStats(ctx)
}

func (f *faultInjectingStore) ListSessions(ctx context.Context, filter store.SessionFilter) ([]store.Session, error) {
	if f.failOverview {
		return nil, errors.New("synthetic sessions read failure")
	}
	return f.MemoryStore.ListSessions(ctx, filter)
}

func (f *faultInjectingStore) ListAuthLogs(ctx context.Context, username string, limit int) ([]store.AuthLog, error) {
	if f.failOverview {
		return nil, errors.New("synthetic logs read failure")
	}
	return f.MemoryStore.ListAuthLogs(ctx, username, limit)
}

func (f *faultInjectingStore) ListAdmins(ctx context.Context, search string) ([]store.AdminUser, error) {
	if f.failOverview {
		return nil, errors.New("synthetic admins read failure")
	}
	return f.MemoryStore.ListAdmins(ctx, search)
}

func newTestPortal(st store.Store) (*Server, *config.Config) {
	cfg := config.DefaultConfig()
	cfg.ServerInfo.Identifier = "ovpn-test"
	cfg.ServerInfo.IpAddress = "127.0.0.1"
	box, _ := secretbox.New("qa-round-1-test-master-key-32bytes")
	srv := NewServer(cfg, st, box, radiusclient.NewClient(cfg.Radius, cfg.ServerInfo), pki.NewManager(cfg.PKI, cfg.OpenVPN, st))
	return srv, cfg
}

func TestSetupWizardRejectsPrematureStepSubmitAndCompletesOnStep4(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	srv, _ := newTestPortal(st)
	h := srv.Handler()

	// Simulating Enter pressed on Step 1 of wizard MUST NOT persist config or create admin!
	formStep1 := url.Values{
		"wizard_mode":            {"1"},
		"wizard_step":            {"1"},
		"wizard_confirmed":       {"0"},
		"admin_username":         {"ops-first"},
		"admin_password":         {"FirstPass!99"},
		"admin_password_confirm": {"FirstPass!99"},
		"nas_identifier":         {"ovpn-test"},
		"nas_ip":                 {"127.0.0.1"},
	}
	req := httptest.NewRequest("POST", "/setup", strings.NewReader(formStep1.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on premature wizard step 1 submit, got %d", rec.Code)
	}
	if rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("must NOT redirect to overview on premature step 1 submit")
	}
	if has, _ := st.HasAdminUser(ctx); has {
		t.Fatalf("premature step 1 submit must NOT create admin user")
	}
	if srv.getConfig().SetupCompleted {
		t.Fatalf("premature step 1 submit must NOT mark SetupCompleted")
	}

	// Explicit reviewed Step 4 submit succeeds!
	formStep4 := url.Values{
		"wizard_mode":            {"1"},
		"wizard_step":            {"4"},
		"wizard_confirmed":       {"1"},
		"admin_username":         {"ops-first"},
		"admin_password":         {"FirstPass!99"},
		"admin_password_confirm": {"FirstPass!99"},
		"nas_identifier":         {"ovpn-test"},
		"nas_ip":                 {"127.0.0.1"},
	}
	req4 := httptest.NewRequest("POST", "/setup", strings.NewReader(formStep4.Encode()))
	req4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req4.Header.Set("HX-Request", "true")
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK || rec4.Header().Get("HX-Redirect") != "/ui/overview?setup=complete" {
		t.Fatalf("expected Step 4 completion redirect, got code=%d redir=%q", rec4.Code, rec4.Header().Get("HX-Redirect"))
	}
	if has, _ := st.HasAdminUser(ctx); !has || !srv.getConfig().SetupCompleted {
		t.Fatalf("expected admin created and SetupCompleted=true after Step 4 submit")
	}
}

func TestFirstRunSetupFailureRollbackAndRetry(t *testing.T) {
	ctx := context.Background()
	st := &faultInjectingStore{MemoryStore: store.NewMemoryStore(), failBootstrap: true}
	srv, _ := newTestPortal(st)
	h := srv.Handler()

	form := url.Values{
		"admin_username":         {"first-admin"},
		"admin_password":         {"StrongFirst!1"},
		"admin_password_confirm": {"StrongFirst!1"},
		"nas_identifier":         {"ovpn-test"},
		"nas_ip":                 {"127.0.0.1"},
	}
	req := httptest.NewRequest("POST", "/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected failure response when BootstrapFirstAdmin fails, got %d", rec.Code)
	}
	if has, _ := st.HasAdminUser(ctx); has {
		t.Fatalf("failed setup must leave zero admins")
	}
	if srv.getConfig().SetupCompleted {
		t.Fatalf("failed setup must NOT mark in-memory SetupCompleted=true")
	}
	if _, err := st.GetSetting(ctx, config.SettingKeyRuntime); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed setup must NOT persist runtime_config, got err=%v", err)
	}

	// Retry succeeds once DB recovers, and subsequent setup attempt is blocked (403)
	st.failBootstrap = false
	reqRetry := httptest.NewRequest("POST", "/setup", strings.NewReader(form.Encode()))
	reqRetry.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRetry := httptest.NewRecorder()
	h.ServeHTTP(recRetry, reqRetry)
	if recRetry.Code != http.StatusSeeOther {
		t.Fatalf("expected retry POST /setup to succeed with 303, got %d body=%s", recRetry.Code, recRetry.Body.String())
	}
	reqAgain := httptest.NewRequest("POST", "/setup", strings.NewReader(form.Encode()))
	reqAgain.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recAgain := httptest.NewRecorder()
	h.ServeHTTP(recAgain, reqAgain)
	if recAgain.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on repeated setup after completion, got %d", recAgain.Code)
	}
}

func TestLegacySamAndsamPortalLoginIsolationAndManagement(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	hUpper, _ := bcrypt.GenerateFromPassword([]byte("UpperSamPass!1"), bcrypt.MinCost)
	hLower, _ := bcrypt.GenerateFromPassword([]byte("LowerSamPass!2"), bcrypt.MinCost)
	_, _ = st.SeedLegacyAdmin(ctx, "Sam", string(hUpper), "admin", store.AdminStatusActive)
	samLower, _ := st.SeedLegacyAdmin(ctx, "sam", string(hLower), "admin", store.AdminStatusActive)

	srv, _ := newTestPortal(st)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	login := func(u, p string) (int, *http.Cookie) {
		resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {u}, "password": {p}})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var ck *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookieName {
				ck = c
			}
		}
		return resp.StatusCode, ck
	}
	me := func(ck *http.Cookie) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/me", nil)
		req.AddCookie(ck)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]string
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m["username"]
	}

	cU, ckUpper := login("Sam", "UpperSamPass!1")
	cL, ckLower := login("sam", "LowerSamPass!2")
	if cU != http.StatusSeeOther || cL != http.StatusSeeOther {
		t.Fatalf("expected both Sam and sam logins to succeed, got %d/%d", cU, cL)
	}
	if code, who := me(ckUpper); code != 200 || who != "Sam" {
		t.Fatalf("expected Sam cookie identity Sam, got code=%d who=%q", code, who)
	}
	if code, who := me(ckLower); code != 200 || who != "sam" {
		t.Fatalf("expected sam cookie identity sam, got code=%d who=%q", code, who)
	}
	// Ambiguous SAM and cross-passwords MUST fail
	if code, _ := login("SAM", "UpperSamPass!1"); code != http.StatusUnauthorized {
		t.Fatalf("ambiguous SAM login must fail, got %d", code)
	}
	if code, _ := login("Sam", "LowerSamPass!2"); code != http.StatusUnauthorized {
		t.Fatalf("Sam must NOT accept sam's password, got %d", code)
	}

	// Sam resets sam's password -> sam's cookie invalidated, Sam's cookie stays valid AND is NOT overwritten!
	body := `{"password":"NewLowerPass!3","password_confirm":"NewLowerPass!3"}`
	reqRst, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/admins/%d/password", ts.URL, samLower.ID), strings.NewReader(body))
	reqRst.Header.Set("Content-Type", "application/json")
	reqRst.AddCookie(ckUpper)
	respRst, _ := client.Do(reqRst)
	respRst.Body.Close()
	if respRst.StatusCode != http.StatusOK {
		t.Fatalf("expected Sam resetting sam password to return 200, got %d", respRst.StatusCode)
	}
	for _, c := range respRst.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("resetting sam's password must NOT overwrite Sam's session cookie!")
		}
	}
	if code, _ := me(ckLower); code != http.StatusUnauthorized {
		t.Fatalf("sam's old cookie MUST be invalidated, got %d", code)
	}
	if code, who := me(ckUpper); code != http.StatusOK || who != "Sam" {
		t.Fatalf("Sam's cookie MUST remain valid for Sam, got %d/%q", code, who)
	}

	// Sam CAN disable sam (must NOT trigger false ErrSelfLockout!)
	reqDis, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/admins/%d/disable", ts.URL, samLower.ID), nil)
	reqDis.AddCookie(ckUpper)
	respDis, _ := client.Do(reqDis)
	respDis.Body.Close()
	if respDis.StatusCode != http.StatusOK {
		t.Fatalf("expected Sam disabling sam to succeed (200), got %d", respDis.StatusCode)
	}
}

func TestSingleGenuineAdminRoleAndVisibleFailedAuditWrites(t *testing.T) {
	var logBuf bytes.Buffer
	origOut := logrus.StandardLogger().Out
	logrus.SetOutput(&logBuf)
	defer logrus.SetOutput(origOut)

	ctx := context.Background()
	st := &faultInjectingStore{MemoryStore: store.NewMemoryStore()}
	h, _ := bcrypt.GenerateFromPassword([]byte("AdminPass!123"), bcrypt.MinCost)
	admin, _ := st.CreateAdmin(ctx, "root-admin", string(h), "admin")

	srv, _ := newTestPortal(st)
	srv.cfg.SetupCompleted = true
	cookie := &http.Cookie{Name: sessionCookieName, Value: srv.signToken(admin, 1999999999)}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{}

	// 1. UI HTML must NOT advertise unimplemented "Operator" role
	reqPage, _ := http.NewRequest("GET", ts.URL+"/ui/admins", nil)
	reqPage.AddCookie(cookie)
	respPage, _ := client.Do(reqPage)
	pageBytes, _ := io.ReadAll(respPage.Body)
	respPage.Body.Close()
	if strings.Contains(strings.ToLower(string(pageBytes)), `value="operator"`) {
		t.Fatalf("admins.tmpl must NOT advertise unimplemented operator role")
	}

	// 2. API and UI MUST reject role="operator" with 400
	reqBadAPI, _ := http.NewRequest("POST", ts.URL+"/api/admins", strings.NewReader(`{"username":"op1","role":"operator","password":"ValidPassword!1","password_confirm":"ValidPassword!1"}`))
	reqBadAPI.Header.Set("Content-Type", "application/json")
	reqBadAPI.AddCookie(cookie)
	respBadAPI, _ := client.Do(reqBadAPI)
	respBadAPI.Body.Close()
	if respBadAPI.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported role=operator, got %d", respBadAPI.StatusCode)
	}

	// 3. Failing audit log write MUST surface header, UI warning banner, and logrus error (zero secrets!)
	st.failAudit = true
	const secretPw = "AuditFailSecret!88"
	form := url.Values{
		"username":         {"second-admin"},
		"role":             {"admin"},
		"password":         {secretPw},
		"password_confirm": {secretPw},
	}
	reqUI, _ := http.NewRequest("POST", ts.URL+"/ui/admins", strings.NewReader(form.Encode()))
	reqUI.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUI.Header.Set("HX-Request", "true")
	reqUI.AddCookie(cookie)
	respUI, _ := client.Do(reqUI)
	uiBody, _ := io.ReadAll(respUI.Body)
	respUI.Body.Close()
	if respUI.Header.Get("X-Audit-Warning") != "audit-write-failed" {
		t.Fatalf("expected X-Audit-Warning header on audit write failure")
	}
	if !strings.Contains(string(uiBody), "recording the audit log entry failed") {
		t.Fatalf("expected visible UI audit warning banner, got %s", string(uiBody))
	}
	if !strings.Contains(logBuf.String(), "failed to write admin audit log") {
		t.Fatalf("expected structured error log on audit write failure")
	}
	if strings.Contains(logBuf.String(), secretPw) {
		t.Fatalf("secret password MUST NEVER appear in logs")
	}

	// 4. Malformed username (e.g. secret pasted into username field) must be scrubbed to [invalid-username]
	st.failAudit = false
	const pastedSecret = "Accidental Password With Spaces!"
	reqBadLogin, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"username": {pastedSecret}, "password": {"x"}}.Encode()))
	reqBadLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	respBadLogin, _ := client.Do(reqBadLogin)
	respBadLogin.Body.Close()
	logs, _ := st.ListAdminAuditLogs(ctx, "", 10)
	for _, l := range logs {
		if strings.Contains(l.ActorUsername, pastedSecret) || strings.Contains(l.TargetUsername, pastedSecret) {
			t.Fatalf("malformed username input must be scrubbed before audit logging: %+v", l)
		}
	}
}

func TestSearchPartialPreservesDraftsFailedOverviewAndTruthfulDisconnects(t *testing.T) {
	ctx := context.Background()
	st := &faultInjectingStore{MemoryStore: store.NewMemoryStore()}
	h, _ := bcrypt.GenerateFromPassword([]byte("AdminPass!123"), bcrypt.MinCost)
	admin, _ := st.CreateAdmin(ctx, "root-admin", string(h), "admin")
	u, _ := st.CreateUser(ctx, &store.User{Username: "alice", AuthSource: store.AuthSourceLocal, Status: store.UserStatusActive, Enabled: true})
	_, _ = st.StartSession(ctx, &store.Session{AcctSessionID: "sess-a1", Username: "alice", FramedIP: "10.8.0.50", ClientID: "198.51.100.1:40000"})

	srv, _ := newTestPortal(st)
	srv.cfg.SetupCompleted = true
	// Point DAS at an unreachable local port so Disconnect fails truthfully
	srv.SetLocalDASAddr("127.0.0.1:1")
	cookie := &http.Cookie{Name: sessionCookieName, Value: srv.signToken(admin, 1999999999)}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := &http.Client{}

	getHTML := func(path string) string {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("HX-Request", "true")
		req.AddCookie(cookie)
		resp, _ := client.Do(req)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(b)
	}
	postHTML := func(path string, vals url.Values) string {
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		req.AddCookie(cookie)
		resp, _ := client.Do(req)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(b)
	}

	// 1. Search partials must return ONLY #admins-results / #users-results (never replacing search input or create draft form!)
	adminsPartial := getHTML("/ui/admins?partial=results&q=ro")
	if !strings.Contains(adminsPartial, `id="admins-results"`) || strings.Contains(adminsPartial, `id="create-admin-card"`) || strings.Contains(adminsPartial, `id="admins-search-input"`) {
		t.Fatalf("admins partial must swap only #admins-results, got %s", adminsPartial)
	}
	usersPartial := getHTML("/ui/users?partial=results&status=active&q=al")
	if !strings.Contains(usersPartial, `id="users-results"`) || strings.Contains(usersPartial, `id="add-vpn-user-card"`) || strings.Contains(usersPartial, `id="users-search-input"`) {
		t.Fatalf("users partial must swap only #users-results, got %s", usersPartial)
	}

	// 2. Failed Overview reads MUST display Unknown and error alert instead of false zeroes
	st.failOverview = true
	ovHTML := getHTML("/ui/overview")
	if !strings.Contains(ovHTML, "Unknown") || !strings.Contains(ovHTML, "alert-error") {
		t.Fatalf("failed overview reads must show Unknown and alert-error, got %s", ovHTML)
	}
	st.failOverview = false

	// 3. Truthful disconnect reporting: NEVER show green success after failed DAS/management disconnect!
	discUserHTML := postHTML(fmt.Sprintf("/ui/users/%d/disconnect?status=non_archived", u.ID), nil)
	if !strings.Contains(discUserHTML, "alert-error") || !strings.Contains(discUserHTML, "Disconnect not confirmed") {
		t.Fatalf("expected error banner on failed user disconnect, got %s", discUserHTML)
	}
	disUserHTML := postHTML(fmt.Sprintf("/ui/users/%d/disable?status=non_archived", u.ID), nil)
	if !strings.Contains(disUserHTML, "alert-error") || !strings.Contains(disUserHTML, "live tunnel disconnect was not confirmed") {
		t.Fatalf("expected error banner when disabling user with unconfirmed active tunnel disconnect, got %s", disUserHTML)
	}
	ovDiscHTML := postHTML("/ui/sessions/disconnect", url.Values{
		"acct_session_id": {"sess-a1"}, "username": {"alice"}, "framed_ip": {"10.8.0.50"}, "from": {"overview"},
	})
	if !strings.Contains(ovDiscHTML, "alert-error") || !strings.Contains(ovDiscHTML, "Disconnect not confirmed") {
		t.Fatalf("expected truthful disconnect error banner on overview, got %s", ovDiscHTML)
	}
}

type spyRadiusPortal struct {
	authCalls atomic.Int32
}

func (s *spyRadiusPortal) Authenticate(_ context.Context, _ radiusclient.AuthRequest) (*radiusclient.AuthResponse, error) {
	s.authCalls.Add(1)
	return &radiusclient.AuthResponse{Accepted: false, Code: "Access-Reject", ReplyMessage: "denied"}, nil
}

func (s *spyRadiusPortal) SendAccounting(_ context.Context, _ radiusclient.AcctRequest) error {
	return nil
}

func TestLocalOnlyDatabaseLoginSetupLifecycleAndIsolation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.SetupCompleted = false
	box, err := secretbox.New("test-local-only-master-key-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, st, box, nil, pki.NewManager(cfg.PKI, cfg.OpenVPN, st))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. Complete first-run setup in local_only mode (no external RADIUS/LDAP server, blank DAS secret auto-generated!)
	form := url.Values{
		"wizard_mode":            {"1"},
		"wizard_step":            {"4"},
		"wizard_confirmed":       {"1"},
		"admin_username":         {"ops-admin"},
		"admin_password":         {"StrongAdmin!2026"},
		"admin_password_confirm": {"StrongAdmin!2026"},
		"nas_identifier":         {"ovpn-local-01"},
		"nas_ip":                 {"127.0.0.1"},
		"auth_policy":            {"local_only"},
		"das_enabled":            {"on"},
		"das_listen_addr":        {"127.0.0.1:3799"},
		"ovpn_mgmt_network":      {"tcp"},
		"ovpn_mgmt_addr":         {"127.0.0.1:7505"},
		"ovpn_remote_host":       {"vpn.example.com"},
		"ovpn_remote_port":       {"1194"},
		"ovpn_proto":             {"udp"},
		"pki_algorithm":          {"ML-DSA-65"},
		"ovpn_tls_groups":        {"X25519MLKEM768:SecP256r1MLKEM768:X25519"},
	}
	resp, err := cli.PostForm(ts.URL+"/setup", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 after local_only wizard setup, got %d", resp.StatusCode)
	}

	savedCfg := srv.getConfig()
	if savedCfg.AuthPolicy != "local_only" || len(savedCfg.AuthOrder) != 1 || savedCfg.AuthOrder[0] != "local" {
		t.Fatalf("expected local_only policy/order saved, got policy=%q order=%v", savedCfg.AuthPolicy, savedCfg.AuthOrder)
	}
	if savedCfg.Radius.Enabled {
		t.Fatalf("expected Radius.Enabled=false in local_only mode")
	}
	if savedCfg.Radius.Disconnect.Secret == "" || len(savedCfg.Radius.Disconnect.AllowedClients) == 0 {
		t.Fatalf("expected auto-generated local DAS secret and 127.0.0.1 allowlist, got %+v", savedCfg.Radius.Disconnect)
	}

	// 2. Create a local VPN user via UI with Static IP & Session-Timeout
	resp, err = cli.PostForm(ts.URL+"/ui/users", url.Values{
		"username":        {"alice-local"},
		"auth_source":     {"local"},
		"password":        {"LocalVPNPass!2026"},
		"framed_ip":       {"10.8.0.77"},
		"session_timeout": {"1800"},
		"max_sessions":    {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(bodyBytes), "alice-local") {
		t.Fatalf("expected alice-local created in UI, got %s", string(bodyBytes))
	}

	// 3. Test live local DB login self-test endpoint (accept & reject, never echoing password!)
	testPost := func(u, pw string) string {
		r, err := cli.PostForm(ts.URL+"/ui/users/test-auth", url.Values{"username": {u}, "password": {pw}})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	okHTML := testPost("alice-local", "LocalVPNPass!2026")
	if !strings.Contains(okHTML, "Accepted local user") || !strings.Contains(okHTML, "10.8.0.77") || strings.Contains(okHTML, "LocalVPNPass!2026") {
		t.Fatalf("unexpected local login OK response: %s", okHTML)
	}
	badHTML := testPost("alice-local", "WrongPass!999")
	if !strings.Contains(badHTML, "Denied") || strings.Contains(badHTML, "WrongPass!999") {
		t.Fatalf("unexpected local login denied response: %s", badHTML)
	}

	// 4. Verify OpenVPN plugin auth + connect + disconnect works with zero RADIUS/LDAP calls
	radSpy := &spyRadiusPortal{}
	p := plugin.New(savedCfg, st, radSpy, nil, nil)
	tmp := t.TempDir()
	credOK := filepath.Join(tmp, "cred-ok")
	_ = os.WriteFile(credOK, []byte("alice-local\nLocalVPNPass!2026\n"), 0600)
	t.Setenv("untrusted_ip", "198.51.100.77")
	t.Setenv("untrusted_port", "51194")
	t.Setenv("username", "alice-local")
	t.Setenv("ifconfig_pool_remote_ip", "10.8.0.77")
	dec := p.EvaluateAuth(ctx, credOK)
	if !dec.Accepted || dec.AuthSource != "local" || dec.FramedIP != "10.8.0.77" || dec.SessionTimeout != 1800 {
		t.Fatalf("expected local_only EvaluateAuth accepted with policy, got %+v", dec)
	}
	if radSpy.authCalls.Load() != 0 {
		t.Fatalf("local_only MUST NEVER invoke RADIUS")
	}
	if err := p.HandleConnect(ctx, filepath.Join(tmp, "ccd")); err != nil {
		t.Fatalf("HandleConnect local_only failed: %v", err)
	}
	if active, _ := st.FindActiveSessions(ctx, "", "alice-local", "10.8.0.77"); len(active) != 1 || active[0].AuthSource != "local" {
		t.Fatalf("expected active local session, got %+v", active)
	}
	if err := p.HandleDisconnect(ctx); err != nil {
		t.Fatalf("HandleDisconnect local_only failed: %v", err)
	}

	// 5. Verify disabled local user is denied and radius_only rejects local passwords completely
	uRow, _ := st.GetUserByUsername(ctx, "alice-local")
	_, _ = st.SetUserStatus(ctx, uRow.ID, store.UserStatusDisabled)
	if d := p.EvaluateAuth(ctx, credOK); d.Accepted {
		t.Fatalf("disabled local user must be denied")
	}
	_, _ = st.SetUserStatus(ctx, uRow.ID, store.UserStatusActive)
	radOnlyCfg := savedCfg.Clone()
	radOnlyCfg.AuthPolicy = "radius_only"
	radOnlyCfg.AuthOrder = []string{"local"}
	radOnlyCfg.Radius.Enabled = true
	pRad := plugin.New(radOnlyCfg, st, radSpy, nil, nil)
	if d := pRad.EvaluateAuth(ctx, credOK); d.Accepted {
		t.Fatalf("radius_only MUST reject local database credentials")
	}
}

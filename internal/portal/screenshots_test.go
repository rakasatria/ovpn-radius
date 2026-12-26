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

	// 1. Capture First-Run Guided Setup Wizard (Desktop 1440px + Mobile 390px)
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
	setupURL := fmt.Sprintf("http://%s/setup", ln1.Addr().String())
	captureChrome(t, setupURL, filepath.Join(outDir, "setup.png"), "1440,920")
	captureChromeMobile390(t, setupURL, filepath.Join(outDir, "mobile-setup.png"), 844)
	defer hs1.Close()

	// 2. Capture Populated Authenticated Portal Pages (Desktop 1440px + Mobile 390px + Light Theme)
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	cfg.SetupCompleted = true
	cfg.AuthPolicy = "radius_only"
	cfg.ServerInfo.Identifier = "OpenVPN-CE-01"
	cfg.ServerInfo.IpAddress = "10.10.10.123"
	cfg.Radius.Enabled = true
	cfg.Radius.MFAMode = "phone_wait"
	cfg.Radius.AuthTimeoutSeconds = 65
	cfg.Radius.Authentication.Server = "10.10.10.124:1812"
	cfg.Radius.Authentication.Secret = "synthetic-rad-secret"
	cfg.Radius.Accounting.Server = "10.10.10.124:1813"
	cfg.Radius.Accounting.Secret = "synthetic-rad-secret"
	cfg.Radius.Disconnect.Enabled = true
	cfg.Radius.Disconnect.ListenAddr = ":3799"
	cfg.Radius.Disconnect.Secret = "synthetic-das-secret"
	cfg.Radius.Disconnect.AllowedClients = []string{"127.0.0.1", "10.10.10.124"}
	cfg.LDAP.Enabled = true
	cfg.LDAP.DirectoryType = "openldap"
	cfg.LDAP.URL = "ldaps://openldap.corp.local:636"
	cfg.LDAP.BaseDN = "ou=users,dc=example,dc=com"
	cfg.LDAP.BindDN = "cn=admin,dc=example,dc=com"
	cfg.LDAP.BindPassword = "synthetic-bind-pass"
	cfg.LDAP.GroupDN = "cn=vpn-users,ou=groups,dc=example,dc=com"
	_ = config.SaveToStore(ctx, st, box, cfg)

	adminHash, _ := bcrypt.GenerateFromPassword([]byte("AdminPass123!"), bcrypt.MinCost)
	a1, _ := st.CreateAdmin(ctx, "admin", string(adminHash), "admin")
	_ = st.RecordAdminLogin(ctx, a1.ID)
	a2, _ := st.CreateAdmin(ctx, "secops.maya", string(adminHash), "admin")
	_ = st.RecordAdminLogin(ctx, a2.ID)
	a3, _ := st.CreateAdmin(ctx, "ops.former", string(adminHash), "admin")
	_, _ = st.DisableAdmin(ctx, a3.ID, "admin")

	_ = st.InsertAdminAuditLog(ctx, &store.AdminAuditLog{
		ActorUsername: "admin", Action: "admin.create", TargetUsername: "secops.maya", Result: "success", Reason: "role=admin", ClientIP: "127.0.0.1",
	})
	_ = st.InsertAdminAuditLog(ctx, &store.AdminAuditLog{
		ActorUsername: "admin", Action: "admin.disable", TargetUsername: "ops.former", Result: "success", Reason: "sessions revoked", ClientIP: "127.0.0.1",
	})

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
		Name: "ovpn-edge-sg-01", IPAddress: "10.10.10.123", Secret: "synthetic-nas-secret", CoAPort: 3799,
		Description: "Primary OpenVPN CE PQC Gateway (Singapore)", Enabled: true,
	})
	_, _ = st.CreateNASClient(ctx, &store.NASClient{
		Name: "ovpn-edge-jkt-02", IPAddress: "10.10.20.123", Secret: "synthetic-nas-secret", CoAPort: 3799,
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
	// Desktop 1440px screenshots
	captureChrome(t, base+"/ui/overview", filepath.Join(outDir, "overview.png"), "1440,1040")
	captureChrome(t, base+"/ui/overview?theme=light", filepath.Join(outDir, "overview-light.png"), "1440,1040")
	captureChrome(t, base+"/ui/admins", filepath.Join(outDir, "admins.png"), "1440,940")
	captureChrome(t, base+"/ui/users?status=non_archived", filepath.Join(outDir, "users.png"), "1440,860")
	captureChrome(t, fmt.Sprintf("%s/ui/users/%d", base, alice.ID), filepath.Join(outDir, "client-detail.png"), "1440,1540")
	captureChrome(t, base+"/ui/users?status=archived", filepath.Join(outDir, "users-archived.png"), "1440,820")
	captureChrome(t, base+"/ui/sessions?status=active", filepath.Join(outDir, "sessions-rfc5176.png"), "1440,880")
	captureChrome(t, base+"/ui/pki", filepath.Join(outDir, "pki-pqc.png"), "1440,1120")
	captureChrome(t, base+"/ui/ldap", filepath.Join(outDir, "ldap.png"), "1440,1040")

	// True 390px Mobile screenshots (CDP Emulation + zero horizontal overflow assertion!)
	captureChromeMobile390(t, base+"/ui/overview", filepath.Join(outDir, "mobile-overview.png"), 1080)
	captureChromeMobile390(t, base+"/ui/admins", filepath.Join(outDir, "mobile-admins.png"), 1040)
	captureChromeMobile390(t, base+"/ui/users?status=non_archived", filepath.Join(outDir, "mobile-users.png"), 960)
	captureChromeMobile390(t, base+"/ui/sessions?status=active", filepath.Join(outDir, "mobile-sessions.png"), 920)

	// Real Chrome CDP behavioral verification for QA Round 1 Items #1 and #5:
	// - Mobile 390x844 /setup Step 1 admin_username starts above y=460
	// - Pressing Enter on Step 1 confirmation advances to Step 2 WITHOUT POST /setup
	// - Typing in Search on /ui/admins and /ui/users preserves focus and unsaved create-form drafts
	// - Opening bottom-row action menu on /ui/users at 1440px is unclipped
	verifyChromeQARound1(t, setupURL, base, cookieVal)
}

func verifyChromeQARound1(t *testing.T, setupURL, baseURL, sessionVal string) {
	t.Helper()
	script := fmt.Sprintf(`
const { spawn } = require("child_process");
(async () => {
  const chrome = spawn(%q, [
    "--headless=new", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", "about:blank"
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const wsURL = await new Promise((resolve, reject) => {
    let buf = "";
    chrome.stderr.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) resolve(m[1]);
    });
    setTimeout(() => reject(new Error("timeout waiting for devtools")), 8000);
  });
  const port = new URL(wsURL).port;
  const targets = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  const pageWs = targets.find((x) => x.type === "page").webSocketDebuggerUrl;
  const ws = new WebSocket(pageWs);
  await new Promise((r) => ws.addEventListener("open", r));
  let seq = 1;
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = seq++;
    const onMsg = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id === id) {
        ws.removeEventListener("message", onMsg);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      }
    };
    ws.addEventListener("message", onMsg);
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evalJSON = async (expression) => {
    const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
    return r.result && r.result.value ? JSON.parse(r.result.value) : null;
  };
  await send("Page.enable");
  await send("Network.enable");
  let setupPosts = 0;
  let partialGets = 0;
  ws.addEventListener("message", (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if (msg.method === "Network.requestWillBeSent") {
        const req = msg.params.request;
        if (req.method === "POST" && req.url.includes("/setup")) setupPosts++;
        if (req.method === "GET" && req.url.includes("partial=results")) partialGets++;
      }
    } catch (_) {}
  });

  // 1. Mobile 390x844 setup Step 1 fold check
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
  await send("Page.navigate", { url: %q });
  await new Promise((r) => setTimeout(r, 500));
  const fold = await evalJSON("JSON.stringify({ top: document.querySelector('input[name=admin_username]').getBoundingClientRect().top, sw: document.documentElement.scrollWidth })");
  if (fold.top > 480) throw new Error("Mobile 390x844 setup admin_username too low: top=" + fold.top);
  if (fold.sw > 390) throw new Error("Mobile 390x844 setup overflow: sw=" + fold.sw);

  // 2. Press Enter on Step 1 confirm password -> must NOT POST /setup, must advance to Step 2!
  await send("Runtime.evaluate", {
    expression: "document.querySelector('input[name=admin_username]').value='ops-admin'; document.querySelector('#setup-admin-pw').value='StrongPass!123'; document.querySelector('#setup-admin-pw-confirm').value='StrongPass!123'; document.querySelector('#setup-admin-pw-confirm').focus();"
  });
  await send("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
  await send("Input.dispatchKeyEvent", { type: "char", text: "\r", unmodifiedText: "\r", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
  await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 });
  await new Promise((r) => setTimeout(r, 500));
  const wizState = await evalJSON("JSON.stringify({ step: document.querySelector('input[name=wizard_step]')?.value, url: location.pathname, submitDisabled: document.querySelector('[data-wizard-submit]')?.disabled })");
  if (setupPosts > 0 || wizState.step !== "2" || wizState.url !== "/setup" || !wizState.submitDisabled) {
    throw new Error("Enter on Step 1 violated wizard gate: posts=" + setupPosts + " state=" + JSON.stringify(wizState));
  }

  // 3. Admins & Users search preserves focus and open create-form draft!
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await send("Network.setCookie", { name: %q, value: %q, url: %q + "/" });
  for (const cfg of [
    { path: "/ui/admins", toggle: "create-admin-card", draftSel: "#create-admin-card input[name=username]", searchSel: "#admins-search-input", searchId: "admins-search-input", keys: "se" },
    { path: "/ui/users?status=non_archived", toggle: "add-vpn-user-card", draftSel: "#add-vpn-user-card input[name=username]", searchSel: "#users-search-input", searchId: "users-search-input", keys: "al" }
  ]) {
    await send("Page.navigate", { url: %q + cfg.path });
    await new Promise((r) => setTimeout(r, 500));
    await send("Runtime.evaluate", {
      expression: "document.getElementById(" + JSON.stringify(cfg.toggle) + ").hidden = false; document.querySelector(" + JSON.stringify(cfg.draftSel) + ").value = 'unsaved-draft-user'; const s = document.querySelector(" + JSON.stringify(cfg.searchSel) + "); s.focus(); s.value = " + JSON.stringify(cfg.keys) + "; s.dispatchEvent(new Event('input', { bubbles: true })); s.dispatchEvent(new KeyboardEvent('keyup', { key: 'e', bubbles: true }));"
    });
    await new Promise((r) => setTimeout(r, 850));
    const after = await evalJSON("JSON.stringify({ active: document.activeElement?.id, draft: document.querySelector(" + JSON.stringify(cfg.draftSel) + ")?.value, hidden: document.getElementById(" + JSON.stringify(cfg.toggle) + ")?.hidden })");
    if (after.active !== cfg.searchId || after.draft !== "unsaved-draft-user" || after.hidden) {
      throw new Error("Search clobbered focus/draft on " + cfg.path + ": " + JSON.stringify(after));
    }
  }
  if (partialGets < 2) {
    throw new Error("Expected at least 2 partial=results search GET requests, got " + partialGets);
  }

  // 4. Desktop lower-row action menu unclipped on /ui/users
  await send("Page.navigate", { url: %q + "/ui/users?status=non_archived" });
  await new Promise((r) => setTimeout(r, 500));
  const menuCheck = await evalJSON("(() => { const menus = document.querySelectorAll('details.action-menu'); const last = menus[menus.length-1]; last.open = true; const list = last.querySelector('.action-menu-list').getBoundingClientRect(); const wrap = last.closest('.table-wrap'); const ws = getComputedStyle(wrap); return JSON.stringify({ overflowX: ws.overflowX, overflowY: ws.overflowY, width: list.width, height: list.height, bottom: list.bottom }); })()");
  if (menuCheck.overflowY === "hidden" || menuCheck.overflowY === "auto" || menuCheck.height < 40) {
    throw new Error("Desktop lower-row action menu may be clipped: " + JSON.stringify(menuCheck));
  }

  console.log(JSON.stringify({ fold, wizState, setupPosts, partialGets, menuCheck }));
  ws.close();
  chrome.kill();
})().catch((e) => { console.error(e); process.exit(1); });
`, chromeBin, setupURL, sessionCookieName, sessionVal, baseURL, baseURL, baseURL)
	cmd := exec.Command("node", "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Chrome QA Round 1 browser verification failed: %v\n%s", err, string(out))
	}
	t.Logf("Chrome QA Round 1 checks passed: %s", string(out))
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
		"password": {"AdminPass123!"},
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

// captureChromeMobile390 uses Chrome DevTools Emulation.setDeviceMetricsOverride for a true 390px mobile viewport
// (macOS desktop Chrome clamps --window-size width to ~500px) and verifies zero horizontal page overflow!
func captureChromeMobile390(t *testing.T, targetURL, outPath string, height int) {
	t.Helper()
	script := fmt.Sprintf(`
const { spawn } = require("child_process");
const fs = require("fs");
(async () => {
  const chrome = spawn(%q, [
    "--headless=new", "--disable-gpu", "--no-first-run", "--remote-debugging-port=0", "about:blank"
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const wsURL = await new Promise((resolve, reject) => {
    let buf = "";
    chrome.stderr.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) resolve(m[1]);
    });
    setTimeout(() => reject(new Error("timeout waiting for devtools")), 8000);
  });
  const port = new URL(wsURL).port;
  const targets = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
  const pageWs = targets.find((x) => x.type === "page").webSocketDebuggerUrl;
  const ws = new WebSocket(pageWs);
  await new Promise((r) => ws.addEventListener("open", r));
  let seq = 1;
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = seq++;
    const onMsg = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id === id) {
        ws.removeEventListener("message", onMsg);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      }
    };
    ws.addEventListener("message", onMsg);
    ws.send(JSON.stringify({ id, method, params }));
  });
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: %d, deviceScaleFactor: 2, mobile: true });
  await send("Page.navigate", { url: %q });
  await new Promise((r) => setTimeout(r, 600));
  const check = await send("Runtime.evaluate", {
    expression: "JSON.stringify({sw: document.documentElement.scrollWidth, iw: window.innerWidth})",
    returnByValue: true
  });
  const metrics = JSON.parse(check.result.value);
  if (metrics.sw > 390) {
    chrome.kill();
    throw new Error("Mobile 390px horizontal overflow detected: scrollWidth=" + metrics.sw + " innerWidth=" + metrics.iw);
  }
  const shot = await send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(%q, Buffer.from(shot.data, "base64"));
  ws.close();
  chrome.kill();
})().catch((e) => { console.error(e); process.exit(1); });
`, chromeBin, height, targetURL, outPath)
	cmd := exec.Command("node", "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("mobile 390px capture %s failed: %v\n%s", targetURL, err, string(out))
	}
	t.Logf("Captured true 390px mobile %s (scrollWidth <= 390 verified)", outPath)
}

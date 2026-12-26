package portal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
	"gss.co.id/ovpn-radius/internal/ldapauth"
	"gss.co.id/ovpn-radius/internal/pki"
	"gss.co.id/ovpn-radius/internal/plugin"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

const sessionCookieName = "ovpn_portal_session"

var (
	reAdminUsername = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	// Precomputed dummy bcrypt hash used for constant-time comparison when admin username does not exist.
	dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("ovpn-radius-dummy-timing-guard"), bcrypt.DefaultCost)
)

type rateBucket struct {
	count   int
	resetAt time.Time
}

type Server struct {
	mu              sync.RWMutex
	setupMu         sync.Mutex
	cfg             *config.Config
	store           store.Store
	box             *secretbox.Box
	radClient       *radiusclient.Client
	pkiMgr          *pki.Manager
	tmpl            *template.Template
	sessionSecret   []byte
	localDASAddr    string
	onConfigChanged func(*config.Config)
	httpServer      *http.Server

	rateMu      sync.Mutex
	rateBuckets map[string]*rateBucket
}

func NewServer(cfg *config.Config, st store.Store, box *secretbox.Box, radClient *radiusclient.Client, pkiMgr *pki.Manager) *Server {
	var sessKey []byte
	if box != nil {
		sessKey = box.SessionSigningKey()
	} else {
		sessKey = make([]byte, 32)
		_, _ = rand.Read(sessKey)
	}
	s := &Server{
		cfg:           cfg.Clone(),
		store:         st,
		box:           box,
		radClient:     radClient,
		pkiMgr:        pkiMgr,
		tmpl:          parseTemplates(),
		sessionSecret: sessKey,
		rateBuckets:   make(map[string]*rateBucket),
	}
	s.httpServer = &http.Server{
		Addr:              cfg.Portal.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	return s
}

func (s *Server) SetLocalDASAddr(addr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localDASAddr = addr
}

func (s *Server) SetOnConfigChanged(fn func(*config.Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onConfigChanged = fn
}

func (s *Server) getConfig() *config.Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Clone()
}

func (s *Server) getPKIManager() *pki.Manager {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pkiMgr
}

func (s *Server) getRadiusClient() *radiusclient.Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.radClient
}

func (s *Server) applyUpdatedConfig(ctx context.Context, next *config.Config) error {
	// Lock immutable system paths so web/API cannot hijack OpenSSLPath, ExportDir, or LogFile
	cur := s.getConfig()
	next.PKI.OpenSSLPath = "openssl"
	next.PKI.ExportDir = cur.PKI.ExportDir
	next.LogFile = cur.LogFile
	next.Database = cur.Database

	if err := config.SaveToStore(ctx, s.store, s.box, next); err != nil {
		return err
	}
	cloned := next.Clone()
	s.mu.Lock()
	s.cfg = cloned
	s.radClient = radiusclient.NewClient(cloned.Radius, cloned.ServerInfo)
	s.pkiMgr = pki.NewManager(cloned.PKI, cloned.OpenVPN, s.store)
	cb := s.onConfigChanged
	s.mu.Unlock()
	if cb != nil {
		cb(cloned.Clone())
	}
	return nil
}

func (s *Server) ListenAndServe() error {
	log.Infof("portal: listening on HTTP %s", s.httpServer.Addr)
	return s.httpServer.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

// --- Security Middlewares (Headers, Body Limit, Cross-Origin CSRF Protection, Rate Limit) ---

func (s *Server) allowRate(key string, limit int, window time.Duration) bool {
	now := time.Now()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	b, ok := s.rateBuckets[key]
	if !ok || now.After(b.resetAt) {
		s.rateBuckets[key] = &rateBucket{count: 1, resetAt: now.Add(window)}
		return true
	}
	if b.count >= limit {
		return false
	}
	b.count++
	return true
}

func clientIPFromReq(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Defensive security headers on all responses
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		// 2. Cap all request bodies at 1 MiB to prevent OOM DoS
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

		// 3. Cross-Origin CSRF Protection on all state-changing HTTP methods
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if err := verifySameOrigin(r); err != nil {
				http.Error(w, "Cross-origin request rejected", http.StatusForbidden)
				return
			}
			// Enforce application/json on JSON API mutation endpoints (prevents HTML form enctype=text/plain CSRF)
			if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/logout" && r.ContentLength > 0 {
				ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
				if !strings.HasPrefix(ct, "application/json") {
					writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

func verifySameOrigin(r *http.Request) error {
	// Modern browsers send Sec-Fetch-Site on all requests
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return fmt.Errorf("rejected Sec-Fetch-Site=%q", sfs)
		}
	}
	// Verify Origin header host matches Host header whenever Origin is present
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return fmt.Errorf("origin host mismatch")
		}
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Static assets (embedded styles.css + offline htmx.min.js)
	mux.Handle("GET /static/", staticFileHandler())

	// Public Web Routes (Login & First-Run Setup)
	mux.HandleFunc("GET /{$}", s.handleRoot)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.handleLogoutSubmit)
	mux.HandleFunc("GET /setup", s.handleFirstRunSetupPage)
	mux.HandleFunc("POST /setup", s.handleFirstRunSetupSubmit)

	// Authenticated HTMX + Go html/template UI Routes
	mux.HandleFunc("GET /ui/overview", s.requireUIAuth(s.handleUIOverview))
	mux.HandleFunc("GET /ui/users", s.requireUIAuth(s.handleUIUsers))
	mux.HandleFunc("POST /ui/users", s.requireUIAuth(s.handleUICreateUser))
	mux.HandleFunc("POST /ui/users/test-auth", s.requireUIAuth(s.handleUITestLocalUserAuth))
	mux.HandleFunc("GET /ui/users/{id}", s.requireUIAuth(s.handleUIUserDetail))
	mux.HandleFunc("POST /ui/users/{id}/update", s.requireUIAuth(s.handleUIUpdateUser))
	mux.HandleFunc("POST /ui/users/{id}/issue-cert", s.requireUIAuth(s.handleUIUserIssueCert))
	mux.HandleFunc("POST /ui/users/{id}/revoke-cert/{certId}", s.requireUIAuth(s.handleUIUserRevokeCert))
	mux.HandleFunc("POST /ui/users/{id}/disable", s.requireUIAuth(s.handleUIDisableUser))
	mux.HandleFunc("POST /ui/users/{id}/archive", s.requireUIAuth(s.handleUIArchiveUser))
	mux.HandleFunc("POST /ui/users/{id}/activate", s.requireUIAuth(s.handleUIActivateUser))
	mux.HandleFunc("POST /ui/users/{id}/disconnect", s.requireUIAuth(s.handleUIDisconnectUser))
	mux.HandleFunc("DELETE /ui/users/{id}", s.requireUIAuth(s.handleUIDeleteUser))

	mux.HandleFunc("GET /ui/sessions", s.requireUIAuth(s.handleUISessions))
	mux.HandleFunc("POST /ui/sessions/disconnect", s.requireUIAuth(s.handleUIDisconnectSession))

	mux.HandleFunc("GET /ui/pki", s.requireUIAuth(s.handleUIPKI))
	mux.HandleFunc("POST /ui/pki/init-ca", s.requireUIAuth(s.handleUIInitCA))
	mux.HandleFunc("POST /ui/pki/certs", s.requireUIAuth(s.handleUIIssueCert))
	mux.HandleFunc("POST /ui/pki/quick-client", s.requireUIAuth(s.handleUIQuickClientCert))
	mux.HandleFunc("POST /ui/pki/certs/{id}/revoke", s.requireUIAuth(s.handleUIRevokeCert))
	mux.HandleFunc("POST /ui/pki/export", s.requireUIAuth(s.handleUIExportPKI))

	mux.HandleFunc("GET /ui/ldap", s.requireUIAuth(s.handleUILDAP))
	mux.HandleFunc("POST /ui/ldap/save", s.requireUIAuth(s.handleUISaveLDAP))
	mux.HandleFunc("POST /ui/ldap/test", s.requireUIAuth(s.handleUITestLDAP))
	mux.HandleFunc("POST /ui/ldap/test-auth", s.requireUIAuth(s.handleUITestLDAPAuth))
	mux.HandleFunc("GET /ui/ldap/search", s.requireUIAuth(s.handleUISearchLDAP))
	mux.HandleFunc("POST /ui/ldap/import", s.requireUIAuth(s.handleUIImportLDAPUser))

	mux.HandleFunc("GET /ui/radius", s.requireUIAuth(s.handleUIRadius))
	mux.HandleFunc("POST /ui/radius/test-auth", s.requireUIAuth(s.handleUITestRadiusAuth))
	mux.HandleFunc("POST /ui/nas", s.requireUIAuth(s.handleUICreateNAS))
	mux.HandleFunc("DELETE /ui/nas/{id}", s.requireUIAuth(s.handleUIDeleteNAS))

	mux.HandleFunc("GET /ui/logs", s.requireUIAuth(s.handleUILogs))
	mux.HandleFunc("GET /ui/admins", s.requireUIAuth(s.handleUIAdmins))
	mux.HandleFunc("POST /ui/admins", s.requireUIAuth(s.handleUICreateAdmin))
	mux.HandleFunc("POST /ui/admins/{id}/password", s.requireUIAuth(s.handleUIResetAdminPassword))
	mux.HandleFunc("POST /ui/admins/{id}/disable", s.requireUIAuth(s.handleUIDisableAdmin))
	mux.HandleFunc("POST /ui/admins/{id}/enable", s.requireUIAuth(s.handleUIEnableAdmin))
	mux.HandleFunc("GET /ui/setup", s.requireUIAuth(s.handleUISetup))
	mux.HandleFunc("POST /ui/setup", s.requireUIAuth(s.handleUISaveSetup))

	// JSON REST API (for automation & integration tests)
	mux.HandleFunc("POST /api/login", s.handleAPILogin)
	mux.HandleFunc("POST /api/logout", s.handleAPILogout)
	mux.HandleFunc("GET /api/me", s.requireAPIAuth(s.handleAPIMe))
	mux.HandleFunc("GET /api/stats", s.requireAPIAuth(s.handleAPIStats))
	mux.HandleFunc("GET /api/setup", s.requireAPIAuth(s.handleAPIGetSetup))
	mux.HandleFunc("PUT /api/setup", s.requireAPIAuth(s.handleAPISaveSetup))

	mux.HandleFunc("GET /api/admins", s.requireAPIAuth(s.handleAPIListAdmins))
	mux.HandleFunc("POST /api/admins", s.requireAPIAuth(s.handleAPICreateAdmin))
	mux.HandleFunc("POST /api/admins/{id}/password", s.requireAPIAuth(s.handleAPIResetAdminPassword))
	mux.HandleFunc("POST /api/admins/{id}/disable", s.requireAPIAuth(s.handleAPIDisableAdmin))
	mux.HandleFunc("POST /api/admins/{id}/enable", s.requireAPIAuth(s.handleAPIEnableAdmin))
	mux.HandleFunc("GET /api/admin-audit-logs", s.requireAPIAuth(s.handleAPIListAdminAuditLogs))

	mux.HandleFunc("GET /api/users", s.requireAPIAuth(s.handleAPIListUsers))
	mux.HandleFunc("POST /api/users", s.requireAPIAuth(s.handleAPICreateUser))
	mux.HandleFunc("PUT /api/users/{id}", s.requireAPIAuth(s.handleAPIUpdateUser))
	mux.HandleFunc("POST /api/users/{id}/disable", s.requireAPIAuth(s.handleAPIDisableUser))
	mux.HandleFunc("POST /api/users/{id}/archive", s.requireAPIAuth(s.handleAPIArchiveUser))
	mux.HandleFunc("POST /api/users/{id}/activate", s.requireAPIAuth(s.handleAPIActivateUser))
	mux.HandleFunc("POST /api/users/{id}/disconnect", s.requireAPIAuth(s.handleAPIDisconnectUser))
	mux.HandleFunc("DELETE /api/users/{id}", s.requireAPIAuth(s.handleAPIDeleteUser))

	mux.HandleFunc("GET /api/sessions", s.requireAPIAuth(s.handleAPIListSessions))
	mux.HandleFunc("POST /api/sessions/disconnect", s.requireAPIAuth(s.handleAPIDisconnectSession))
	mux.HandleFunc("GET /api/auth-logs", s.requireAPIAuth(s.handleAPIListAuthLogs))

	mux.HandleFunc("GET /api/nas", s.requireAPIAuth(s.handleAPIListNAS))
	mux.HandleFunc("POST /api/nas", s.requireAPIAuth(s.handleAPICreateNAS))
	mux.HandleFunc("DELETE /api/nas/{id}", s.requireAPIAuth(s.handleAPIDeleteNAS))

	mux.HandleFunc("GET /api/pki/status", s.requireAPIAuth(s.handleAPIPKIStatus))
	mux.HandleFunc("POST /api/pki/init-ca", s.requireAPIAuth(s.handleAPIInitCA))
	mux.HandleFunc("GET /api/pki/certs", s.requireAPIAuth(s.handleAPIListCerts))
	mux.HandleFunc("POST /api/pki/certs", s.requireAPIAuth(s.handleAPIIssueCert))
	mux.HandleFunc("POST /api/pki/certs/{id}/revoke", s.requireAPIAuth(s.handleAPIRevokeCert))
	mux.HandleFunc("GET /api/pki/certs/{id}/ovpn", s.requireAPIAuth(s.handleDownloadOVPN))
	mux.HandleFunc("GET /api/pki/certs/{id}/pem", s.requireAPIAuth(s.handleDownloadCertPEM))
	mux.HandleFunc("GET /api/pki/ca.crt", s.requireAPIAuth(s.handleDownloadCA))
	mux.HandleFunc("GET /api/pki/crl.pem", s.requireAPIAuth(s.handleDownloadCRL))

	return s.securityMiddleware(mux)
}

// --- Revocable JSON Session Token Auth ---

type ctxAdminUserKey struct{}

type sessionClaims struct {
	ID  int64  `json:"id,omitempty"` // canonical admin user ID (prevents legacy Sam/sam ambiguity)
	U   string `json:"u"`            // admin username
	Exp int64  `json:"exp"`          // expiration unix timestamp
	Ver int64  `json:"ver"`          // monotonic admin.SessionVersion (invalidated immediately on disable, re-enable, or password reset)
}

func (s *Server) signToken(admin *store.AdminUser, exp int64) string {
	ver := admin.SessionVersion
	if ver <= 0 {
		ver = 1
	}
	claimsBytes, _ := json.Marshal(sessionClaims{
		ID:  admin.ID,
		U:   admin.Username,
		Exp: exp,
		Ver: ver,
	})
	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsBytes)
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte(payloadB64))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payloadB64 + "." + sig
}

func (s *Server) verifyToken(ctx context.Context, token string) (string, bool) {
	payloadB64, sig, ok := strings.Cut(token, ".")
	if !ok || payloadB64 == "" || sig == "" {
		return "", false
	}
	mac := hmac.New(sha256.New, s.sessionSecret)
	mac.Write([]byte(payloadB64))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return "", false
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return "", false
	}
	var claims sessionClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil || claims.U == "" || time.Now().Unix() > claims.Exp {
		return "", false
	}
	// Verify admin still exists, is active, and session version has not been invalidated
	var admin *store.AdminUser
	if claims.ID > 0 {
		admin, err = s.store.GetAdminByID(ctx, claims.ID)
		if err != nil || admin.Username != claims.U {
			return "", false
		}
	} else {
		admin, err = s.store.GetAdminByUsername(ctx, claims.U)
		if err != nil {
			return "", false
		}
	}
	if admin.Status != "" && admin.Status != store.AdminStatusActive {
		return "", false
	}
	ver := admin.SessionVersion
	if ver <= 0 {
		ver = 1
	}
	if ver != claims.Ver {
		return "", false
	}
	return admin.Username, true
}

func isHTTPSRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, admin *store.AdminUser) {
	exp := time.Now().Add(12 * time.Hour).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.signToken(admin, exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   43200,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) currentAdmin(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", false
	}
	return s.verifyToken(r.Context(), cookie.Value)
}

func (s *Server) checkFirstRun(ctx context.Context) (bool, error) {
	hasAdmin, err := s.store.HasAdminUser(ctx)
	if err != nil {
		return false, err
	}
	return !hasAdmin, nil
}

func (s *Server) isFirstRun(ctx context.Context) bool {
	first, err := s.checkFirstRun(ctx)
	return err == nil && first
}

func (s *Server) requireUIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.isFirstRun(r.Context()) {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/setup")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		username, ok := s.currentAdmin(r)
		if !ok {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), ctxAdminUserKey{}, username)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, ok := s.currentAdmin(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		ctx := context.WithValue(r.Context(), ctxAdminUserKey{}, username)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) renderTemplateBuf(w http.ResponseWriter, name string, data any) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Errorf("portal: template render %s failed: %v", name, err)
		http.Error(w, "Internal template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, page, title string, data any) {
	if r.Header.Get("HX-Request") == "true" {
		s.renderTemplateBuf(w, page+".tmpl", data)
		return
	}
	adminUser, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	layoutData := map[string]any{
		"Page":      page,
		"Title":     title,
		"AdminUser": adminUser,
		"Data":      data,
	}
	s.renderTemplateBuf(w, "layout.tmpl", layoutData)
}

func (s *Server) verifyAdminCredentials(ctx context.Context, w http.ResponseWriter, r *http.Request, username, password string) (*store.AdminUser, bool) {
	trimmed := strings.TrimSpace(username)
	safeActor := trimmed
	if !reAdminUsername.MatchString(trimmed) {
		// Never store or log malformed input (e.g. a password accidentally pasted into the username field).
		safeActor = "[invalid-username]"
	}
	admin, err := s.store.GetAdminByUsername(ctx, trimmed)
	if err != nil {
		// Constant-time timing guard: always run bcrypt even when username does not exist
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		_ = s.auditAdminAction(ctx, w, r, safeActor, "admin.login", safeActor, "denied", "invalid credentials")
		return nil, false
	}
	if err := bcrypt.CompareHashAndPassword([]byte(admin.PasswordHash), []byte(password)); err != nil {
		_ = s.auditAdminAction(ctx, w, r, admin.Username, "admin.login", admin.Username, "denied", "invalid credentials")
		return nil, false
	}
	if admin.Status != "" && admin.Status != store.AdminStatusActive {
		_ = s.auditAdminAction(ctx, w, r, admin.Username, "admin.login", admin.Username, "denied", "account disabled")
		return nil, false
	}
	_ = s.store.RecordAdminLogin(ctx, admin.ID)
	_ = s.auditAdminAction(ctx, w, r, admin.Username, "admin.login", admin.Username, "success", "signed in")
	return admin, true
}

// --- Root, Login & First-Run Setup ---

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if s.isFirstRun(r.Context()) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if _, ok := s.currentAdmin(r); !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/ui/overview", http.StatusSeeOther)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.isFirstRun(r.Context()) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	msg := ""
	if r.URL.Query().Get("setup") == "complete" {
		msg = "Initial setup is complete. Sign in with the administrator account you created."
	}
	s.renderTemplateBuf(w, "login.tmpl", map[string]any{
		"Username": "",
		"Message":  msg,
	})
}

func (s *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("login:"+clientIPFromReq(r), 20, time.Minute) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.renderTemplateBuf(w, "login.tmpl", map[string]any{"Error": "Too many login attempts; try again in a minute."})
		return
	}
	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	admin, ok := s.verifyAdminCredentials(r.Context(), w, r, username, password)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		s.renderTemplateBuf(w, "login.tmpl", map[string]any{
			"Username": username,
			"Error":    "Invalid administrator credentials or account disabled.",
		})
		return
	}
	s.setSessionCookie(w, r, admin)
	http.Redirect(w, r, "/ui/overview", http.StatusSeeOther)
}

func (s *Server) handleLogoutSubmit(w http.ResponseWriter, r *http.Request) {
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) buildSetupData(ctx context.Context, firstRun bool, draftCfg *config.Config, adminUser string, activeStep int, fieldErrs map[string]string, msg, errMsg string) map[string]any {
	cfg := draftCfg
	if cfg == nil {
		cfg = s.getConfig()
	}
	if activeStep < 1 || activeStep > 4 {
		activeStep = 1
	}
	curCfg := s.getConfig()
	var pkiCaps pki.Capabilities
	if pm := s.getPKIManager(); pm != nil {
		pkiCaps = pm.DetectCapabilities(ctx)
	}
	return map[string]any{
		"FirstRun":      firstRun,
		"AdminUsername": adminUser,
		"ActiveStep":    activeStep,
		"FieldErrors":   fieldErrs,
		"Readiness":     s.computeReadiness(ctx),
		"Caps":          pkiCaps,
		"Config":        cfg,
		"HasAuthSecret": curCfg.Radius.Authentication.Secret != "",
		"HasAcctSecret": curCfg.Radius.Accounting.Secret != "",
		"HasDASSecret":  curCfg.Radius.Disconnect.Secret != "",
		"HasMgmtPass":   curCfg.OpenVPN.ManagementPassword != "",
		"Message":       msg,
		"Error":         errMsg,
	}
}

func (s *Server) handleFirstRunSetupPage(w http.ResponseWriter, r *http.Request) {
	firstRun, dbErr := s.checkFirstRun(r.Context())
	if dbErr != nil {
		http.Error(w, "Database unavailable; unable to check setup state.", http.StatusServiceUnavailable)
		return
	}
	if !firstRun {
		if _, ok := s.currentAdmin(r); ok {
			http.Redirect(w, r, "/ui/setup", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.renderTemplateBuf(w, "setup_standalone.tmpl", s.buildSetupData(r.Context(), true, nil, "", 1, nil, "", ""))
}

func (s *Server) handleFirstRunSetupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("setup:"+clientIPFromReq(r), 10, time.Minute) {
		http.Error(w, "Too many setup attempts", http.StatusTooManyRequests)
		return
	}
	// Mutex prevents concurrent first-run setup TOCTOU races
	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	firstRun, dbErr := s.checkFirstRun(r.Context())
	if dbErr != nil {
		http.Error(w, "Database unavailable; unable to check setup state.", http.StatusServiceUnavailable)
		return
	}
	if !firstRun {
		http.Error(w, "Setup already completed; please sign in.", http.StatusForbidden)
		return
	}
	admin, draftCfg, draftUser, activeStep, fieldErrs, err := s.processSetupForm(r, true)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		data := s.buildSetupData(r.Context(), true, draftCfg, draftUser, activeStep, fieldErrs, "", err.Error())
		if r.Header.Get("HX-Request") == "true" {
			s.renderTemplateBuf(w, "setup.tmpl", data)
		} else {
			s.renderTemplateBuf(w, "setup_standalone.tmpl", data)
		}
		return
	}
	_ = s.auditAdminAction(r.Context(), w, r, admin.Username, "admin.bootstrap", admin.Username, "success", "initial setup completed")
	s.setSessionCookie(w, r, admin)
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", "/ui/overview?setup=complete")
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, "/ui/overview?setup=complete", http.StatusSeeOther)
}

func (s *Server) handleUISetup(w http.ResponseWriter, r *http.Request) {
	adminUser, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	s.renderPage(w, r, "setup", "System Setup", s.buildSetupData(r.Context(), false, nil, adminUser, 1, nil, "", ""))
}

func (s *Server) handleUISaveSetup(w http.ResponseWriter, r *http.Request) {
	adminUser, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	_, draftCfg, _, activeStep, fieldErrs, err := s.processSetupForm(r, false)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderPage(w, r, "setup", "System Setup", s.buildSetupData(r.Context(), false, draftCfg, adminUser, activeStep, fieldErrs, "", err.Error()))
		return
	}
	s.renderPage(w, r, "setup", "System Setup", s.buildSetupData(r.Context(), false, nil, adminUser, 1, nil, "System settings saved to PostgreSQL (secrets encrypted with AES-256-GCM) and hot-reloaded. Administrator accounts were not modified.", ""))
}

func (s *Server) processSetupForm(r *http.Request, firstRun bool) (*store.AdminUser, *config.Config, string, int, map[string]string, error) {
	_ = r.ParseForm()
	fieldErrs := map[string]string{}
	firstErrStep := 0
	recordErr := func(step int, field, msg string) {
		fieldErrs[field] = msg
		if firstErrStep == 0 || step < firstErrStep {
			firstErrStep = step
		}
	}

	var adminUser, adminPass string
	if firstRun {
		adminUser = strings.TrimSpace(r.FormValue("admin_username"))
		if adminUser == "" {
			recordErr(1, "admin_username", "Enter a portal administrator username.")
		} else if !reAdminUsername.MatchString(adminUser) {
			recordErr(1, "admin_username", "Use 1–64 letters, numbers, dots, underscores, or hyphens.")
		}
		adminPass = r.FormValue("admin_password")
		adminConfirm := r.FormValue("admin_password_confirm")
		if pwErr, cfErr := validateAdminPasswordPair(adminPass, adminConfirm); pwErr != "" || cfErr != "" {
			if pwErr != "" {
				recordErr(1, "admin_password", pwErr)
			}
			if cfErr != "" {
				recordErr(1, "admin_password_confirm", cfErr)
			}
		}
	}

	cur := s.getConfig()
	next := cur.Clone()
	next.SetupCompleted = true
	if ll := strings.TrimSpace(r.FormValue("log_level")); ll != "" {
		next.LogLevel = ll
	}

	ap := strings.ToLower(strings.TrimSpace(r.FormValue("auth_policy")))
	switch ap {
	case "radius_only", "local_only", "ldap_only", "chain":
		next.AuthPolicy = ap
	}
	if ao := strings.TrimSpace(r.FormValue("auth_order")); ao != "" {
		var order []string
		for _, p := range strings.Split(ao, ",") {
			t := strings.TrimSpace(strings.ToLower(p))
			if t == "radius" || t == "ldap" || t == "local" {
				order = append(order, t)
			}
		}
		if len(order) > 0 {
			next.AuthOrder = order
		}
	}
	next.AuthPolicy, next.AuthOrder = config.NormalizeAuthPolicy(next.AuthPolicy, next.AuthOrder)
	next.RequirePortalUser = r.FormValue("require_portal_user") == "on"

	nasID := strings.TrimSpace(r.FormValue("nas_identifier"))
	nasIP := strings.TrimSpace(r.FormValue("nas_ip"))
	if nasID == "" {
		recordErr(2, "nas_identifier", "Enter a NAS identifier.")
	}
	if nasIP == "" {
		recordErr(2, "nas_ip", "Enter the OpenVPN server IP address.")
	} else if net.ParseIP(nasIP) == nil {
		recordErr(2, "nas_ip", "NAS-IP-Address must be a valid IPv4 or IPv6 address.")
	}
	next.ServerInfo.Identifier = nasID
	next.ServerInfo.IpAddress = nasIP

	next.Radius.Enabled = r.FormValue("radius_enabled") == "on"
	next.Radius.AuthenticationOnly = r.FormValue("radius_auth_only") == "on"
	if next.AuthPolicy == "local_only" || next.AuthPolicy == "ldap_only" {
		if firstRun || r.FormValue("radius_enabled") != "on" {
			next.Radius.Enabled = false
			next.Radius.AuthenticationOnly = true
		}
		if next.AuthPolicy == "ldap_only" && firstRun {
			next.LDAP.Enabled = true
		}
	}
	if mm := strings.TrimSpace(r.FormValue("radius_mfa_mode")); mm == "phone_wait" || mm == "code" {
		next.Radius.MFAMode = mm
	}
	if rawTimeout := strings.TrimSpace(r.FormValue("radius_auth_timeout")); rawTimeout != "" {
		if at, err := strconv.Atoi(rawTimeout); err != nil || at < 5 || at > 180 {
			recordErr(2, "radius_auth_timeout", "Timeout must be between 5 and 180 seconds.")
		} else {
			next.Radius.AuthTimeoutSeconds = at
		}
	}

	// Secret carry-over guard: only carry over secret when destination server has NOT changed!
	newAuthSrv := strings.TrimSpace(r.FormValue("radius_auth_server"))
	next.Radius.Authentication.Server = newAuthSrv
	if v := r.FormValue("radius_auth_secret"); v != "" {
		next.Radius.Authentication.Secret = v
	} else if newAuthSrv != cur.Radius.Authentication.Server {
		next.Radius.Authentication.Secret = ""
	}

	newAcctSrv := strings.TrimSpace(r.FormValue("radius_acct_server"))
	next.Radius.Accounting.Server = newAcctSrv
	if v := r.FormValue("radius_acct_secret"); v != "" {
		next.Radius.Accounting.Secret = v
	} else if newAcctSrv != cur.Radius.Accounting.Server {
		next.Radius.Accounting.Secret = ""
	}

	next.Radius.Disconnect.Enabled = r.FormValue("das_enabled") == "on"
	next.Radius.Disconnect.ListenAddr = strings.TrimSpace(r.FormValue("das_listen_addr"))
	if v := r.FormValue("das_secret"); v != "" {
		next.Radius.Disconnect.Secret = v
	}
	allowedRaw := strings.TrimSpace(r.FormValue("das_allowed_clients"))
	next.Radius.Disconnect.AllowedClients = nil
	if allowedRaw != "" {
		for _, item := range strings.Split(allowedRaw, ",") {
			if t := strings.TrimSpace(item); t != "" {
				next.Radius.Disconnect.AllowedClients = append(next.Radius.Disconnect.AllowedClients, t)
			}
		}
	}
	if next.Radius.Disconnect.Enabled {
		if strings.TrimSpace(next.Radius.Disconnect.Secret) == "" {
			var sec [24]byte
			if _, rerr := rand.Read(sec[:]); rerr == nil {
				next.Radius.Disconnect.Secret = hex.EncodeToString(sec[:])
			}
		}
		if len(next.Radius.Disconnect.AllowedClients) == 0 && (next.AuthPolicy == "local_only" || next.AuthPolicy == "ldap_only") {
			next.Radius.Disconnect.AllowedClients = []string{"127.0.0.1"}
		}
	}

	newMgmtNet := strings.TrimSpace(r.FormValue("ovpn_mgmt_network"))
	newMgmtAddr := strings.TrimSpace(r.FormValue("ovpn_mgmt_addr"))
	if newMgmtNet == "tcp" || newMgmtNet == "unix" {
		next.OpenVPN.ManagementNetwork = newMgmtNet
	}
	next.OpenVPN.ManagementAddress = newMgmtAddr
	if v := r.FormValue("ovpn_mgmt_password"); v != "" {
		next.OpenVPN.ManagementPassword = v
	} else if newMgmtAddr != cur.OpenVPN.ManagementAddress {
		next.OpenVPN.ManagementPassword = ""
	}

	if n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ovpn_interim_sync"))); err == nil && n >= 0 {
		next.OpenVPN.InterimSyncSeconds = n
	}
	if rh := strings.TrimSpace(r.FormValue("ovpn_remote_host")); rh != "" {
		if strings.ContainsAny(rh, " \r\n\t\"'") {
			recordErr(3, "ovpn_remote_host", "Remote host cannot contain whitespace or quotes.")
		} else {
			next.OpenVPN.RemoteHost = rh
		}
	}
	if p, err := strconv.Atoi(strings.TrimSpace(r.FormValue("ovpn_remote_port"))); err == nil && p >= 1 && p <= 65535 {
		next.OpenVPN.RemotePort = p
	}
	if pr := strings.ToLower(strings.TrimSpace(r.FormValue("ovpn_proto"))); pr == "udp" || pr == "tcp" {
		next.OpenVPN.Proto = pr
	}
	if tg := strings.TrimSpace(r.FormValue("ovpn_tls_groups")); tg != "" {
		if strings.ContainsAny(tg, " \r\n\t\"'") {
			recordErr(3, "ovpn_tls_groups", "TLS groups cannot contain whitespace or quotes.")
		} else {
			next.OpenVPN.TLSGroups = tg
		}
	}
	if dc := strings.TrimSpace(r.FormValue("ovpn_data_ciphers")); dc != "" {
		if strings.ContainsAny(dc, " \r\n\t\"'") {
			recordErr(3, "ovpn_data_ciphers", "Data ciphers cannot contain whitespace or quotes.")
		} else {
			next.OpenVPN.DataCiphers = dc
		}
	}

	if alg := strings.TrimSpace(r.FormValue("pki_algorithm")); alg != "" {
		next.PKI.DefaultAlgorithm = alg
	}
	if org := strings.TrimSpace(r.FormValue("pki_org")); org != "" {
		next.PKI.Organization = org
	}

	redactedDraft := func() *config.Config {
		rc := next.RedactedCopy()
		return &rc
	}

	if len(fieldErrs) > 0 {
		// Return redacted draft config so non-secret edits are preserved and secrets are NEVER echoed
		return nil, redactedDraft(), adminUser, firstErrStep, fieldErrs, errors.New("Please correct the highlighted fields and try again.")
	}

	// Server-side wizard step gate: never persist first-run wizard submissions before explicit Step 4 review!
	// Direct API/programmatic POSTs that omit wizard_mode=1 remain supported.
	if firstRun && strings.TrimSpace(r.FormValue("wizard_mode")) == "1" {
		if strings.TrimSpace(r.FormValue("wizard_step")) != "4" || strings.TrimSpace(r.FormValue("wizard_confirmed")) != "1" {
			return nil, redactedDraft(), adminUser, 4, nil, errors.New("Review your settings on Step 4, re-enter your administrator password, and click Complete setup & sign in.")
		}
	}

	// Lock immutable system paths before persistence
	next.PKI.OpenSSLPath = "openssl"
	next.PKI.ExportDir = cur.PKI.ExportDir
	next.LogFile = cur.LogFile
	next.Database = cur.Database
	config.ApplyDefaults(next)

	// ONLY first-run bootstrap creates the initial portal admin — atomically with runtime settings!
	// If either step fails, neither admin nor SetupCompleted is committed, and in-memory state stays untouched.
	if firstRun {
		hash, err := bcrypt.GenerateFromPassword([]byte(adminPass), bcrypt.DefaultCost)
		if err != nil {
			return nil, redactedDraft(), adminUser, 1, nil, err
		}
		rawCfg, err := config.MarshalEncryptedConfig(s.box, next)
		if err != nil {
			return nil, redactedDraft(), adminUser, 4, nil, err
		}
		created, err := s.store.BootstrapFirstAdmin(r.Context(), adminUser, string(hash), "admin", config.SettingKeyRuntime, rawCfg)
		if err != nil {
			if errors.Is(err, store.ErrDuplicate) {
				return nil, redactedDraft(), adminUser, 1, map[string]string{"admin_username": "Administrator account already exists."}, errors.New("Setup already completed; existing administrator accounts were preserved.")
			}
			return nil, redactedDraft(), adminUser, 4, nil, fmt.Errorf("failed to persist initial setup: %w", err)
		}
		cloned := next.Clone()
		pm := pki.NewManager(cloned.PKI, cloned.OpenVPN, s.store)
		s.mu.Lock()
		s.cfg = cloned
		s.radClient = radiusclient.NewClient(cloned.Radius, cloned.ServerInfo)
		s.pkiMgr = pm
		cb := s.onConfigChanged
		s.mu.Unlock()
		if r.FormValue("auto_init_pqc_ca") == "on" {
			if _, caErr := s.store.GetActiveCA(r.Context()); caErr != nil {
				if _, initErr := pm.InitCA(r.Context(), cloned.PKI.Organization+" Root CA", cloned.PKI.DefaultAlgorithm, cloned.PKI.CAValidityDays); initErr != nil {
					log.Warnf("setup: optional PQC CA auto-init skipped (%s): %v", cloned.PKI.DefaultAlgorithm, initErr)
				}
			}
		}
		if cb != nil {
			cb(cloned.Clone())
		}
		return created, nil, adminUser, 4, nil, nil
	}

	// General authenticated config saves NEVER create or modify admin accounts.
	if err := s.applyUpdatedConfig(r.Context(), next); err != nil {
		return nil, redactedDraft(), adminUser, 4, nil, err
	}
	return nil, nil, "", 1, nil, nil
}

// --- HTMX UI Handlers ---

func (s *Server) renderOverview(w http.ResponseWriter, r *http.Request, msg, errMsg string) {
	ctx := r.Context()
	var loadErrs []string

	stats, statsErr := s.store.GetDashboardStats(ctx)
	statsUnavailable := statsErr != nil
	if statsErr != nil {
		log.Errorf("portal: overview stats query failed: %v", statsErr)
		loadErrs = append(loadErrs, "metrics")
		stats = &store.DashboardStats{}
	} else if stats == nil {
		stats = &store.DashboardStats{}
	}

	sessions, sessionsErr := s.store.ListSessions(ctx, store.SessionFilter{Status: store.SessionStatusActive, Limit: 8})
	sessionsUnavailable := sessionsErr != nil
	if sessionsErr != nil {
		log.Errorf("portal: overview active sessions query failed: %v", sessionsErr)
		loadErrs = append(loadErrs, "live sessions")
	}

	logs, logsErr := s.store.ListAuthLogs(ctx, "", 8)
	logsUnavailable := logsErr != nil
	if logsErr != nil {
		log.Errorf("portal: overview auth logs query failed: %v", logsErr)
		loadErrs = append(loadErrs, "authentication events")
	}

	admins, adminsErr := s.store.ListAdmins(ctx, "")
	adminsUnavailable := adminsErr != nil
	activeAdmins := 0
	if adminsErr != nil {
		log.Errorf("portal: overview admins query failed: %v", adminsErr)
		loadErrs = append(loadErrs, "administrator count")
	} else {
		for _, a := range admins {
			if a.Status == "" || a.Status == store.AdminStatusActive {
				activeAdmins++
			}
		}
	}

	loadError := ""
	if len(loadErrs) > 0 {
		loadError = "Unable to load " + strings.Join(loadErrs, ", ") + " from the store. Values shown as Unknown are unavailable, not zero."
	}

	var pkiCaps pki.Capabilities
	if pm := s.getPKIManager(); pm != nil {
		pkiCaps = pm.DetectCapabilities(ctx)
	}
	s.renderPage(w, r, "overview", "Overview", map[string]any{
		"Config":              s.getConfig(),
		"Stats":               stats,
		"StatsUnavailable":    statsUnavailable,
		"SessionsUnavailable": sessionsUnavailable,
		"LogsUnavailable":     logsUnavailable,
		"AdminsUnavailable":   adminsUnavailable,
		"LoadError":           loadError,
		"Message":             msg,
		"Error":               errMsg,
		"PKI":                 pkiCaps,
		"Readiness":           s.computeReadiness(ctx),
		"ActiveAdmins":        activeAdmins,
		"ActiveSessions":      sessions,
		"RecentLogs":          logs,
		"RefreshedAt":         time.Now().UTC(),
		"SetupJustCompleted":  r.URL.Query().Get("setup") == "complete",
	})
}

func (s *Server) handleUIOverview(w http.ResponseWriter, r *http.Request) {
	s.renderOverview(w, r, "", "")
}

func sanitizeStatusFilter(sf string) string {
	switch strings.ToLower(strings.TrimSpace(sf)) {
	case "active", "disabled", "archived", "all", "non_archived":
		return strings.ToLower(strings.TrimSpace(sf))
	default:
		return "non_archived"
	}
}

func sanitizeSessionFilter(sf string) string {
	switch strings.ToLower(strings.TrimSpace(sf)) {
	case "active", "stopped", "connecting", "":
		return strings.ToLower(strings.TrimSpace(sf))
	case "authenticating":
		return store.SessionStatusConnecting
	default:
		return "active"
	}
}

func (s *Server) renderUsersPanel(w http.ResponseWriter, r *http.Request, statusFilter, q, msg, errMsg string) {
	sf := sanitizeStatusFilter(statusFilter)
	users, err := s.store.ListUsers(r.Context(), q, sf)
	if err != nil && errMsg == "" {
		errMsg = "Failed to load users"
	}
	cfg := s.getConfig()
	data := map[string]any{
		"Users":        users,
		"StatusFilter": sf,
		"Query":        q,
		"AuthPolicy":   cfg.AuthPolicy,
		"AuthOrder":    cfg.AuthOrder,
		"Message":      msg,
		"Error":        errMsg,
	}
	if r.URL.Query().Get("partial") == "results" || r.Header.Get("HX-Target") == "users-results" {
		s.renderTemplateBuf(w, "users_results.tmpl", data)
		return
	}
	s.renderPage(w, r, "users", "Users", data)
}

func (s *Server) handleUITestLocalUserAuth(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("test-local:"+clientIPFromReq(r), 20, time.Minute) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	_ = r.ParseForm()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	u, err := plugin.AuthenticateLocalUser(r.Context(), s.store, r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		fmt.Fprintf(w, `<div class="alert alert-error" role="alert">Denied: %s</div>`, html.EscapeString(err.Error()))
		return
	}
	ip := u.FramedIP
	if ip == "" {
		ip = "Pool"
	}
	timeout := "No limit"
	if u.SessionTimeout > 0 {
		timeout = fmt.Sprintf("%ds", u.SessionTimeout)
	}
	maxSess := "Unlimited"
	if u.MaxSessions > 0 {
		maxSess = fmt.Sprintf("%d", u.MaxSessions)
	}
	cfg := s.getConfig()
	note := ""
	if cfg.AuthPolicy == "radius_only" || cfg.AuthPolicy == "ldap_only" {
		note = fmt.Sprintf(" Note: Active Auth Policy is %s — switch to Local Database only or Chain in System Setup to allow OpenVPN logins via PostgreSQL.", html.EscapeString(cfg.AuthPolicy))
	}
	fmt.Fprintf(w, `<div class="alert alert-ok" role="status">Accepted local user <strong>%s</strong> (Framed-IP: <span class="mono">%s</span> · Session-Timeout: <span class="mono">%s</span> · Max Sessions: <span class="mono">%s</span>).%s</div>`,
		html.EscapeString(u.Username), html.EscapeString(ip), html.EscapeString(timeout), html.EscapeString(maxSess), note)
}

func (s *Server) handleUIUsers(w http.ResponseWriter, r *http.Request) {
	s.renderUsersPanel(w, r, r.URL.Query().Get("status"), r.URL.Query().Get("q"), "", "")
}

func (s *Server) handleUICreateUser(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	sf := sanitizeStatusFilter(r.FormValue("status_filter"))
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" || strings.ContainsAny(username, "\r\n\t\"'") {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid username")
		return
	}
	framedIP := strings.TrimSpace(r.FormValue("framed_ip"))
	if framedIP != "" && (net.ParseIP(framedIP) == nil || net.ParseIP(framedIP).To4() == nil) {
		s.renderUsersPanel(w, r, sf, "", "", "Static VPN IP must be a valid IPv4 address")
		return
	}
	source := strings.ToLower(strings.TrimSpace(r.FormValue("auth_source")))
	if source == "" {
		source = store.AuthSourceLocal
	}
	var passHash string
	if source == store.AuthSourceLocal {
		pw := r.FormValue("password")
		if pw == "" {
			s.renderUsersPanel(w, r, sf, "", "", "Password is required for local PostgreSQL users")
			return
		}
		if len(pw) > 72 {
			s.renderUsersPanel(w, r, sf, "", "", "Password cannot exceed 72 bytes")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			s.renderUsersPanel(w, r, sf, "", "", "Failed to hash password")
			return
		}
		passHash = string(h)
	}
	stTimeout, _ := strconv.Atoi(r.FormValue("session_timeout"))
	maxSess, _ := strconv.Atoi(r.FormValue("max_sessions"))
	_, err := s.store.CreateUser(r.Context(), &store.User{
		Username:       username,
		PasswordHash:   passHash,
		AuthSource:     source,
		FullName:       strings.TrimSpace(r.FormValue("full_name")),
		Email:          strings.TrimSpace(r.FormValue("email")),
		Enabled:        true,
		Status:         store.UserStatusActive,
		FramedIP:       framedIP,
		SessionTimeout: stTimeout,
		MaxSessions:    maxSess,
		ClassName:      strings.TrimSpace(r.FormValue("class_name")),
		Notes:          strings.TrimSpace(r.FormValue("notes")),
	})
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "Failed to create user (username may already exist)")
		return
	}
	s.renderUsersPanel(w, r, sf, "", fmt.Sprintf("User '%s' created.", username), "")
}

func (s *Server) renderUserDetailPanel(w http.ResponseWriter, r *http.Request, id int64, msg, errMsg string) {
	ctx := r.Context()
	_, _ = s.store.CleanupAbandonedSessions(ctx, store.DefaultConnectingSessionTTL)
	u, err := s.store.GetUserByID(ctx, id)
	if err != nil {
		s.renderUsersPanel(w, r, "non_archived", "", "", "User not found")
		return
	}
	allSessions, _ := s.store.ListSessions(ctx, store.SessionFilter{Username: u.Username, Limit: 100})
	var activeSessions, connectingSessions, history []store.Session
	var totalIn, totalOut int64
	for _, sess := range allSessions {
		if !strings.EqualFold(sess.Username, u.Username) {
			continue
		}
		totalIn += sess.InputOctets
		totalOut += sess.OutputOctets
		history = append(history, sess)
		if sess.Status == store.SessionStatusActive {
			activeSessions = append(activeSessions, sess)
		} else if store.IsPreConnectStatus(sess.Status) {
			connectingSessions = append(connectingSessions, sess)
		}
	}
	allCerts, _ := s.store.ListCertificates(ctx, store.CertTypeClient, u.Username)
	var userCerts []store.Certificate
	for _, c := range allCerts {
		if strings.EqualFold(c.Username, u.Username) || strings.EqualFold(c.CommonName, u.Username) || (c.UserID != nil && *c.UserID == u.ID) {
			userCerts = append(userCerts, c)
		}
	}
	allLogs, _ := s.store.ListAuthLogs(ctx, u.Username, 50)
	var userLogs []store.AuthLog
	for _, l := range allLogs {
		if strings.EqualFold(l.Username, u.Username) {
			userLogs = append(userLogs, l)
		}
	}
	s.renderPage(w, r, "user_detail", "Client: "+u.Username, map[string]any{
		"User":               u,
		"ActiveSessions":     activeSessions,
		"ConnectingSessions": connectingSessions,
		"History":            history,
		"Certs":          userCerts,
		"AuthLogs":       userLogs,
		"TotalIn":        totalIn,
		"TotalOut":       totalOut,
		"Message":        msg,
		"Error":          errMsg,
	})
}

func (s *Server) handleUIUserDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, "non_archived", "", "", "Invalid user ID")
		return
	}
	s.renderUserDetailPanel(w, r, id, "", "")
}

func (s *Server) handleUIUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, "non_archived", "", "", "Invalid user ID")
		return
	}
	existing, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.renderUsersPanel(w, r, "non_archived", "", "", "User not found")
		return
	}
	_ = r.ParseForm()
	framedIP := strings.TrimSpace(r.FormValue("framed_ip"))
	if framedIP != "" && (net.ParseIP(framedIP) == nil || net.ParseIP(framedIP).To4() == nil) {
		s.renderUserDetailPanel(w, r, id, "", "Static VPN IP must be a valid IPv4 address")
		return
	}
	existing.FullName = strings.TrimSpace(r.FormValue("full_name"))
	existing.Email = strings.TrimSpace(r.FormValue("email"))
	if src := strings.TrimSpace(r.FormValue("auth_source")); src == store.AuthSourceLocal || src == store.AuthSourceLDAP {
		existing.AuthSource = src
	}
	existing.FramedIP = framedIP
	existing.ClassName = strings.TrimSpace(r.FormValue("class_name"))
	existing.SessionTimeout, _ = strconv.Atoi(r.FormValue("session_timeout"))
	existing.IdleTimeout, _ = strconv.Atoi(r.FormValue("idle_timeout"))
	existing.MaxSessions, _ = strconv.Atoi(r.FormValue("max_sessions"))
	existing.Notes = strings.TrimSpace(r.FormValue("notes"))
	if pw := r.FormValue("password"); pw != "" {
		if len(pw) > 72 {
			s.renderUserDetailPanel(w, r, id, "", "Password cannot exceed 72 bytes")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
		if err != nil {
			s.renderUserDetailPanel(w, r, id, "", "Failed to hash password")
			return
		}
		existing.PasswordHash = string(h)
	} else {
		existing.PasswordHash = ""
	}
	if _, err := s.store.UpdateUser(r.Context(), existing); err != nil {
		s.renderUserDetailPanel(w, r, id, "", "Failed to update client policy")
		return
	}
	s.renderUserDetailPanel(w, r, id, "Client VPN policy updated in PostgreSQL.", "")
}

func (s *Server) handleUIUserIssueCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, "non_archived", "", "", "Invalid user ID")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.renderUsersPanel(w, r, "non_archived", "", "", "User not found")
		return
	}
	_ = r.ParseForm()
	alg := strings.TrimSpace(r.FormValue("algorithm"))
	uid := u.ID
	cert, err := s.getPKIManager().IssueCertificate(r.Context(), store.CertTypeClient, u.Username, u.Username, &uid, alg, nil, 0)
	if err != nil {
		s.renderUserDetailPanel(w, r, id, "", "Issue cert failed (initialize Root CA in PQC Certificates first): "+err.Error())
		return
	}
	s.renderUserDetailPanel(w, r, id, fmt.Sprintf("Issued PQC client certificate (%s). Ready to download .ovpn!", cert.Algorithm), "")
}

func (s *Server) handleUIUserRevokeCert(w http.ResponseWriter, r *http.Request) {
	id, err1 := strconv.ParseInt(r.PathValue("id"), 10, 64)
	certID, err2 := strconv.ParseInt(r.PathValue("certId"), 10, 64)
	if err1 != nil || err2 != nil || id <= 0 || certID <= 0 {
		s.renderUsersPanel(w, r, "non_archived", "", "", "Invalid ID")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.renderUsersPanel(w, r, "non_archived", "", "", "User not found")
		return
	}
	cert, err := s.store.GetCertificateByID(r.Context(), certID)
	if err != nil {
		s.renderUserDetailPanel(w, r, id, "", "Certificate not found")
		return
	}
	// Verify certificate belongs to this client (prevents revoking server cert or another user's cert!)
	owned := cert.CertType == store.CertTypeClient &&
		((cert.UserID != nil && *cert.UserID == u.ID) || strings.EqualFold(cert.Username, u.Username) || strings.EqualFold(cert.CommonName, u.Username))
	if !owned {
		s.renderUserDetailPanel(w, r, id, "", "Certificate does not belong to this client")
		return
	}
	if err := s.store.RevokeCertificate(r.Context(), certID, "revoked from client detail"); err != nil {
		s.renderUserDetailPanel(w, r, id, "", "Failed to revoke certificate")
		return
	}
	s.renderUserDetailPanel(w, r, id, "Certificate revoked. Export or reload CRL in OpenVPN.", "")
}

func (s *Server) handleUIDisableUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sf := sanitizeStatusFilter(r.URL.Query().Get("status"))
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid user ID")
		return
	}
	existing, gerr := s.store.GetUserByID(r.Context(), id)
	if gerr != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	activeBefore, activeErr := s.store.CountActiveSessionsByUser(r.Context(), existing.Username)
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusDisabled)
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	res := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0)
	confirmed, allNotFound, anyFailure, summary := evaluateDisconnectOutcome(res)
	var msg, errMsg string
	switch {
	case confirmed:
		msg = fmt.Sprintf("VPN disabled for '%s' and live tunnel closure confirmed (%s).", u.Username, summary)
	case activeErr == nil && activeBefore == 0 && allNotFound && !anyFailure:
		msg = fmt.Sprintf("VPN disabled for '%s' (no active tunnels).", u.Username)
	default:
		errMsg = fmt.Sprintf("VPN disabled for '%s' in database, but live tunnel disconnect was not confirmed → %s", u.Username, summary)
	}
	if r.URL.Query().Get("from") == "detail" {
		s.renderUserDetailPanel(w, r, id, msg, errMsg)
		return
	}
	s.renderUsersPanel(w, r, sf, "", msg, errMsg)
}

func (s *Server) handleUIArchiveUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sf := sanitizeStatusFilter(r.URL.Query().Get("status"))
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid user ID")
		return
	}
	existing, gerr := s.store.GetUserByID(r.Context(), id)
	if gerr != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	activeBefore, activeErr := s.store.CountActiveSessionsByUser(r.Context(), existing.Username)
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusArchived)
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	res := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0)
	confirmed, allNotFound, anyFailure, summary := evaluateDisconnectOutcome(res)
	var msg, errMsg string
	switch {
	case confirmed:
		msg = fmt.Sprintf("User '%s' archived and live tunnel closure confirmed (%s). Click 'Make active again' anytime to restore.", u.Username, summary)
	case activeErr == nil && activeBefore == 0 && allNotFound && !anyFailure:
		msg = fmt.Sprintf("User '%s' archived (no active tunnels). Click 'Make active again' anytime to restore.", u.Username)
	default:
		errMsg = fmt.Sprintf("User '%s' was archived in database, but live tunnel disconnect was not confirmed → %s", u.Username, summary)
	}
	if r.URL.Query().Get("from") == "detail" {
		s.renderUserDetailPanel(w, r, id, msg, errMsg)
		return
	}
	s.renderUsersPanel(w, r, sf, "", msg, errMsg)
}

func (s *Server) handleUIActivateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sf := sanitizeStatusFilter(r.URL.Query().Get("status"))
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid user ID")
		return
	}
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusActive)
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	msg := fmt.Sprintf("VPN enabled — user '%s' is now ACTIVE again!", u.Username)
	if r.URL.Query().Get("from") == "detail" {
		s.renderUserDetailPanel(w, r, id, msg, "")
		return
	}
	s.renderUsersPanel(w, r, sf, "", msg, "")
}

func (s *Server) handleUIDisconnectUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sf := sanitizeStatusFilter(r.URL.Query().Get("status"))
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid user ID")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	res := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0)
	confirmed, _, _, summary := evaluateDisconnectOutcome(res)
	var msg, errMsg string
	if confirmed {
		msg = fmt.Sprintf("Confirmed RFC 5176 tunnel disconnect for '%s' (%s).", u.Username, summary)
	} else {
		errMsg = fmt.Sprintf("Disconnect not confirmed for '%s' → %s", u.Username, summary)
	}
	if r.URL.Query().Get("from") == "detail" {
		s.renderUserDetailPanel(w, r, id, msg, errMsg)
		return
	}
	s.renderUsersPanel(w, r, sf, "", msg, errMsg)
}

func (s *Server) handleUIDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	sf := sanitizeStatusFilter(r.URL.Query().Get("status"))
	if err != nil || id <= 0 {
		s.renderUsersPanel(w, r, sf, "", "", "Invalid user ID")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "User not found")
		return
	}
	if u.Status != store.UserStatusArchived {
		s.renderUsersPanel(w, r, sf, "", "", "Archive user first before permanently deleting")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		s.renderUsersPanel(w, r, sf, "", "", "Failed to delete user")
		return
	}
	s.renderUsersPanel(w, r, sf, "", "Archived user permanently deleted.", "")
}

func evaluateDisconnectOutcome(res []radiusclient.DisconnectResponse) (confirmed bool, allNotFound bool, anyFailure bool, summary string) {
	summary = summarizeDisconnect(res)
	if len(res) == 0 {
		return false, false, true, "no DAS targets configured"
	}
	ackCount := 0
	notFoundCount := 0
	hardFailCount := 0
	for _, item := range res {
		if item.Accepted {
			ackCount++
			continue
		}
		if item.ErrorCause == 503 {
			notFoundCount++
			continue
		}
		hardFailCount++
	}
	confirmed = ackCount > 0 && hardFailCount == 0
	allNotFound = ackCount == 0 && hardFailCount == 0 && notFoundCount == len(res)
	anyFailure = hardFailCount > 0
	return confirmed, allNotFound, anyFailure, summary
}

func summarizeDisconnect(res []radiusclient.DisconnectResponse) string {
	if len(res) == 0 {
		return "no DAS targets"
	}
	parts := make([]string, 0, len(res))
	for _, item := range res {
		detail := item.Code
		if item.ErrorCauseText != "" {
			detail += " (" + item.ErrorCauseText + ")"
		}
		parts = append(parts, fmt.Sprintf("%s: %s", item.Target, detail))
	}
	return strings.Join(parts, ", ")
}

// --- Sessions UI ---

func (s *Server) renderSessionsPanel(w http.ResponseWriter, r *http.Request, statusFilter, msg, errMsg, dmJSON string) {
	sf := sanitizeSessionFilter(statusFilter)
	_, _ = s.store.CleanupAbandonedSessions(r.Context(), store.DefaultConnectingSessionTTL)
	sessions, err := s.store.ListSessions(r.Context(), store.SessionFilter{Status: sf, Limit: 200})
	if err != nil && errMsg == "" {
		errMsg = "Failed to load sessions"
	}
	s.renderPage(w, r, "sessions", "Sessions & RFC 5176", map[string]any{
		"Sessions":       sessions,
		"StatusFilter":   sf,
		"Message":        msg,
		"Error":          errMsg,
		"DisconnectJSON": dmJSON,
	})
}

func (s *Server) handleUISessions(w http.ResponseWriter, r *http.Request) {
	st := "active"
	if r.URL.Query().Has("status") {
		st = sanitizeSessionFilter(r.URL.Query().Get("status"))
	}
	s.renderSessionsPanel(w, r, st, "", "", "")
}

func (s *Server) handleUIDisconnectSession(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	req := radiusclient.DisconnectRequest{
		AcctSessionID:   strings.TrimSpace(r.FormValue("acct_session_id")),
		Username:        strings.TrimSpace(r.FormValue("username")),
		FramedIPAddress: strings.TrimSpace(r.FormValue("framed_ip")),
	}
	sf := sanitizeSessionFilter(r.FormValue("status_filter"))
	if req.AcctSessionID == "" && req.Username == "" && req.FramedIPAddress == "" {
		s.renderSessionsPanel(w, r, sf, "", "Provide at least User-Name, Acct-Session-Id, or Framed-IP-Address.", "")
		return
	}
	results := s.disconnectTargets(r.Context(), req, 0)
	confirmed, _, _, summary := evaluateDisconnectOutcome(results)
	if r.FormValue("from") == "overview" {
		if confirmed {
			s.renderOverview(w, r, "Confirmed live tunnel disconnect → "+summary, "")
		} else {
			s.renderOverview(w, r, "", "Disconnect not confirmed → "+summary)
		}
		return
	}
	if r.FormValue("from") == "user_detail" {
		uid, _ := strconv.ParseInt(r.FormValue("user_id"), 10, 64)
		if confirmed {
			s.renderUserDetailPanel(w, r, uid, "Confirmed live tunnel disconnect → "+summary, "")
		} else {
			s.renderUserDetailPanel(w, r, uid, "", "Disconnect not confirmed → "+summary)
		}
		return
	}
	raw, _ := json.MarshalIndent(results, "", "  ")
	if confirmed {
		s.renderSessionsPanel(w, r, sf, "RFC 5176 Disconnect-ACK received (live tunnel closure confirmed).", "", string(raw))
	} else {
		s.renderSessionsPanel(w, r, sf, "", "Disconnect-Request not confirmed (NAK/error — see details below).", string(raw))
	}
}

// --- PQC PKI UI ---

func (s *Server) renderPKIPanel(w http.ResponseWriter, r *http.Request, typeFilter, msg, errMsg string) {
	ctx := r.Context()
	pm := s.getPKIManager()
	caps := pm.DetectCapabilities(ctx)
	ca, _ := s.store.GetActiveCA(ctx)
	certs, _ := s.store.ListCertificates(ctx, typeFilter, "")
	s.renderPage(w, r, "pki", "PQC Certificates", map[string]any{
		"Config":     s.getConfig(),
		"Caps":       caps,
		"CA":         ca,
		"Certs":      certs,
		"TypeFilter": typeFilter,
		"Message":    msg,
		"Error":      errMsg,
	})
}

func (s *Server) handleUIPKI(w http.ResponseWriter, r *http.Request) {
	s.renderPKIPanel(w, r, r.URL.Query().Get("type"), "", "")
}

func (s *Server) handleUIInitCA(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	cn := strings.TrimSpace(r.FormValue("common_name"))
	alg := strings.TrimSpace(r.FormValue("algorithm"))
	days, _ := strconv.Atoi(r.FormValue("validity_days"))
	ca, err := s.getPKIManager().InitCA(r.Context(), cn, alg, days)
	if err != nil {
		s.renderPKIPanel(w, r, "", "", "Init CA failed: "+err.Error())
		return
	}
	s.renderPKIPanel(w, r, "", fmt.Sprintf("Initialized PQC Root CA '%s' (%s) — private key encrypted in PostgreSQL.", ca.Name, ca.Algorithm), "")
}

func (s *Server) handleUIIssueCert(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	certType := strings.TrimSpace(r.FormValue("cert_type"))
	cn := strings.TrimSpace(r.FormValue("common_name"))
	username := strings.TrimSpace(r.FormValue("username"))
	if username == "" && certType == store.CertTypeClient {
		username = cn
	}
	alg := strings.TrimSpace(r.FormValue("algorithm"))
	days, _ := strconv.Atoi(r.FormValue("validity_days"))
	var sans []string
	if raw := strings.TrimSpace(r.FormValue("sans")); raw != "" {
		for _, p := range strings.Split(raw, ",") {
			if t := strings.TrimSpace(p); t != "" {
				sans = append(sans, t)
			}
		}
	}
	cert, err := s.getPKIManager().IssueCertificate(r.Context(), certType, cn, username, nil, alg, sans, days)
	if err != nil {
		s.renderPKIPanel(w, r, "", "", "Issue certificate failed: "+err.Error())
		return
	}
	s.renderPKIPanel(w, r, "", fmt.Sprintf("Issued %s certificate '%s' (%s).", cert.CertType, cert.CommonName, cert.Algorithm), "")
}

func (s *Server) handleUIQuickClientCert(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	uid, _ := strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
	var uidPtr *int64
	if uid > 0 {
		uidPtr = &uid
	}
	cert, err := s.getPKIManager().IssueCertificate(r.Context(), store.CertTypeClient, username, username, uidPtr, "", nil, 0)
	if err != nil {
		s.renderPKIPanel(w, r, "", "", "Cannot issue PQC cert (initialize Root CA first): "+err.Error())
		return
	}
	s.renderPKIPanel(w, r, "", fmt.Sprintf("Issued PQC client certificate for '%s' (%s).", cert.CommonName, cert.Algorithm), "")
}

func (s *Server) handleUIRevokeCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderPKIPanel(w, r, "", "", "Invalid certificate ID")
		return
	}
	if err := s.store.RevokeCertificate(r.Context(), id, "revoked via portal"); err != nil {
		s.renderPKIPanel(w, r, "", "", "Failed to revoke certificate")
		return
	}
	s.renderPKIPanel(w, r, "", "Certificate revoked. Download or export updated CRL to OpenVPN.", "")
}

func (s *Server) handleUIExportPKI(w http.ResponseWriter, r *http.Request) {
	if err := s.getPKIManager().ExportToDir(r.Context(), ""); err != nil {
		s.renderPKIPanel(w, r, "", "", "Export failed: "+err.Error())
		return
	}
	s.renderPKIPanel(w, r, "", "Atomically exported ca.crt, server.crt, server.key, tls-crypt.key, and crl.pem to "+s.getConfig().PKI.ExportDir, "")
}

// --- LDAP / AD / OpenLDAP UI ---

func (s *Server) renderLDAPPanel(w http.ResponseWriter, r *http.Request, msg, errMsg string) {
	cfg := s.getConfig()
	s.renderPage(w, r, "ldap", "LDAP / AD / OpenLDAP", map[string]any{
		"LDAP":        cfg.LDAP,
		"HasBindPass": cfg.LDAP.BindPassword != "",
		"Message":     msg,
		"Error":       errMsg,
	})
}

func (s *Server) handleUILDAP(w http.ResponseWriter, r *http.Request) {
	s.renderLDAPPanel(w, r, "", "")
}

func (s *Server) parseLDAPForm(r *http.Request, current config.LDAPConfig) config.LDAPConfig {
	_ = r.ParseForm()
	timeout, _ := strconv.Atoi(r.FormValue("timeout_seconds"))
	if timeout <= 0 {
		timeout = 5
	}
	newURL := strings.TrimSpace(r.FormValue("url"))
	newStartTLS := r.FormValue("starttls") == "on"
	bindPass := r.FormValue("bind_password")
	// Secret carry-over guard (Carbon H-1): NEVER send stored BindPassword to a changed URL or downgraded plaintext LDAP!
	if bindPass == "" {
		sameHost := strings.EqualFold(newURL, current.URL)
		notDowngraded := !current.StartTLS || newStartTLS || strings.HasPrefix(strings.ToLower(newURL), "ldaps://")
		if sameHost && notDowngraded {
			bindPass = current.BindPassword
		}
	}
	return config.LDAPConfig{
		Enabled:            r.FormValue("enabled") == "on",
		DirectoryType:      strings.TrimSpace(r.FormValue("directory_type")),
		URL:                newURL,
		BaseDN:             strings.TrimSpace(r.FormValue("base_dn")),
		Domain:             strings.TrimSpace(r.FormValue("domain")),
		BindDN:             strings.TrimSpace(r.FormValue("bind_dn")),
		BindPassword:       bindPass,
		UserFilter:         strings.TrimSpace(r.FormValue("user_filter")),
		GroupDN:            strings.TrimSpace(r.FormValue("group_dn")),
		AttrUsername:       strings.TrimSpace(r.FormValue("attr_username")),
		AttrFullName:       strings.TrimSpace(r.FormValue("attr_full_name")),
		AttrEmail:          strings.TrimSpace(r.FormValue("attr_email")),
		StartTLS:           newStartTLS,
		InsecureSkipVerify: r.FormValue("insecure_skip_verify") == "on",
		NestedGroups:       r.FormValue("nested_groups") == "on",
		AutoProvision:      r.FormValue("auto_provision") == "on",
		TimeoutSeconds:     timeout,
	}
}

func (s *Server) handleUISaveLDAP(w http.ResponseWriter, r *http.Request) {
	next := s.getConfig()
	next.LDAP = s.parseLDAPForm(r, next.LDAP)
	if err := s.applyUpdatedConfig(r.Context(), next); err != nil {
		s.renderLDAPPanel(w, r, "", "Save LDAP settings failed")
		return
	}
	s.renderLDAPPanel(w, r, "LDAP / AD / OpenLDAP settings saved to PostgreSQL (bind password encrypted with MASTER_KEY).", "")
}

func (s *Server) handleUITestLDAP(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("test-ldap:"+clientIPFromReq(r), 15, time.Minute) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	cur := s.getConfig().LDAP
	testCfg := s.parseLDAPForm(r, cur)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := ldapauth.NewClient(testCfg).TestConnection(r.Context()); err != nil {
		fmt.Fprintf(w, `<div class="alert alert-error">%s</div>`, html.EscapeString(err.Error()))
		return
	}
	fmt.Fprint(w, `<div class="alert alert-ok">Connected and bound to LDAP / AD server successfully!</div>`)
}

func (s *Server) handleUITestLDAPAuth(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("test-ldap-auth:"+clientIPFromReq(r), 15, time.Minute) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	_ = r.ParseForm()
	cfg := s.getConfig().LDAP
	cfg.Enabled = true
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	res, err := ldapauth.NewClient(cfg).Authenticate(r.Context(), r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		fmt.Fprintf(w, `<div class="alert alert-error">%s</div>`, html.EscapeString(err.Error()))
		return
	}
	raw, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintf(w, `<div class="alert alert-ok">Directory authentication succeeded!</div><pre class="code-box">%s</pre>`, html.EscapeString(string(raw)))
}

func (s *Server) handleUISearchLDAP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	cfg := s.getConfig().LDAP
	cfg.Enabled = true
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	users, err := ldapauth.NewClient(cfg).SearchUsers(r.Context(), q, 50)
	if err != nil {
		fmt.Fprintf(w, `<div class="alert alert-error">%s</div>`, html.EscapeString(err.Error()))
		return
	}
	if len(users) == 0 {
		fmt.Fprint(w, `<p class="muted">No directory users matched.</p>`)
		return
	}
	var sb strings.Builder
	sb.WriteString(`<div class="table-wrap"><table class="table"><thead><tr><th>Username</th><th>Full Name</th><th>Email</th><th>Import</th></tr></thead><tbody>`)
	for _, u := range users {
		sb.WriteString(fmt.Sprintf(`<tr><td><strong>%s</strong></td><td>%s</td><td>%s</td><td><button class="btn btn-sm btn-primary" hx-post="/ui/ldap/import" hx-vals='%s' hx-target="this" hx-swap="outerHTML">Import</button></td></tr>`,
			html.EscapeString(u.Username), html.EscapeString(u.FullName), html.EscapeString(u.Email),
			html.EscapeString(mustJSON(map[string]string{"username": u.Username, "full_name": u.FullName, "email": u.Email, "dn": u.DN})),
		))
	}
	sb.WriteString(`</tbody></table></div>`)
	_, _ = w.Write([]byte(sb.String()))
}

func (s *Server) handleUIImportLDAPUser(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	_, err := s.store.CreateUser(r.Context(), &store.User{
		Username:   strings.TrimSpace(r.FormValue("username")),
		AuthSource: store.AuthSourceLDAP,
		FullName:   strings.TrimSpace(r.FormValue("full_name")),
		Email:      strings.TrimSpace(r.FormValue("email")),
		Enabled:    true,
		Status:     store.UserStatusActive,
		Notes:      "Imported from directory: " + strings.TrimSpace(r.FormValue("dn")),
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if errors.Is(err, store.ErrDuplicate) {
		fmt.Fprint(w, `<span class="badge badge-amber">Already exists</span>`)
		return
	}
	if err != nil {
		fmt.Fprint(w, `<span class="badge badge-red">Import failed</span>`)
		return
	}
	fmt.Fprint(w, `<span class="badge badge-green">Imported</span>`)
}

// --- RADIUS & NAS UI ---

func (s *Server) renderRadiusPanel(w http.ResponseWriter, r *http.Request, msg, errMsg string) {
	nasList, _ := s.store.ListNASClients(r.Context())
	s.renderPage(w, r, "radius", "RADIUS & NAS", map[string]any{
		"Config":  s.getConfig(),
		"NASList": nasList,
		"Message": msg,
		"Error":   errMsg,
	})
}

func (s *Server) handleUIRadius(w http.ResponseWriter, r *http.Request) {
	s.renderRadiusPanel(w, r, "", "")
}

func (s *Server) handleUITestRadiusAuth(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("test-rad:"+clientIPFromReq(r), 15, time.Minute) {
		http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	_ = r.ParseForm()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	rc := s.getRadiusClient()
	if rc == nil {
		fmt.Fprint(w, `<div class="alert alert-error">RADIUS client is not configured</div>`)
		return
	}
	resp, err := rc.Authenticate(r.Context(), radiusclient.AuthRequest{
		Username:         r.FormValue("username"),
		Password:         r.FormValue("password"),
		CallingStationID: "portal-test",
	})
	if err != nil {
		fmt.Fprintf(w, `<div class="alert alert-error">%s</div>`, html.EscapeString(err.Error()))
		return
	}
	raw, _ := json.MarshalIndent(resp, "", "  ")
	cls := "alert-error"
	if resp.Accepted {
		cls = "alert-ok"
	} else if resp.Challenged {
		cls = "alert-info"
	}
	fmt.Fprintf(w, `<div class="alert %s">RADIUS Reply: %s</div><pre class="code-box">%s</pre>`, cls, html.EscapeString(resp.Code), html.EscapeString(string(raw)))
}

func (s *Server) handleUICreateNAS(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ipStr := strings.TrimSpace(r.FormValue("ip_address"))
	if net.ParseIP(ipStr) == nil {
		s.renderRadiusPanel(w, r, "", "NAS IP address must be a valid IPv4/IPv6 address")
		return
	}
	port, _ := strconv.Atoi(r.FormValue("coa_port"))
	if port <= 0 || port > 65535 {
		port = 3799
	}
	_, err := s.store.CreateNASClient(r.Context(), &store.NASClient{
		Name:        strings.TrimSpace(r.FormValue("name")),
		IPAddress:   ipStr,
		Secret:      r.FormValue("secret"),
		CoAPort:     port,
		Description: strings.TrimSpace(r.FormValue("description")),
		Enabled:     true,
	})
	if err != nil {
		s.renderRadiusPanel(w, r, "", "Failed to add NAS target")
		return
	}
	s.renderRadiusPanel(w, r, "Remote NAS target saved (secret encrypted with MASTER_KEY).", "")
}

func (s *Server) handleUIDeleteNAS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderRadiusPanel(w, r, "", "Invalid NAS ID")
		return
	}
	if err := s.store.DeleteNASClient(r.Context(), id); err != nil {
		s.renderRadiusPanel(w, r, "", "NAS target not found")
		return
	}
	s.renderRadiusPanel(w, r, "NAS target removed.", "")
}

// --- Logs & OpenVPN 2.x Config UI ---

func (s *Server) handleUILogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	logs, _ := s.store.ListAuthLogs(r.Context(), q, 150)
	s.renderPage(w, r, "logs", "Logs & OpenVPN Setup", map[string]any{
		"Logs":       logs,
		"Query":      q,
		"ServerConf": s.buildOpenVPNSnippet(),
	})
}

func (s *Server) buildOpenVPNSnippet() string {
	cfg := s.getConfig()
	mgmtHost := cfg.OpenVPN.ManagementAddress
	if mgmtHost == "" {
		mgmtHost = "/run/openvpn/server.sock"
	}
	mgmtDirective := "management /run/openvpn/server.sock unix\nmanagement-client-group ovpnradius"
	if cfg.OpenVPN.ManagementNetwork == "tcp" {
		if h, p, err := net.SplitHostPort(mgmtHost); err == nil {
			mgmtDirective = fmt.Sprintf("management %s %s /etc/openvpn/mgmt.pwd", h, p)
		}
	} else {
		mgmtDirective = fmt.Sprintf("management %s unix\nmanagement-client-group ovpnradius", mgmtHost)
	}
	pkiDir := cfg.PKI.ExportDir
	if pkiDir == "" {
		pkiDir = "/etc/openvpn/pki"
	}
	handWindow := cfg.Radius.AuthTimeoutSeconds + 5
	if handWindow < 70 {
		handWindow = 70
	}
	return fmt.Sprintf(`# OpenVPN 2.x (latest) Community Edition Server Configuration
# Post-Quantum PKI (ML-DSA-65 + X25519MLKEM768) + Deferred RADIUS (Push MFA phone_wait / CRV1) + RFC 5176 DAS
port %d
proto %s
dev tun
topology subnet
server 10.8.0.0 %s
ifconfig-pool-persist /var/log/openvpn/ipp.txt

# Post-Quantum Cryptography (PQC) Certificates & TLS 1.3 Hybrid Key Exchange (OpenSSL 3.5+)
ca %s/ca.crt
cert %s/server.crt
key %s/server.key
dh none
tls-crypt %s/tls-crypt.key
crl-verify %s/crl.pem
remote-cert-tls client
tls-version-min 1.3
tls-groups %s
data-ciphers %s
auth SHA512

# Single-Binary OpenVPN Hooks (reads ONLY DATABASE_URL & MASTER_KEY from /etc/openvpn/plugin/env)
# Deferred auth exits 2 immediately so 60s phone_wait approvals never block other users
# Run OpenVPN as User=openvpn (Group=ovpnradius) with LimitNPROC=128 & TasksMax=128 override!
# Install deploy/systemd/openvpn-server-override.conf and deploy/systemd/ovpn-radius-tmpfiles.conf.
script-security 2
tmp-dir /run/openvpn/tmp
hand-window %d
auth-user-pass-verify "/usr/local/bin/ovpn-radius auth" via-file
client-connect "/usr/local/bin/ovpn-radius acct"
client-disconnect "/usr/local/bin/ovpn-radius stop"

# OpenVPN Management Interface (Required for RFC 5176 Disconnect, Session-Timeout & Interim Accounting)
%s

user openvpn
group ovpnradius
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
keepalive 10 120
reneg-sec 3600
persist-key
persist-tun
status /var/log/openvpn/openvpn-status.log 3
verb 3
`,
		cfg.OpenVPN.RemotePort, cfg.OpenVPN.Proto, cfg.OpenVPN.SubnetMask,
		pkiDir, pkiDir, pkiDir, pkiDir, pkiDir,
		cfg.OpenVPN.TLSGroups, cfg.OpenVPN.DataCiphers, handWindow, mgmtDirective,
	)
}

// --- Shared RFC 5176 Multi-NAS Fan-out Disconnect ---

func (s *Server) disconnectTargets(ctx context.Context, req radiusclient.DisconnectRequest, nasID int64) []radiusclient.DisconnectResponse {
	cfg := s.getConfig()
	s.mu.RLock()
	overrideAddr := s.localDASAddr
	s.mu.RUnlock()

	var targets []radiusclient.DisconnectTarget
	if nasID > 0 {
		if n, err := s.store.GetNASClientByID(ctx, nasID); err == nil && n != nil {
			port := n.CoAPort
			if port <= 0 {
				port = 3799
			}
			host := strings.Split(n.IPAddress, "/")[0]
			targets = append(targets, radiusclient.DisconnectTarget{
				Name:    n.Name,
				Address: net.JoinHostPort(host, strconv.Itoa(port)),
				Secret:  n.Secret,
			})
		}
	} else {
		if cfg.Radius.Disconnect.Enabled {
			addr := overrideAddr
			if addr == "" {
				addr = normalizeLocalTarget(cfg.Radius.Disconnect.ListenAddr)
			}
			targets = append(targets, radiusclient.DisconnectTarget{
				Name:    cfg.ServerInfo.Identifier + " (Local DAS)",
				Address: addr,
				Secret:  cfg.Radius.Disconnect.Secret,
			})
		}
		if nasList, err := s.store.ListNASClients(ctx); err == nil {
			seen := map[string]bool{}
			for _, t := range targets {
				seen[t.Address] = true
			}
			for _, n := range nasList {
				if !n.Enabled || strings.Contains(n.IPAddress, "/") {
					continue
				}
				port := n.CoAPort
				if port <= 0 {
					port = 3799
				}
				addr := net.JoinHostPort(n.IPAddress, strconv.Itoa(port))
				if seen[addr] {
					continue
				}
				seen[addr] = true
				targets = append(targets, radiusclient.DisconnectTarget{
					Name:    n.Name,
					Address: addr,
					Secret:  n.Secret,
				})
			}
		}
	}

	if len(targets) == 0 {
		return []radiusclient.DisconnectResponse{{Code: "Error", Error: "No RFC 5176 DAS targets configured"}}
	}
	return radiusclient.FanoutDisconnect(ctx, targets, req, time.Duration(cfg.Radius.TimeoutSeconds)*time.Second)
}

func normalizeLocalTarget(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "127.0.0.1:3799"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// --- JSON REST API Handlers ---

func (s *Server) handleAPILogin(w http.ResponseWriter, r *http.Request) {
	if !s.allowRate("api-login:"+clientIPFromReq(r), 20, time.Minute) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	admin, ok := s.verifyAdminCredentials(r.Context(), w, r, body.Username, body.Password)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.setSessionCookie(w, r, admin)
	writeJSON(w, http.StatusOK, map[string]string{"username": admin.Username, "role": admin.Role})
}

func (s *Server) handleAPILogout(w http.ResponseWriter, r *http.Request) {
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAPIMe(w http.ResponseWriter, r *http.Request) {
	uname, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	role := "admin"
	if admin, err := s.store.GetAdminByUsername(r.Context(), uname); err == nil && admin != nil && admin.Role != "" {
		role = admin.Role
	}
	writeJSON(w, http.StatusOK, map[string]string{"username": uname, "role": role})
}

func (s *Server) handleAPIStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetDashboardStats(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load stats"})
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAPIGetSetup(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.getConfig().RedactedCopy())
}

// setupAPIPayload explicitly allowlists mutable fields (blocks modifying OpenSSLPath, ExportDir, LogFile!).
type setupAPIPayload struct {
	LogLevel          string                  `json:"LogLevel"`
	AuthPolicy        string                  `json:"AuthPolicy"`
	AuthOrder         []string                `json:"AuthOrder"`
	RequirePortalUser bool                    `json:"RequirePortalUser"`
	ServerInfo        config.ServerInfoConfig `json:"ServerInfo"`
	Radius            config.RadiusConfig     `json:"Radius"`
	OpenVPN           config.OpenVPNConfig    `json:"OpenVPN"`
	LDAP              config.LDAPConfig       `json:"LDAP"`
	PKIAlgorithm      string                  `json:"PKIAlgorithm"`
	PKIOrganization   string                  `json:"PKIOrganization"`
}

func (s *Server) handleAPISaveSetup(w http.ResponseWriter, r *http.Request) {
	cur := s.getConfig()
	var body setupAPIPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	next := cur.Clone()
	if body.LogLevel != "" {
		next.LogLevel = body.LogLevel
	}
	switch strings.ToLower(strings.TrimSpace(body.AuthPolicy)) {
	case "radius_only", "local_only", "ldap_only", "chain":
		next.AuthPolicy = strings.ToLower(strings.TrimSpace(body.AuthPolicy))
	}
	if len(body.AuthOrder) > 0 {
		next.AuthOrder = body.AuthOrder
	}
	next.AuthPolicy, next.AuthOrder = config.NormalizeAuthPolicy(next.AuthPolicy, next.AuthOrder)
	next.RequirePortalUser = body.RequirePortalUser
	next.ServerInfo = body.ServerInfo

	// Secret carry-over guard: preserve stored secrets ONLY if destination server/URL did not change
	next.Radius = body.Radius
	if next.Radius.Authentication.Secret == "" && next.Radius.Authentication.Server == cur.Radius.Authentication.Server {
		next.Radius.Authentication.Secret = cur.Radius.Authentication.Secret
	}
	if next.Radius.Accounting.Secret == "" && next.Radius.Accounting.Server == cur.Radius.Accounting.Server {
		next.Radius.Accounting.Secret = cur.Radius.Accounting.Secret
	}
	if next.Radius.Disconnect.Secret == "" {
		next.Radius.Disconnect.Secret = cur.Radius.Disconnect.Secret
	}

	next.OpenVPN = body.OpenVPN
	if next.OpenVPN.ManagementPassword == "" && next.OpenVPN.ManagementAddress == cur.OpenVPN.ManagementAddress {
		next.OpenVPN.ManagementPassword = cur.OpenVPN.ManagementPassword
	}

	next.LDAP = body.LDAP
	if next.LDAP.BindPassword == "" && strings.EqualFold(next.LDAP.URL, cur.LDAP.URL) {
		next.LDAP.BindPassword = cur.LDAP.BindPassword
	}
	if body.PKIAlgorithm != "" {
		next.PKI.DefaultAlgorithm = body.PKIAlgorithm
	}
	if body.PKIOrganization != "" {
		next.PKI.Organization = body.PKIOrganization
	}
	next.SetupCompleted = true
	config.ApplyDefaults(next)

	if err := s.applyUpdatedConfig(r.Context(), next); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save setup"})
		return
	}
	writeJSON(w, http.StatusOK, next.RedactedCopy())
}

func (s *Server) handleAPIListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context(), r.URL.Query().Get("q"), sanitizeStatusFilter(r.URL.Query().Get("status")))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list users"})
		return
	}
	if users == nil {
		users = []store.User{}
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleAPICreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username       string `json:"username"`
		Password       string `json:"password"`
		AuthSource     string `json:"auth_source"`
		FullName       string `json:"full_name"`
		Email          string `json:"email"`
		FramedIP       string `json:"framed_ip"`
		SessionTimeout int    `json:"session_timeout"`
		MaxSessions    int    `json:"max_sessions"`
		ClassName      string `json:"class_name"`
		Notes          string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	framedIP := strings.TrimSpace(body.FramedIP)
	if framedIP != "" && (net.ParseIP(framedIP) == nil || net.ParseIP(framedIP).To4() == nil) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "framed_ip must be valid IPv4"})
		return
	}
	source := strings.ToLower(strings.TrimSpace(body.AuthSource))
	if source == "" {
		source = store.AuthSourceLocal
	}
	var passHash string
	if source == store.AuthSourceLocal {
		if body.Password == "" || len(body.Password) > 72 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password required (1-72 bytes) for local user"})
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to hash password"})
			return
		}
		passHash = string(h)
	}
	u, err := s.store.CreateUser(r.Context(), &store.User{
		Username:       strings.TrimSpace(body.Username),
		PasswordHash:   passHash,
		AuthSource:     source,
		FullName:       strings.TrimSpace(body.FullName),
		Email:          strings.TrimSpace(body.Email),
		Enabled:        true,
		Status:         store.UserStatusActive,
		FramedIP:       framedIP,
		SessionTimeout: body.SessionTimeout,
		MaxSessions:    body.MaxSessions,
		ClassName:      strings.TrimSpace(body.ClassName),
		Notes:          strings.TrimSpace(body.Notes),
	})
	if errors.Is(err, store.ErrDuplicate) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "username already exists"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create user"})
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAPIUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	existing, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	var body struct {
		FullName       string `json:"full_name"`
		Email          string `json:"email"`
		FramedIP       string `json:"framed_ip"`
		Status         string `json:"status"`
		SessionTimeout int    `json:"session_timeout"`
		MaxSessions    int    `json:"max_sessions"`
		Password       string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	framedIP := strings.TrimSpace(body.FramedIP)
	if framedIP != "" && (net.ParseIP(framedIP) == nil || net.ParseIP(framedIP).To4() == nil) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "framed_ip must be valid IPv4"})
		return
	}
	existing.FullName = strings.TrimSpace(body.FullName)
	existing.Email = strings.TrimSpace(body.Email)
	existing.FramedIP = framedIP
	existing.SessionTimeout = body.SessionTimeout
	existing.MaxSessions = body.MaxSessions
	if body.Status != "" {
		existing.Status = body.Status
		existing.Enabled = body.Status == store.UserStatusActive
	}
	if body.Password != "" {
		if len(body.Password) > 72 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password exceeds 72 bytes"})
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid password"})
			return
		}
		existing.PasswordHash = string(h)
	} else {
		existing.PasswordHash = ""
	}
	updated, err := s.store.UpdateUser(r.Context(), existing)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update user"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAPIDisableUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusDisabled)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	disc := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0)
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "disconnect": disc})
}

func (s *Server) handleAPIArchiveUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusArchived)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	disc := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0)
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "disconnect": disc})
}

func (s *Server) handleAPIActivateUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	u, err := s.store.SetUserStatus(r.Context(), id, store.UserStatusActive)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleAPIDisconnectUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username": u.Username,
		"results":  s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{Username: u.Username}, 0),
	})
}

func (s *Server) handleAPIDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if u.Status != store.UserStatusArchived {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "user must be archived before permanent deletion"})
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAPIListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.store.ListSessions(r.Context(), store.SessionFilter{
		Status:   sanitizeSessionFilter(r.URL.Query().Get("status")),
		Username: r.URL.Query().Get("q"),
		Limit:    200,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list sessions"})
		return
	}
	if sessions == nil {
		sessions = []store.Session{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleAPIDisconnectSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AcctSessionID   string `json:"acct_session_id"`
		Username        string `json:"username"`
		FramedIPAddress string `json:"framed_ip"`
		NASID           int64  `json:"nas_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	results := s.disconnectTargets(r.Context(), radiusclient.DisconnectRequest{
		AcctSessionID:   body.AcctSessionID,
		Username:        body.Username,
		FramedIPAddress: body.FramedIPAddress,
	}, body.NASID)
	accepted := false
	for _, res := range results {
		if res.Accepted {
			accepted = true
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": accepted, "results": results})
}

func (s *Server) handleAPIListAuthLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := s.store.ListAuthLogs(r.Context(), r.URL.Query().Get("q"), 150)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load auth logs"})
		return
	}
	if logs == nil {
		logs = []store.AuthLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleAPIListNAS(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListNASClients(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list NAS"})
		return
	}
	if list == nil {
		list = []store.NASClient{}
	}
	// store.NASClient.Secret has `json:"-"` so secrets are NEVER exposed!
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAPICreateNAS(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		IPAddress   string `json:"ip_address"`
		Secret      string `json:"secret"`
		CoAPort     int    `json:"coa_port"`
		Description string `json:"description"`
		Enabled     bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if net.ParseIP(strings.TrimSpace(body.IPAddress)) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid ip_address required"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Secret) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and secret required"})
		return
	}
	created, err := s.store.CreateNASClient(r.Context(), &store.NASClient{
		Name:        strings.TrimSpace(body.Name),
		IPAddress:   strings.TrimSpace(body.IPAddress),
		Secret:      body.Secret,
		CoAPort:     body.CoAPort,
		Description: strings.TrimSpace(body.Description),
		Enabled:     body.Enabled,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to create NAS target"})
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAPIDeleteNAS(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid NAS id"})
		return
	}
	if err := s.store.DeleteNASClient(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "NAS not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleAPIPKIStatus(w http.ResponseWriter, r *http.Request) {
	caps := s.getPKIManager().DetectCapabilities(r.Context())
	ca, _ := s.store.GetActiveCA(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"capabilities": caps, "ca": ca})
}

func (s *Server) handleAPIInitCA(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CommonName   string `json:"common_name"`
		Algorithm    string `json:"algorithm"`
		ValidityDays int    `json:"validity_days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ca, err := s.getPKIManager().InitCA(r.Context(), body.CommonName, body.Algorithm, body.ValidityDays)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, ca)
}

func (s *Server) handleAPIListCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.store.ListCertificates(r.Context(), r.URL.Query().Get("type"), r.URL.Query().Get("q"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list certificates"})
		return
	}
	if certs == nil {
		certs = []store.Certificate{}
	}
	writeJSON(w, http.StatusOK, certs)
}

func (s *Server) handleAPIIssueCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CertType     string   `json:"cert_type"`
		CommonName   string   `json:"common_name"`
		Username     string   `json:"username"`
		UserID       *int64   `json:"user_id"`
		Algorithm    string   `json:"algorithm"`
		SANs         []string `json:"sans"`
		ValidityDays int      `json:"validity_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if body.CertType == "" {
		body.CertType = store.CertTypeClient
	}
	if body.CommonName == "" {
		body.CommonName = body.Username
	}
	cert, err := s.getPKIManager().IssueCertificate(r.Context(), body.CertType, body.CommonName, body.Username, body.UserID, body.Algorithm, body.SANs, body.ValidityDays)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, cert)
}

func (s *Server) handleAPIRevokeCert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid cert id"})
		return
	}
	if err := s.store.RevokeCertificate(r.Context(), id, "revoked via API"); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "certificate not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleDownloadOVPN(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid certificate id", http.StatusBadRequest)
		return
	}
	profile, filename, err := s.getPKIManager().GenerateOVPNProfile(r.Context(), id, "", 0, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	_, _ = w.Write([]byte(profile))
}

func (s *Server) handleDownloadCertPEM(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.Error(w, "invalid certificate id", http.StatusBadRequest)
		return
	}
	cert, err := s.store.GetCertificateByID(r.Context(), id)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", cert.CommonName+".crt"))
	_, _ = w.Write([]byte(cert.CertPEM))
}

func (s *Server) handleDownloadCA(w http.ResponseWriter, r *http.Request) {
	ca, err := s.store.GetActiveCA(r.Context())
	if err != nil {
		http.Error(w, "no active CA", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="ca.crt"`)
	_, _ = w.Write([]byte(ca.CertPEM))
}

func (s *Server) handleDownloadCRL(w http.ResponseWriter, r *http.Request) {
	crl, err := s.getPKIManager().GenerateCRL(r.Context())
	if err != nil {
		http.Error(w, "failed to generate CRL", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Content-Disposition", `attachment; filename="crl.pem"`)
	_, _ = w.Write([]byte(crl))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

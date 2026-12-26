package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/store"
)

// ReadinessItem represents actual runtime prerequisite or service readiness (never static env badges).
type ReadinessItem struct {
	Name   string
	Status string // "Ready", "Connected", "Configured", "Disabled", "Unavailable", "Not configured", "Unknown", "Error"
	Tone   string // "green", "amber", "red", "neutral"
	Detail string
}

func (s *Server) computeReadiness(ctx context.Context) []ReadinessItem {
	cfg := s.getConfig()
	items := make([]ReadinessItem, 0, 4)

	// 1. Database connectivity
	if _, err := s.store.HasAdminUser(ctx); err != nil {
		items = append(items, ReadinessItem{Name: "Database", Status: "Error", Tone: "red", Detail: "Unable to query store"})
	} else {
		items = append(items, ReadinessItem{Name: "Database", Status: "Connected", Tone: "green", Detail: "PostgreSQL / store reachable"})
	}

	// 2. Encryption key readiness
	if s.box != nil {
		items = append(items, ReadinessItem{Name: "Secret Encryption", Status: "Ready", Tone: "green", Detail: "AES-256-GCM key active"})
	} else {
		items = append(items, ReadinessItem{Name: "Secret Encryption", Status: "Not configured", Tone: "amber", Detail: "Master key not loaded"})
	}

	// 3. OpenSSL PQC capability
	if pm := s.getPKIManager(); pm != nil {
		caps := pm.DetectCapabilities(ctx)
		if caps.PQCSupported {
			items = append(items, ReadinessItem{Name: "OpenSSL PQC", Status: "Ready", Tone: "green", Detail: "ML-DSA & ML-KEM available"})
		} else if caps.OpenSSLVersion != "" {
			items = append(items, ReadinessItem{Name: "OpenSSL PQC", Status: "Classical only", Tone: "amber", Detail: caps.OpenSSLVersion})
		} else {
			items = append(items, ReadinessItem{Name: "OpenSSL PQC", Status: "Unknown", Tone: "neutral", Detail: "OpenSSL binary not detected"})
		}
	} else {
		items = append(items, ReadinessItem{Name: "OpenSSL PQC", Status: "Unknown", Tone: "neutral", Detail: "PKI manager unavailable"})
	}

	// 4. OpenVPN management target (configured vs unknown runtime reachability)
	if strings.TrimSpace(cfg.OpenVPN.ManagementAddress) != "" {
		items = append(items, ReadinessItem{
			Name:   "OpenVPN Management",
			Status: "Configured",
			Tone:   "neutral",
			Detail: fmt.Sprintf("%s://%s (live status verified on sync)", cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress),
		})
	} else {
		items = append(items, ReadinessItem{Name: "OpenVPN Management", Status: "Not configured", Tone: "amber", Detail: "Required for live disconnects"})
	}

	return items
}

func (s *Server) auditAdminAction(ctx context.Context, w http.ResponseWriter, r *http.Request, actor, action, target, result, reason string) error {
	clientIP := ""
	if r != nil {
		clientIP = clientIPFromReq(r)
	}
	err := s.store.InsertAdminAuditLog(ctx, &store.AdminAuditLog{
		ActorUsername:  actor,
		Action:         action,
		TargetUsername: target,
		Result:         result,
		Reason:         reason,
		ClientIP:       clientIP,
		CreatedAt:      time.Now().UTC(),
	})
	if err != nil {
		log.Errorf("portal: failed to write admin audit log action=%s result=%s actor=%q target=%q: %v", action, result, actor, target, err)
		if w != nil {
			w.Header().Set("X-Audit-Warning", "audit-write-failed")
		}
	}
	return err
}

func validateAdminPasswordPair(password, confirm string) (string, string) {
	if len(password) < 8 {
		return "Password must be at least 8 characters.", ""
	}
	if len(password) > 72 {
		return "Password cannot exceed 72 bytes.", ""
	}
	if confirm == "" {
		return "", "Confirm the password."
	}
	if password != confirm {
		return "", "Passwords do not match."
	}
	return "", ""
}

func validateAdminRole(raw string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(raw))
	if r == "" || r == "admin" {
		return "admin", nil
	}
	return "", fmt.Errorf("unsupported role %q: only 'admin' is supported", r)
}

func (s *Server) renderAdminsPanel(
	w http.ResponseWriter,
	r *http.Request,
	q, msg, errMsg string,
	fieldErrors map[string]string,
	draftUsername, draftRole string,
	openCreate bool,
	resetTargetID int64,
) {
	ctx := r.Context()
	actor, _ := ctx.Value(ctxAdminUserKey{}).(string)
	admins, err := s.store.ListAdmins(ctx, q)
	if err != nil && errMsg == "" {
		errMsg = "Failed to load administrator accounts."
	}
	allAdmins, allErr := s.store.ListAdmins(ctx, "")
	activeCount := 0
	if allErr == nil {
		for _, a := range allAdmins {
			if a.Status == "" || a.Status == store.AdminStatusActive {
				activeCount++
			}
		}
	}
	auditLogs, auditErr := s.store.ListAdminAuditLogs(ctx, "", 30)
	auditLoadErr := ""
	if auditErr != nil {
		log.Errorf("portal: failed to load admin audit logs: %v", auditErr)
		auditLoadErr = "Failed to load administrator audit history."
	}
	auditWarn := ""
	if w.Header().Get("X-Audit-Warning") == "audit-write-failed" {
		auditWarn = "Warning: Action completed, but recording the audit log entry failed. Check database health and server logs."
	}

	roleVal := "admin"
	if v, verr := validateAdminRole(draftRole); verr == nil {
		roleVal = v
	}

	data := map[string]any{
		"Admins":         admins,
		"TotalAdmins":    len(allAdmins),
		"ActiveCount":    activeCount,
		"CurrentAdmin":   actor,
		"Query":          q,
		"AuditLogs":      auditLogs,
		"AuditLoadError": auditLoadErr,
		"AuditWarning":   auditWarn,
		"Message":        msg,
		"Error":          errMsg,
		"FieldErrors":    fieldErrors,
		"DraftUsername":  draftUsername,
		"DraftRole":      roleVal,
		"OpenCreate":     openCreate,
		"ResetTargetID":  resetTargetID,
	}
	if r.URL.Query().Get("partial") == "results" || r.Header.Get("HX-Target") == "admins-results" {
		s.renderTemplateBuf(w, "admins_results.tmpl", data)
		return
	}
	s.renderPage(w, r, "admins", "Admin Accounts", data)
}

// --- Admin Accounts HTMX UI Handlers ---

func (s *Server) handleUIAdmins(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	s.renderAdminsPanel(w, r, q, "", "", nil, "", "admin", false, 0)
}

func (s *Server) handleUICreateAdmin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	q := strings.TrimSpace(r.FormValue("q"))
	username := strings.TrimSpace(r.FormValue("username"))
	role, roleErr := validateAdminRole(r.FormValue("role"))
	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")

	fieldErrs := map[string]string{}
	if roleErr != nil {
		fieldErrs["role"] = "Only the 'admin' role is supported."
	}
	if username == "" {
		fieldErrs["username"] = "Enter an administrator username."
	} else if !reAdminUsername.MatchString(username) {
		fieldErrs["username"] = "Use 1–64 letters, numbers, dots, underscores, or hyphens."
	}
	if pwErr, cfErr := validateAdminPasswordPair(password, confirm); pwErr != "" || cfErr != "" {
		if pwErr != "" {
			fieldErrs["password"] = pwErr
		}
		if cfErr != "" {
			fieldErrs["password_confirm"] = cfErr
		}
	}
	if len(fieldErrs) > 0 {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "validation failed")
		w.WriteHeader(http.StatusBadRequest)
		s.renderAdminsPanel(w, r, q, "", "Fix the highlighted fields before creating the administrator.", fieldErrs, username, role, true, 0)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "error", "password hashing failed")
		w.WriteHeader(http.StatusInternalServerError)
		s.renderAdminsPanel(w, r, q, "", "Unable to hash administrator password.", nil, username, role, true, 0)
		return
	}

	created, err := s.store.CreateAdmin(r.Context(), username, string(hash), role)
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			fieldErrs["username"] = fmt.Sprintf("An administrator named '%s' already exists.", username)
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "duplicate username")
			w.WriteHeader(http.StatusConflict)
			s.renderAdminsPanel(w, r, q, "", fmt.Sprintf("Administrator '%s' already exists.", username), fieldErrs, username, role, true, 0)
			return
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "error", "store error")
		w.WriteHeader(http.StatusInternalServerError)
		s.renderAdminsPanel(w, r, q, "", "Failed to create administrator account.", nil, username, role, true, 0)
		return
	}

	_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", created.Username, "success", fmt.Sprintf("role=%s", created.Role))
	s.renderAdminsPanel(w, r, q, fmt.Sprintf("Administrator '%s' created with role %s.", created.Username, created.Role), "", nil, "", "admin", false, 0)
}

func (s *Server) handleUIResetAdminPassword(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	q := strings.TrimSpace(r.FormValue("q"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		s.renderAdminsPanel(w, r, q, "", "Invalid administrator ID.", nil, "", "admin", false, 0)
		return
	}

	target, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		s.renderAdminsPanel(w, r, q, "", "Administrator account not found.", nil, "", "admin", false, 0)
		return
	}

	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	fieldErrs := map[string]string{}
	if pwErr, cfErr := validateAdminPasswordPair(password, confirm); pwErr != "" || cfErr != "" {
		if pwErr != "" {
			fieldErrs["reset_password"] = pwErr
		}
		if cfErr != "" {
			fieldErrs["reset_password_confirm"] = cfErr
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", target.Username, "denied", "validation failed")
		w.WriteHeader(http.StatusBadRequest)
		s.renderAdminsPanel(w, r, q, "", fmt.Sprintf("Could not update password for '%s'.", target.Username), fieldErrs, "", "admin", false, id)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", target.Username, "error", "password hashing failed")
		w.WriteHeader(http.StatusInternalServerError)
		s.renderAdminsPanel(w, r, q, "", "Unable to hash password.", nil, "", "admin", false, id)
		return
	}

	updated, err := s.store.ResetAdminPassword(r.Context(), id, string(hash))
	if err != nil {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", target.Username, "error", "store error")
		w.WriteHeader(http.StatusInternalServerError)
		s.renderAdminsPanel(w, r, q, "", "Failed to update administrator password.", nil, "", "admin", false, id)
		return
	}

	// Re-issue cookie ONLY if the signed-in admin updated their own EXACT account; never mix up legacy Sam/sam!
	if updated.Username == actor {
		s.setSessionCookie(w, r, updated)
	}
	_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", updated.Username, "success", "active sessions invalidated")
	s.renderAdminsPanel(w, r, q, fmt.Sprintf("Password updated for '%s'. Existing sessions for '%s' have been invalidated.", updated.Username, updated.Username), "", nil, "", "admin", false, 0)
}

func (s *Server) handleUIDisableAdmin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	q := strings.TrimSpace(r.FormValue("q"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		s.renderAdminsPanel(w, r, q, "", "Invalid administrator ID.", nil, "", "admin", false, 0)
		return
	}

	target, _ := s.store.GetAdminByID(r.Context(), id)
	targetName := fmt.Sprintf("#%d", id)
	if target != nil {
		targetName = target.Username
	}

	disabled, err := s.store.DisableAdmin(r.Context(), id, actor)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrSelfLockout):
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", targetName, "denied", "self-lockout prevented")
			w.WriteHeader(http.StatusConflict)
			s.renderAdminsPanel(w, r, q, "", "You cannot disable your own active administrator account.", nil, "", "admin", false, 0)
		case errors.Is(err, store.ErrLastActiveAdmin):
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", targetName, "denied", "last active admin protection")
			w.WriteHeader(http.StatusConflict)
			s.renderAdminsPanel(w, r, q, "", "Cannot disable the last active administrator account.", nil, "", "admin", false, 0)
		case errors.Is(err, store.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
			s.renderAdminsPanel(w, r, q, "", "Administrator account not found.", nil, "", "admin", false, 0)
		default:
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", targetName, "error", "store error")
			w.WriteHeader(http.StatusInternalServerError)
			s.renderAdminsPanel(w, r, q, "", "Failed to disable administrator account.", nil, "", "admin", false, 0)
		}
		return
	}

	_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", disabled.Username, "success", "sessions revoked")
	s.renderAdminsPanel(w, r, q, fmt.Sprintf("Administrator '%s' disabled and all active sessions revoked.", disabled.Username), "", nil, "", "admin", false, 0)
}

func (s *Server) handleUIEnableAdmin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	q := strings.TrimSpace(r.FormValue("q"))
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		w.WriteHeader(http.StatusBadRequest)
		s.renderAdminsPanel(w, r, q, "", "Invalid administrator ID.", nil, "", "admin", false, 0)
		return
	}

	enabled, err := s.store.EnableAdmin(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			s.renderAdminsPanel(w, r, q, "", "Administrator account not found.", nil, "", "admin", false, 0)
			return
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.enable", fmt.Sprintf("#%d", id), "error", "store error")
		w.WriteHeader(http.StatusInternalServerError)
		s.renderAdminsPanel(w, r, q, "", "Failed to re-enable administrator account.", nil, "", "admin", false, 0)
		return
	}

	_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.enable", enabled.Username, "success", "fresh sign-in required")
	s.renderAdminsPanel(w, r, q, fmt.Sprintf("Administrator '%s' re-enabled. A fresh sign-in is required (previous sessions remain invalid).", enabled.Username), "", nil, "", "admin", false, 0)
}

// --- Admin Accounts JSON REST API Handlers ---

func (s *Server) handleAPIListAdmins(w http.ResponseWriter, r *http.Request) {
	admins, err := s.store.ListAdmins(r.Context(), r.URL.Query().Get("q"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list administrators"})
		return
	}
	if admins == nil {
		admins = []store.AdminUser{}
	}
	writeJSON(w, http.StatusOK, admins)
}

func (s *Server) handleAPICreateAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	var body struct {
		Username        string `json:"username"`
		Role            string `json:"role"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || !reAdminUsername.MatchString(username) {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "invalid username")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username must be 1-64 alphanumeric/._- characters"})
		return
	}
	role, roleErr := validateAdminRole(body.Role)
	if roleErr != nil {
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "unsupported role")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "only 'admin' role is supported"})
		return
	}
	if pwErr, cfErr := validateAdminPasswordPair(body.Password, body.PasswordConfirm); pwErr != "" || cfErr != "" {
		msg := pwErr
		if msg == "" {
			msg = cfErr
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "password validation failed")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to hash password"})
		return
	}
	created, err := s.store.CreateAdmin(r.Context(), username, string(hash), role)
	if err != nil {
		if errors.Is(err, store.ErrDuplicate) {
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "denied", "duplicate username")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "administrator username already exists"})
			return
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.create", username, "error", "store error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create administrator"})
		return
	}
	auditErr := s.auditAdminAction(r.Context(), w, r, actor, "admin.create", created.Username, "success", fmt.Sprintf("role=%s", created.Role))
	if auditErr != nil {
		writeJSON(w, http.StatusCreated, map[string]any{"admin": created, "id": created.ID, "username": created.Username, "role": created.Role, "status": created.Status, "audit_warning": "audit-write-failed"})
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAPIResetAdminPassword(w http.ResponseWriter, r *http.Request) {
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid admin id"})
		return
	}
	var body struct {
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	target, err := s.store.GetAdminByID(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "administrator not found"})
		return
	}
	if pwErr, cfErr := validateAdminPasswordPair(body.Password, body.PasswordConfirm); pwErr != "" || cfErr != "" {
		msg := pwErr
		if msg == "" {
			msg = cfErr
		}
		_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", target.Username, "denied", "password validation failed")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to hash password"})
		return
	}
	updated, err := s.store.ResetAdminPassword(r.Context(), id, string(hash))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update password"})
		return
	}
	if updated.Username == actor {
		s.setSessionCookie(w, r, updated)
	}
	auditErr := s.auditAdminAction(r.Context(), w, r, actor, "admin.password_reset", updated.Username, "success", "active sessions invalidated")
	if auditErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"admin": updated, "id": updated.ID, "username": updated.Username, "role": updated.Role, "status": updated.Status, "audit_warning": "audit-write-failed"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAPIDisableAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid admin id"})
		return
	}
	target, _ := s.store.GetAdminByID(r.Context(), id)
	targetName := fmt.Sprintf("#%d", id)
	if target != nil {
		targetName = target.Username
	}
	disabled, err := s.store.DisableAdmin(r.Context(), id, actor)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrSelfLockout):
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", targetName, "denied", "self-lockout prevented")
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		case errors.Is(err, store.ErrLastActiveAdmin):
			_ = s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", targetName, "denied", "last active admin protection")
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "administrator not found"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to disable administrator"})
		}
		return
	}
	auditErr := s.auditAdminAction(r.Context(), w, r, actor, "admin.disable", disabled.Username, "success", "sessions revoked")
	if auditErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"admin": disabled, "id": disabled.ID, "username": disabled.Username, "role": disabled.Role, "status": disabled.Status, "audit_warning": "audit-write-failed"})
		return
	}
	writeJSON(w, http.StatusOK, disabled)
}

func (s *Server) handleAPIEnableAdmin(w http.ResponseWriter, r *http.Request) {
	actor, _ := r.Context().Value(ctxAdminUserKey{}).(string)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid admin id"})
		return
	}
	enabled, err := s.store.EnableAdmin(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "administrator not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to enable administrator"})
		return
	}
	auditErr := s.auditAdminAction(r.Context(), w, r, actor, "admin.enable", enabled.Username, "success", "fresh sign-in required")
	if auditErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"admin": enabled, "id": enabled.ID, "username": enabled.Username, "role": enabled.Role, "status": enabled.Status, "audit_warning": "audit-write-failed"})
		return
	}
	writeJSON(w, http.StatusOK, enabled)
}

func (s *Server) handleAPIListAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 500 {
		limit = l
	}
	logs, err := s.store.ListAdminAuditLogs(r.Context(), r.URL.Query().Get("q"), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list admin audit logs"})
		return
	}
	if logs == nil {
		logs = []store.AdminAuditLog{}
	}
	writeJSON(w, http.StatusOK, logs)
}

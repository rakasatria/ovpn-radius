package plugin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/ldapauth"
	"gss.co.id/ovpn-radius/internal/openvpn"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

// ErrDeferred is returned when OpenVPN 2.x auth-user-pass-verify has been cleanly handed off
// to a detached background auth-worker so the OpenVPN main loop is not blocked (exit code 2).
var ErrDeferred = errors.New("authentication deferred to background worker")

// ExitCodeDeferred is the OpenVPN 2.x script exit code signaling deferred authentication via auth_control_file.
const ExitCodeDeferred = 2

// RadiusClient defines the subset of radiusclient.Client used by the OpenVPN plugin (mockable in tests).
type RadiusClient interface {
	Authenticate(ctx context.Context, req radiusclient.AuthRequest) (*radiusclient.AuthResponse, error)
	SendAccounting(ctx context.Context, req radiusclient.AcctRequest) error
}

// LDAPAuthenticator defines the subset of ldapauth.Client used by the OpenVPN plugin (mockable in tests).
type LDAPAuthenticator interface {
	Authenticate(ctx context.Context, username, password string) (*ldapauth.AuthResult, error)
}

// AuthDecision represents the outcome of evaluating a VPN authentication request.
type AuthDecision struct {
	Accepted      bool
	Challenged    bool
	ChallengeLine string // OpenVPN 2.x CRV1 dynamic challenge line for auth_failed_reason_file
	AuthSource    string
	ClassHex      string
	FramedIP      string
	SessionTimeout int
	Reason        string
}

// Plugin implements OpenVPN 2.x Community Edition hooks:
// - auth-user-pass-verify (synchronous & non-blocking deferred phone_wait / CRV1 code mode)
// - client-connect (dynamic static IP/routes + RADIUS Accounting-Start)
// - client-disconnect (consistent Acct-Session-Id + RADIUS Accounting-Stop)
// - periodic Interim-Update sync & Session-Timeout enforcement via OpenVPN Management Interface
type Plugin struct {
	mu         sync.RWMutex
	cfg        *config.Config
	store      store.Store
	radClient  RadiusClient
	ldapClient LDAPAuthenticator
	mgmt       openvpn.Killer
}

func New(cfg *config.Config, st store.Store, rad RadiusClient, ldapCli LDAPAuthenticator, mgmt openvpn.Killer) *Plugin {
	return &Plugin{
		cfg:        cfg.Clone(),
		store:      st,
		radClient:  rad,
		ldapClient: ldapCli,
		mgmt:       mgmt,
	}
}

// UpdateConfig hot-reloads runtime config and clients safely under mutex.
func (p *Plugin) UpdateConfig(cfg *config.Config, rad RadiusClient, mgmt openvpn.Killer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cfg != nil {
		p.cfg = cfg.Clone()
	}
	if rad != nil {
		p.radClient = rad
	}
	if mgmt != nil {
		p.mgmt = mgmt
	}
}

func (p *Plugin) snapshot() (*config.Config, RadiusClient, LDAPAuthenticator, openvpn.Killer) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg.Clone(), p.radClient, p.ldapClient, p.mgmt
}

// ParseCredentials reads username & password from OpenVPN's via-file path or via-env variables.
// Preserves exact password bytes (spaces, quotes, commas) without logging any secret.
func ParseCredentials(credFilePath string) (string, string, error) {
	if strings.TrimSpace(credFilePath) != "" {
		data, err := os.ReadFile(credFilePath)
		if err != nil {
			return "", "", fmt.Errorf("read auth file: %w", err)
		}
		lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		if len(lines) < 2 {
			return "", "", errors.New("auth file must contain at least 2 lines (username and password)")
		}
		username := strings.TrimSpace(lines[0])
		password := lines[1]
		if username == "" || password == "" {
			return "", "", errors.New("username or password is empty")
		}
		return username, password, nil
	}

	username := strings.TrimSpace(os.Getenv("username"))
	password := os.Getenv("password")
	if username == "" || password == "" {
		return "", "", errors.New("no credential file provided and username/password env vars are empty")
	}
	return username, password, nil
}

// ParseCRV1Response parses an OpenVPN 2.x dynamic challenge response password:
//   CRV1::<state_id>::<response_code>
// Returns (stateID, code, true) when matched. Never appends code to a password.
func ParseCRV1Response(password string) (stateID, code string, isCRV1 bool) {
	if !strings.HasPrefix(password, "CRV1::") {
		return "", "", false
	}
	rest := strings.TrimPrefix(password, "CRV1::")
	idx := strings.Index(rest, "::")
	if idx <= 0 {
		return "", "", false
	}
	stateID = strings.TrimSpace(rest[:idx])
	code = rest[idx+2:]
	if stateID == "" {
		return "", "", false
	}
	return stateID, code, true
}

// FormatCRV1Challenge constructs an OpenVPN 2.x dynamic challenge string for auth_failed_reason_file:
//   CRV1:R[,E]:<state_id>:<base64(username)>:<prompt>
func FormatCRV1Challenge(stateID, username, prompt string, echo bool) string {
	flags := "R"
	if echo {
		flags = "R,E"
	}
	b64User := base64.StdEncoding.EncodeToString([]byte(username))
	cleanPrompt := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(prompt))
	if cleanPrompt == "" {
		cleanPrompt = "Enter verification code:"
	}
	return fmt.Sprintf("CRV1:%s:%s:%s:%s", flags, stateID, b64User, cleanPrompt)
}

// ClientIDFromEnv returns the canonical OpenVPN client identifier (`untrusted_ip:untrusted_port`).
func ClientIDFromEnv() (clientID, callingStationIP string) {
	ip := strings.TrimSpace(os.Getenv("untrusted_ip"))
	port := strings.TrimSpace(os.Getenv("untrusted_port"))
	if ip == "" {
		ip = strings.TrimSpace(os.Getenv("trusted_ip"))
	}
	if port == "" {
		port = strings.TrimSpace(os.Getenv("trusted_port"))
	}
	if ip != "" && port != "" {
		return ip + ":" + port, ip
	}
	return ip, ip
}

// WriteDeferredPending writes OpenVPN 2.x auth_pending_file before returning exit code 2.
// For phone_wait mode, we write ONLY the bounded timeout without any text/OTP prompt so OpenVPN 2.x
// extends its handshake timer while the user simply taps Approve/Deny on their enrolled phone.
func WriteDeferredPending(pendingFile string, timeoutSeconds int) error {
	if strings.TrimSpace(pendingFile) == "" {
		return nil
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 65
	}
	// OpenVPN 2.x auth_pending_file format:
	// Line 1: timeout in seconds
	// Line 2: pending auth method (empty for silent push approval wait; no prompt!)
	// Line 3: extra message (empty)
	payload := fmt.Sprintf("%d\n\n\n", timeoutSeconds)
	return os.WriteFile(pendingFile, []byte(payload), 0600)
}

// WriteDeferredResult atomically delivers the final OpenVPN 2.x deferred auth verdict.
// Writes auth_failed_reason_file FIRST (if failed/challenged) before writing "1" or "0" to auth_control_file
// to prevent OpenVPN from reading auth_control_file before the reason/CRV1 challenge is on disk.
func WriteDeferredResult(controlFile, failedReasonFile string, dec AuthDecision) error {
	if !dec.Accepted && strings.TrimSpace(failedReasonFile) != "" {
		msg := dec.Reason
		if dec.Challenged && dec.ChallengeLine != "" {
			msg = dec.ChallengeLine
		}
		if msg == "" {
			msg = "Authentication denied"
		}
		_ = os.WriteFile(failedReasonFile, []byte(msg+"\n"), 0600)
	}
	if strings.TrimSpace(controlFile) == "" {
		return nil
	}
	val := "0\n"
	if dec.Accepted {
		val = "1\n"
	}
	return os.WriteFile(controlFile, []byte(val), 0600)
}

// StartDeferredAuthWorker spawns a detached child process of the SAME Go binary (`ovpn-radius auth-worker`)
// so `ovpn-radius auth` can exit immediately with code 2 without blocking other OpenVPN users.
// Copies credentials into a private 0600 temp file (deleted immediately by the worker) — never passes secrets in argv.
func (p *Plugin) StartDeferredAuthWorker(credFilePath, envFileFlag string) error {
	cfg, _, _, _ := p.snapshot()
	username, password, err := ParseCredentials(credFilePath)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp("", "ovpn-auth-deferred-*")
	if err != nil {
		return fmt.Errorf("create deferred cred file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := os.Chmod(tmpPath, 0600); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.WriteString(username + "\n" + password + "\n"); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	// Notify OpenVPN 2.x of the bounded pending wait window (aligned for 60s phone_wait decision)
	if pendingFile := strings.TrimSpace(os.Getenv("auth_pending_file")); pendingFile != "" {
		_ = WriteDeferredPending(pendingFile, cfg.Radius.AuthTimeoutSeconds)
	}

	exe, err := os.Executable()
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("resolve executable for auth-worker: %w", err)
	}

	args := []string{}
	if strings.TrimSpace(envFileFlag) != "" {
		args = append(args, "--env-file", envFileFlag)
	}
	args = append(args, "auth-worker", tmpPath)

	cmd := exec.Command(exe, args...)
	// Inherit OpenVPN env (auth_control_file, auth_failed_reason_file, untrusted_ip, untrusted_port, etc.)
	// but strip any raw password env var so only the private 0600 temp file carries credentials.
	for _, kv := range os.Environ() {
		if strings.HasPrefix(strings.ToLower(kv), "password=") {
			continue
		}
		cmd.Env = append(cmd.Env, kv)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("spawn detached auth-worker: %w", err)
	}
	_ = cmd.Process.Release()
	return ErrDeferred
}

// RunDeferredAuthWorker runs inside the detached child process: reads and deletes the private cred file,
// waits for the bounded RADIUS/policy decision, and writes auth_failed_reason_file + auth_control_file.
func (p *Plugin) RunDeferredAuthWorker(ctx context.Context, privateCredFile string) error {
	defer func() {
		if privateCredFile != "" {
			_ = os.Remove(privateCredFile)
		}
	}()

	controlFile := strings.TrimSpace(os.Getenv("auth_control_file"))
	failedReasonFile := strings.TrimSpace(os.Getenv("auth_failed_reason_file"))

	dec := p.EvaluateAuth(ctx, privateCredFile)
	if err := WriteDeferredResult(controlFile, failedReasonFile, dec); err != nil {
		return err
	}
	if !dec.Accepted {
		return errors.New(dec.Reason)
	}
	return nil
}

// HandleAuth executes synchronous OpenVPN `auth-user-pass-verify` (used when auth_control_file is absent or in unit tests).
// When auth_control_file IS set and caller uses `HandleAuthOrDefer`, it automatically defers without blocking other users.
func (p *Plugin) HandleAuth(ctx context.Context, credFilePath string) error {
	dec := p.EvaluateAuth(ctx, credFilePath)
	if controlFile := strings.TrimSpace(os.Getenv("auth_control_file")); controlFile != "" {
		_ = WriteDeferredResult(controlFile, strings.TrimSpace(os.Getenv("auth_failed_reason_file")), dec)
	} else if !dec.Accepted && dec.Challenged && dec.ChallengeLine != "" {
		if frf := strings.TrimSpace(os.Getenv("auth_failed_reason_file")); frf != "" {
			_ = os.WriteFile(frf, []byte(dec.ChallengeLine+"\n"), 0600)
		}
	}
	if !dec.Accepted {
		return errors.New(dec.Reason)
	}
	return nil
}

// EvaluateAuth evaluates a VPN authentication request under configured policy (radius_only or chain)
// and MFA mode (phone_wait or code with CRV1 + exact opaque State).
func (p *Plugin) EvaluateAuth(ctx context.Context, credFilePath string) AuthDecision {
	cfg, radClient, ldapOverride, _ := p.snapshot()

	username, password, err := ParseCredentials(credFilePath)
	if err != nil {
		return AuthDecision{Accepted: false, Reason: "Invalid or missing credentials"}
	}
	clientID, callingIP := ClientIDFromEnv()

	logAuth := func(source, reply, reason string) {
		if p.store == nil {
			return
		}
		_ = p.store.InsertAuthLog(ctx, &store.AuthLog{
			Username:         username,
			AuthSource:       source,
			NASIP:            cfg.ServerInfo.IpAddress,
			CallingStationID: callingIP,
			Reply:            reply,
			Reason:           reason,
		})
	}

	// 1. Check PostgreSQL Portal user VPN access policy (Enable / Disable / Archive / Expiry / MaxSessions)
	var dbUser *store.User
	if p.store != nil {
		u, err := p.store.GetUserByUsername(ctx, username)
		if err == nil && u != nil {
			dbUser = u
			if u.Status == store.UserStatusArchived {
				logAuth(u.AuthSource, "Access-Reject", "User is archived")
				return AuthDecision{Accepted: false, Reason: "User is archived"}
			}
			if !u.Enabled || u.Status == store.UserStatusDisabled {
				logAuth(u.AuthSource, "Access-Reject", "VPN disabled for user in portal")
				return AuthDecision{Accepted: false, Reason: "VPN disabled for user in portal"}
			}
			if u.ExpiresAt != nil && time.Now().UTC().After(*u.ExpiresAt) {
				logAuth(u.AuthSource, "Access-Reject", "User account expired")
				return AuthDecision{Accepted: false, Reason: "User account has expired"}
			}
			if u.MaxSessions > 0 {
				isReneg := false
				if clientID != "" {
					if existing, err := p.store.GetActiveSessionByClientID(ctx, clientID); err == nil && existing != nil && existing.Username == username {
						isReneg = true
					}
				}
				if !isReneg {
					if activeCnt, err := p.store.CountActiveSessionsByUser(ctx, username); err == nil && activeCnt >= u.MaxSessions {
						reason := fmt.Sprintf("Max simultaneous sessions (%d) reached", u.MaxSessions)
						logAuth(u.AuthSource, "Access-Reject", reason)
						return AuthDecision{Accepted: false, Reason: reason}
					}
				}
			}
		} else if cfg.RequirePortalUser {
			logAuth("policy", "Access-Reject", "VPN not enabled for user in portal")
			return AuthDecision{Accepted: false, Reason: "VPN not enabled for user in portal"}
		}
	}

	// 2. Enforce AuthPolicy: "radius_only" strictly forbids LDAP or local password fallback!
	order := cfg.AuthOrder
	if strings.EqualFold(cfg.AuthPolicy, "radius_only") {
		order = []string{"radius"}
	} else if len(order) == 0 {
		order = []string{"radius"}
	}

	mfaMode := strings.ToLower(strings.TrimSpace(cfg.Radius.MFAMode))
	if mfaMode == "" {
		mfaMode = "phone_wait"
	}

	// Check if incoming password is an OpenVPN CRV1 dynamic challenge continuation
	crvStateID, crvCode, isCRV1 := ParseCRV1Response(password)
	if isCRV1 && mfaMode != "code" {
		// NEVER silently accept or downgrade CRV1 in phone_wait mode
		reason := "Challenge code response rejected in phone_wait mode"
		logAuth("radius", "Access-Reject", reason)
		return AuthDecision{Accepted: false, Reason: reason}
	}

	var (
		dec         AuthDecision
		lastReasons []string
	)

	for _, backend := range order {
		switch strings.ToLower(strings.TrimSpace(backend)) {
		case "radius":
			if !cfg.Radius.Enabled || radClient == nil {
				lastReasons = append(lastReasons, "radius: disabled or unconfigured")
				continue
			}

			radReq := radiusclient.AuthRequest{
				Username:         username,
				Password:         password,
				CallingStationID: callingIP,
			}

			if isCRV1 {
				// Code mode Step 2: retrieve & consume exact opaque State bytes from PostgreSQL
				if p.store == nil {
					logAuth("radius", "Access-Reject", "Challenge store unavailable")
					return AuthDecision{Accepted: false, Reason: "Challenge store unavailable"}
				}
				ch, err := p.store.ConsumeAuthChallenge(ctx, crvStateID, username)
				if err != nil {
					reason := "Challenge expired or invalid state"
					logAuth("radius", "Access-Reject", reason)
					return AuthDecision{Accepted: false, Reason: reason}
				}
				// Send ONLY the user's code as User-Password + exact opaque State (NEVER append code to password!)
				radReq.Password = crvCode
				radReq.State = ch.RadiusState
			}

			resp, err := radClient.Authenticate(ctx, radReq)
			if err != nil {
				// Timeout (60s phone_wait expiry), invalid Message-Authenticator, or backend unreachable -> DENY!
				lastReasons = append(lastReasons, "radius: "+sanitizeLogReason(err.Error()))
				continue
			}

			if resp.Challenged {
				// Access-Challenge received!
				if mfaMode != "code" {
					// Primary phone_wait UX: NEVER silently downgrade to code mode or prompt for OTP/OK!
					reason := "Access-Challenge denied in phone_wait mode (expected verified final Access-Accept)"
					logAuth("radius", "Access-Reject", reason)
					return AuthDecision{Accepted: false, Reason: reason}
				}
				if len(resp.State) == 0 {
					reason := "Access-Challenge missing required State attribute"
					logAuth("radius", "Access-Reject", reason)
					return AuthDecision{Accepted: false, Reason: reason}
				}
				if p.store == nil {
					reason := "Cannot persist Access-Challenge State without database store"
					logAuth("radius", "Access-Reject", reason)
					return AuthDecision{Accepted: false, Reason: reason}
				}
				stateID := randomHex(16)
				prompt := resp.ReplyMessage
				if prompt == "" {
					prompt = "Enter verification code:"
				}
				ttl := time.Duration(cfg.Radius.AuthTimeoutSeconds) * time.Second
				if ttl <= 0 {
					ttl = 60 * time.Second
				}
				if err := p.store.CreateAuthChallenge(ctx, &store.AuthChallenge{
					StateID:     stateID,
					Username:    username,
					ClientID:    clientID,
					RadiusState: resp.State, // exact opaque bytes preserved!
					Prompt:      prompt,
					Echo:        resp.EchoPrompt,
					ExpiresAt:   time.Now().UTC().Add(ttl),
				}); err != nil {
					logAuth("radius", "Access-Reject", "Failed to store challenge state")
					return AuthDecision{Accepted: false, Reason: "Failed to store challenge state"}
				}
				crvLine := FormatCRV1Challenge(stateID, username, prompt, resp.EchoPrompt)
				logAuth("radius", "Access-Challenge", "Issued CRV1 challenge awaiting verification code")
				return AuthDecision{
					Accepted:      false,
					Challenged:    true,
					ChallengeLine: crvLine,
					AuthSource:    "radius",
					Reason:        "Verification code required",
				}
			}

			if resp.Accepted {
				dec.Accepted = true
				dec.AuthSource = "radius"
				dec.ClassHex = resp.ClassHex
				dec.FramedIP = resp.FramedIPAddress
				dec.SessionTimeout = resp.SessionTimeout
				if dec.FramedIP == "" && dbUser != nil {
					dec.FramedIP = dbUser.FramedIP
				}
				if dec.SessionTimeout <= 0 && dbUser != nil {
					dec.SessionTimeout = dbUser.SessionTimeout
				}
				dec.Reason = "Authenticated via radius"
			} else {
				msg := resp.ReplyMessage
				if msg == "" {
					msg = resp.Code
				}
				lastReasons = append(lastReasons, "radius: "+sanitizeLogReason(msg))
			}

		case "ldap", "openldap", "ad":
			if strings.EqualFold(cfg.AuthPolicy, "radius_only") || !cfg.LDAP.Enabled {
				continue
			}
			var auth LDAPAuthenticator = ldapOverride
			if auth == nil {
				auth = ldapauth.NewClient(cfg.LDAP)
			}
			res, err := auth.Authenticate(ctx, username, password)
			if err == nil && res != nil {
				dec.Accepted = true
				dec.AuthSource = "ldap"
				dec.Reason = "Authenticated via ldap"
				if dbUser != nil {
					dec.FramedIP = dbUser.FramedIP
					dec.ClassHex = dbUser.ClassName
					dec.SessionTimeout = dbUser.SessionTimeout
				} else if cfg.LDAP.AutoProvision && p.store != nil {
					_, _ = p.store.CreateUser(ctx, &store.User{
						Username:   username,
						AuthSource: store.AuthSourceLDAP,
						FullName:   res.FullName,
						Email:      res.Email,
						Enabled:    true,
						Status:     store.UserStatusActive,
						Notes:      "Auto-provisioned from " + cfg.LDAP.DirectoryType,
					})
				}
			} else if err != nil {
				lastReasons = append(lastReasons, "ldap: "+sanitizeLogReason(err.Error()))
			}

		case "local":
			if strings.EqualFold(cfg.AuthPolicy, "radius_only") {
				continue
			}
			if dbUser == nil || dbUser.AuthSource != store.AuthSourceLocal || dbUser.PasswordHash == "" {
				continue
			}
			if err := bcrypt.CompareHashAndPassword([]byte(dbUser.PasswordHash), []byte(password)); err == nil {
				dec.Accepted = true
				dec.AuthSource = "local"
				dec.FramedIP = dbUser.FramedIP
				dec.ClassHex = dbUser.ClassName
				dec.SessionTimeout = dbUser.SessionTimeout
				dec.Reason = "Authenticated via local"
			} else {
				lastReasons = append(lastReasons, "local: invalid credentials")
			}
		}

		if dec.Accepted {
			break
		}
	}

	if !dec.Accepted {
		reason := strings.Join(lastReasons, "; ")
		if reason == "" {
			reason = "Authentication denied"
		}
		logAuth(strings.Join(order, ","), "Access-Reject", reason)
		log.Warnf("auth: rejected user %q from %s: %s", username, callingIP, reason)
		return AuthDecision{Accepted: false, Reason: reason}
	}

	logAuth(dec.AuthSource, "Access-Accept", dec.Reason)
	log.Infof("auth: user %q authenticated via %s (client_id=%s, framed_ip=%s, session_timeout=%ds)",
		username, dec.AuthSource, clientID, dec.FramedIP, dec.SessionTimeout)

	// 3. Upsert session record (preserves Acct-Session-Id on TLS renegotiation)
	if p.store != nil && !cfg.Radius.AuthenticationOnly {
		sessionID := uuid.NewString()
		_, err := p.store.UpsertAuthSession(ctx, &store.Session{
			AcctSessionID:    sessionID,
			ClientID:         clientID,
			Username:         username,
			AuthSource:       dec.AuthSource,
			NASIP:            cfg.ServerInfo.IpAddress,
			NASIdentifier:    cfg.ServerInfo.Identifier,
			FramedIP:         dec.FramedIP,
			CallingStationID: callingIP,
			ClassHex:         dec.ClassHex,
			SessionTimeout:   dec.SessionTimeout,
			Status:           store.SessionStatusAuthenticating,
		})
		if err != nil {
			return AuthDecision{Accepted: false, Reason: "Failed to persist session state"}
		}
	}

	return dec
}

// HandleConnect executes OpenVPN `client-connect`.
// Writes validated dynamic `ifconfig-push` / routes into clientConfigFilePath, activates the session,
// and sends RFC 2866 Accounting-Start with the exact Acct-Session-Id.
func (p *Plugin) HandleConnect(ctx context.Context, clientConfigFilePath string) error {
	cfg, radClient, _, _ := p.snapshot()
	clientID, callingIP := ClientIDFromEnv()
	assignedIP := strings.TrimSpace(os.Getenv("ifconfig_pool_remote_ip"))
	username := firstNonEmpty(os.Getenv("username"), os.Getenv("common_name"))

	var sess *store.Session
	if p.store != nil && clientID != "" {
		if existing, err := p.store.GetActiveSessionByClientID(ctx, clientID); err == nil && existing != nil {
			sess = existing
		}
	}

	if sess == nil {
		sess = &store.Session{
			AcctSessionID:    uuid.NewString(),
			ClientID:         clientID,
			Username:         username,
			AuthSource:       "cert",
			NASIP:            cfg.ServerInfo.IpAddress,
			NASIdentifier:    cfg.ServerInfo.Identifier,
			FramedIP:         assignedIP,
			CallingStationID: callingIP,
		}
	}

	if sess.Username == "" {
		sess.Username = username
	}

	var routes []string
	if p.store != nil && sess.Username != "" {
		if u, err := p.store.GetUserByUsername(ctx, sess.Username); err == nil && u != nil {
			if sess.FramedIP == "" && u.FramedIP != "" {
				sess.FramedIP = u.FramedIP
			}
			if sess.SessionTimeout <= 0 && u.SessionTimeout > 0 {
				sess.SessionTimeout = u.SessionTimeout
			}
			for _, attr := range u.Attributes {
				if strings.EqualFold(attr.AttributeName, "Framed-Route") && strings.TrimSpace(attr.AttributeValue) != "" {
					routes = append(routes, strings.TrimSpace(attr.AttributeValue))
				}
			}
		}
	}

	// Write strictly validated OpenVPN client-connect directives (prevents CCD directive injection!)
	if strings.TrimSpace(clientConfigFilePath) != "" {
		var directives []string
		if sess.FramedIP != "" && sess.FramedIP != assignedIP {
			mask := cfg.OpenVPN.SubnetMask
			if mask == "" {
				mask = "255.255.255.0"
			}
			if isValidIPv4(sess.FramedIP) && isValidIPv4(mask) {
				directives = append(directives, fmt.Sprintf("ifconfig-push %s %s", sess.FramedIP, mask))
			} else {
				log.Warnf("connect: ignoring invalid static FramedIP/SubnetMask for user %q", sess.Username)
			}
		}
		for _, r := range routes {
			if isValidRouteDirective(r) {
				directives = append(directives, fmt.Sprintf("push \"route %s\"", r))
			}
		}
		if len(directives) > 0 {
			content := strings.Join(directives, "\n") + "\n"
			if err := os.WriteFile(clientConfigFilePath, []byte(content), 0600); err != nil {
				log.Warnf("connect: failed writing dynamic client config: %v", err)
			}
		}
	}

	if sess.FramedIP == "" {
		sess.FramedIP = assignedIP
	}
	if sess.CallingStationID == "" {
		sess.CallingStationID = callingIP
	}
	sess.Status = store.SessionStatusActive

	if p.store != nil {
		started, err := p.store.StartSession(ctx, sess)
		if err != nil {
			return fmt.Errorf("start session in store: %w", err)
		}
		sess = started
	}

	if cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
		if err := radClient.SendAccounting(ctx, radiusclient.AcctRequest{
			Status:           radiusclient.AcctStatusStart,
			SessionID:        sess.AcctSessionID,
			Username:         sess.Username,
			FramedIPAddress:  sess.FramedIP,
			CallingStationID: sess.CallingStationID,
			ClassHex:         sess.ClassHex,
		}); err != nil {
			return fmt.Errorf("send RADIUS Accounting-Start: %w", err)
		}
	}

	log.Infof("connect: session %s started for user %q (framed_ip=%s, client_id=%s, session_timeout=%ds)",
		sess.AcctSessionID, sess.Username, sess.FramedIP, sess.ClientID, sess.SessionTimeout)
	return nil
}

// HandleDisconnect executes OpenVPN `client-disconnect`.
// Reuses the EXACT Acct-Session-Id from Start, persists final octets/duration, and sends RFC 2866 Accounting-Stop.
func (p *Plugin) HandleDisconnect(ctx context.Context) error {
	cfg, radClient, _, _ := p.snapshot()
	clientID, callingIP := ClientIDFromEnv()
	assignedIP := strings.TrimSpace(os.Getenv("ifconfig_pool_remote_ip"))
	username := firstNonEmpty(os.Getenv("username"), os.Getenv("common_name"))

	bytesIn, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("bytes_received")), 10, 64)
	bytesOut, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("bytes_sent")), 10, 64)
	duration, _ := strconv.ParseInt(strings.TrimSpace(os.Getenv("time_duration")), 10, 64)

	var sess *store.Session
	if p.store != nil && clientID != "" {
		if s, err := p.store.GetActiveSessionByClientID(ctx, clientID); err == nil && s != nil {
			sess = s
		} else {
			// Check if session was already stopped by RFC 5176 DAS or Session-Timeout enforcer (avoid duplicate Stop!)
			if list, err := p.store.ListSessions(ctx, store.SessionFilter{ClientID: clientID, Limit: 1}); err == nil && len(list) > 0 {
				if list[0].Status == store.SessionStatusStopped &&
					(list[0].TerminateCause == "Admin-Reset" || list[0].TerminateCause == "Session-Timeout") {
					_ = p.store.StopSession(ctx, list[0].AcctSessionID, duration, bytesIn, bytesOut, list[0].TerminateCause)
					log.Infof("disconnect: session %s already terminated by %s; updated final counters", list[0].AcctSessionID, list[0].TerminateCause)
					return nil
				}
			}
		}
	}

	if sess == nil {
		sess = &store.Session{
			AcctSessionID:    uuid.NewString(),
			ClientID:         clientID,
			Username:         username,
			FramedIP:         assignedIP,
			CallingStationID: callingIP,
		}
	}
	if sess.FramedIP == "" {
		sess.FramedIP = assignedIP
	}
	if duration == 0 && !sess.StartTime.IsZero() {
		duration = int64(time.Since(sess.StartTime).Seconds())
	}

	if p.store != nil {
		_ = p.store.StopSession(ctx, sess.AcctSessionID, duration, bytesIn, bytesOut, "User-Request")
	}

	if cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
		if err := radClient.SendAccounting(ctx, radiusclient.AcctRequest{
			Status:           radiusclient.AcctStatusStop,
			SessionID:        sess.AcctSessionID,
			Username:         sess.Username,
			FramedIPAddress:  sess.FramedIP,
			CallingStationID: sess.CallingStationID,
			ClassHex:         sess.ClassHex,
			SessionTime:      duration,
			InputOctets:      bytesIn,
			OutputOctets:     bytesOut,
			TerminateCause:   "User-Request",
		}); err != nil {
			return fmt.Errorf("send RADIUS Accounting-Stop: %w", err)
		}
	}

	log.Infof("disconnect: session %s stopped for user %q (duration=%ds, in=%d, out=%d)",
		sess.AcctSessionID, sess.Username, duration, bytesIn, bytesOut)
	return nil
}

// SyncInterimSessions polls OpenVPN Management Interface `status 2`, updates live octets/CIDs in PostgreSQL,
// enforces Session-Timeout on expired real tunnels (killing ONLY the expired session!), and sends matching
// RFC 2866 Accounting Interim-Update packets for remaining live tunnels.
func (p *Plugin) SyncInterimSessions(ctx context.Context) error {
	cfg, radClient, _, mgmt := p.snapshot()
	if mgmt == nil || p.store == nil {
		return nil
	}
	clients, err := mgmt.ListClients(ctx)
	if err != nil {
		return err
	}

	for _, cl := range clients {
		sess, err := p.store.GetActiveSessionByClientID(ctx, cl.RealAddress)
		if err != nil || sess == nil {
			matches, ferr := p.store.FindActiveSessions(ctx, "", cl.Username, cl.VirtualAddress)
			if ferr == nil && len(matches) > 0 {
				sess = &matches[0]
			}
		}
		if sess == nil {
			continue
		}

		var duration int64
		if !cl.ConnectedSince.IsZero() {
			duration = int64(time.Since(cl.ConnectedSince).Seconds())
		} else if !sess.StartTime.IsZero() {
			duration = int64(time.Since(sess.StartTime).Seconds())
		}
		if duration < 0 {
			duration = 0
		}

		// Persist OpenVPN CID if newly discovered
		if cl.ClientID != "" && sess.OpenVPNCID != cl.ClientID {
			sess.OpenVPNCID = cl.ClientID
			_, _ = p.store.StartSession(ctx, sess)
		}

		// Enforce Session-Timeout on the real live tunnel!
		if sess.SessionTimeout > 0 && duration >= int64(sess.SessionTimeout) {
			log.Infof("session-timeout: session %s for user %q reached %ds >= %ds; disconnecting live tunnel",
				sess.AcctSessionID, sess.Username, duration, sess.SessionTimeout)
			killed, kerr := mgmt.DisconnectClient(ctx, cl.ClientID, sess.Username, cl.RealAddress, cl.VirtualAddress)
			if kerr != nil || killed == 0 {
				log.Warnf("session-timeout: failed to disconnect expired tunnel %s (%s): killed=%d err=%v",
					sess.AcctSessionID, sess.Username, killed, kerr)
				continue
			}
			_ = p.store.StopSession(ctx, sess.AcctSessionID, duration, cl.BytesReceived, cl.BytesSent, "Session-Timeout")
			if cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
				if err := radClient.SendAccounting(ctx, radiusclient.AcctRequest{
					Status:           radiusclient.AcctStatusStop,
					SessionID:        sess.AcctSessionID,
					Username:         sess.Username,
					FramedIPAddress:  firstNonEmpty(cl.VirtualAddress, sess.FramedIP),
					CallingStationID: sess.CallingStationID,
					ClassHex:         sess.ClassHex,
					SessionTime:      duration,
					InputOctets:      cl.BytesReceived,
					OutputOctets:     cl.BytesSent,
					TerminateCause:   "Session-Timeout",
				}); err != nil {
					log.Warnf("session-timeout: failed to send Accounting-Stop for %s: %v", sess.AcctSessionID, err)
				}
			}
			continue
		}

		_ = p.store.UpdateSessionInterim(ctx, sess.AcctSessionID, cl.VirtualAddress, duration, cl.BytesReceived, cl.BytesSent)

		if cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
			if err := radClient.SendAccounting(ctx, radiusclient.AcctRequest{
				Status:           radiusclient.AcctStatusInterimUpdate,
				SessionID:        sess.AcctSessionID,
				Username:         sess.Username,
				FramedIPAddress:  firstNonEmpty(cl.VirtualAddress, sess.FramedIP),
				CallingStationID: sess.CallingStationID,
				ClassHex:         sess.ClassHex,
				SessionTime:      duration,
				InputOctets:      cl.BytesReceived,
				OutputOctets:     cl.BytesSent,
			}); err != nil {
				log.Warnf("interim-sync: failed to send Interim-Update for %s: %v", sess.AcctSessionID, err)
			}
		}
	}
	return nil
}

func isValidIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

func isValidRouteDirective(r string) bool {
	if r == "" || strings.ContainsAny(r, "\r\n\"'`;") {
		return false
	}
	fields := strings.Fields(r)
	if len(fields) < 1 || len(fields) > 4 {
		return false
	}
	return net.ParseIP(fields[0]) != nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sanitizeLogReason(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(s))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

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
	"path/filepath"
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

// ErrAuthControlGone is returned when OpenVPN has already removed or replaced auth_control_file
// (handshake failed, timed out, or cancelled) before the deferred worker could deliver its verdict.
var ErrAuthControlGone = errors.New("openvpn auth_control_file removed before verdict delivery (handshake cancelled)")

// ExitCodeDeferred is the OpenVPN 2.x script exit code signaling deferred authentication via auth_control_file.
const ExitCodeDeferred = 2

// Precomputed dummy bcrypt hash for constant-time comparison when a local DB user does not exist.
var dummyLocalBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("ovpn-radius-local-timing-guard"), bcrypt.DefaultCost)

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
	Accepted       bool
	Challenged     bool
	StateID        string // single-use challenge ID (used to purge undelivered CRV1 challenges)
	ChallengeLine  string // OpenVPN 2.x CRV1 dynamic challenge line for auth_failed_reason_file
	AuthSource     string
	ClassHex       string
	FramedIP       string
	SessionTimeout int
	Reason         string
}

// Plugin implements OpenVPN 2.x Community Edition hooks:
// - auth-user-pass-verify (synchronous & non-blocking deferred phone_wait / CRV1 code mode)
// - client-connect (dynamic static IP/routes + RADIUS Accounting-Start)
// - client-disconnect (consistent Acct-Session-Id + RADIUS Accounting-Stop)
// - periodic Interim-Update sync & Session-Timeout enforcement via OpenVPN Management Interface
type Plugin struct {
	mu               sync.RWMutex
	expiryMu         sync.Mutex
	cfg              *config.Config
	store            store.Store
	radClient        RadiusClient
	ldapClient       LDAPAuthenticator
	mgmt             openvpn.Killer
	closureMaxChecks int
	closurePollDelay time.Duration
}

func New(cfg *config.Config, st store.Store, rad RadiusClient, ldapCli LDAPAuthenticator, mgmt openvpn.Killer) *Plugin {
	return &Plugin{
		cfg:              cfg.Clone(),
		store:            st,
		radClient:        rad,
		ldapClient:       ldapCli,
		mgmt:             mgmt,
		closureMaxChecks: 40,
		closurePollDelay: 75 * time.Millisecond,
	}
}

// SetClosureVerifyPolicy overrides the bounded ConfirmClientClosed polling parameters (useful in fast unit tests).
func (p *Plugin) SetClosureVerifyPolicy(maxChecks int, pollDelay time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if maxChecks > 0 {
		p.closureMaxChecks = maxChecks
	}
	if pollDelay > 0 {
		p.closurePollDelay = pollDelay
	}
}

func (p *Plugin) closurePolicy() (int, time.Duration) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	mc, pd := p.closureMaxChecks, p.closurePollDelay
	if mc <= 0 {
		mc = 40
	}
	if pd <= 0 {
		pd = 75 * time.Millisecond
	}
	return mc, pd
}

// InterimSyncConfig returns the active interim sync interval and whether OpenVPN management is configured.
func (p *Plugin) InterimSyncConfig() (intervalSeconds int, mgmtConfigured bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.cfg != nil {
		intervalSeconds = p.cfg.OpenVPN.InterimSyncSeconds
		mgmtConfigured = strings.TrimSpace(p.cfg.OpenVPN.ManagementAddress) != "" && p.mgmt != nil
	}
	return intervalSeconds, mgmtConfigured
}

// AuthenticateLocalUser validates a PostgreSQL local VPN user account (status, expiry, and bcrypt password)
// without logging or echoing secrets.
func AuthenticateLocalUser(ctx context.Context, st store.Store, username, password string) (*store.User, error) {
	if st == nil {
		_ = bcrypt.CompareHashAndPassword(dummyLocalBcryptHash, []byte(password))
		return nil, errors.New("database store unavailable")
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		_ = bcrypt.CompareHashAndPassword(dummyLocalBcryptHash, []byte(password))
		return nil, errors.New("username and password are required")
	}
	u, err := st.GetUserByUsername(ctx, username)
	if err != nil || u == nil {
		_ = bcrypt.CompareHashAndPassword(dummyLocalBcryptHash, []byte(password))
		return nil, errors.New("invalid local credentials")
	}
	if u.Status == store.UserStatusArchived {
		return nil, errors.New("user is archived")
	}
	if !u.Enabled || u.Status == store.UserStatusDisabled {
		return nil, errors.New("VPN disabled for user in portal")
	}
	if u.ExpiresAt != nil && time.Now().UTC().After(*u.ExpiresAt) {
		return nil, errors.New("user account has expired")
	}
	if u.AuthSource != store.AuthSourceLocal || u.PasswordHash == "" {
		_ = bcrypt.CompareHashAndPassword(dummyLocalBcryptHash, []byte(password))
		return nil, errors.New("user is not configured for local database authentication")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, errors.New("invalid local credentials")
	}
	return u, nil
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

func writeFileAtomic0600(path string, data []byte) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("empty output file path")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ovpn-auth-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// SupportsAuthPendingMethod reports whether method matches an exact comma-separated token in IV_SSO,
// matching OpenVPN 2.7.10 ssl_verify.c check_auth_pending_method semantics.
func SupportsAuthPendingMethod(ivSSOOrPeerInfo, method string) bool {
	method = strings.TrimSpace(method)
	if method == "" || strings.ContainsAny(method, " \t\r\n,") {
		return false
	}
	ssoVal := strings.TrimSpace(ivSSOOrPeerInfo)
	if strings.Contains(ssoVal, "=") || strings.Contains(ssoVal, "\n") {
		ssoVal = ""
		for _, line := range strings.Split(ivSSOOrPeerInfo, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "IV_SSO=") {
				ssoVal = strings.TrimPrefix(line, "IV_SSO=")
				break
			}
		}
	}
	if ssoVal == "" {
		return false
	}
	for _, token := range strings.Split(ssoVal, ",") {
		if strings.TrimSpace(token) == method {
			return true
		}
	}
	return false
}

// WriteAuthPendingSSO writes an OpenVPN 2.7.10 auth_pending_file ONLY when a non-empty SSO method
// is explicitly advertised by the client's IV_SSO. Silent deferred phone approval and CRV1 code mode
// leave auth_pending_file empty (0 bytes) so OpenVPN uses standard deferred auth with hand-window 70.
func WriteAuthPendingSSO(pendingFile string, timeoutSeconds int, method, extra, ivSSOOrPeerInfo string) error {
	pendingFile = strings.TrimSpace(pendingFile)
	if pendingFile == "" {
		return errors.New("auth_pending_file path is required")
	}
	if timeoutSeconds <= 0 {
		return errors.New("auth_pending_file timeout must be positive")
	}
	method = strings.TrimSpace(method)
	extra = strings.TrimSpace(extra)
	if method == "" || strings.ContainsAny(method, "\r\n,") {
		return errors.New("auth_pending_file requires a valid non-empty single-line method")
	}
	if extra == "" || strings.ContainsAny(extra, "\r\n") {
		return errors.New("auth_pending_file requires a valid non-empty single-line extra field")
	}
	if !SupportsAuthPendingMethod(ivSSOOrPeerInfo, method) {
		return fmt.Errorf("client IV_SSO does not advertise auth-pending method %q", method)
	}
	payload := fmt.Sprintf("%d\n%s\n%s\n", timeoutSeconds, method, extra)
	return writeFileAtomic0600(pendingFile, []byte(payload))
}

// writeExistingDeferredFile writes to an OpenVPN pre-created control/reason file WITHOUT os.O_CREATE.
// OpenVPN 2.6.14 / 2.7.10 pre-creates auth_control_file and auth_failed_reason_file before invoking the hook
// and unlinks them on handshake failure/timeout/cancellation. Never recreating them prevents orphaned files
// and rejects late worker verdicts after client cancellation.
func writeExistingDeferredFile(path string, expected os.FileInfo, data []byte) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("empty deferred output file path")
	}
	cur, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrAuthControlGone, path)
		}
		return err
	}
	if !cur.Mode().IsRegular() {
		return fmt.Errorf("deferred file %s is not a regular file", path)
	}
	if expected != nil && !os.SameFile(expected, cur) {
		return fmt.Errorf("%w: %s inode changed", ErrAuthControlGone, path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrAuthControlGone, path)
		}
		return err
	}
	fInfo, err := f.Stat()
	if err != nil || !fInfo.Mode().IsRegular() || (expected != nil && !os.SameFile(expected, fInfo)) {
		_ = f.Close()
		return fmt.Errorf("%w: %s inode changed during open", ErrAuthControlGone, path)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// WriteDeferredResultChecked atomically delivers the final OpenVPN 2.x deferred auth verdict to existing
// OpenVPN-owned files without ever recreating removed files (preventing late orphan outputs).
func WriteDeferredResultChecked(controlFile, failedReasonFile string, expectedCtrl, expectedReason os.FileInfo, dec AuthDecision) error {
	controlFile = strings.TrimSpace(controlFile)
	failedReasonFile = strings.TrimSpace(failedReasonFile)
	if controlFile == "" {
		return errors.New("auth_control_file path is required")
	}

	var firstErr error
	if !dec.Accepted {
		if dec.Challenged && failedReasonFile == "" {
			firstErr = errors.New("auth_failed_reason_file is required to deliver Access-Challenge CRV1 prompt")
		} else if failedReasonFile != "" {
			msg := dec.Reason
			if dec.Challenged && dec.ChallengeLine != "" {
				msg = dec.ChallengeLine
			}
			if msg == "" {
				msg = "Authentication denied"
			}
			if err := writeExistingDeferredFile(failedReasonFile, expectedReason, []byte(msg+"\n")); err != nil {
				firstErr = fmt.Errorf("write auth_failed_reason_file: %w", err)
			}
		}
	}

	val := "0\n"
	if dec.Accepted && firstErr == nil {
		val = "1\n"
	}
	ctrlErr := writeExistingDeferredFile(controlFile, expectedCtrl, []byte(val))
	if ctrlErr != nil {
		ctrlErr = fmt.Errorf("write auth_control_file: %w", ctrlErr)
	}
	return errors.Join(firstErr, ctrlErr)
}

// WriteDeferredResult delivers the final OpenVPN 2.x deferred auth verdict to pre-created OpenVPN files.
func WriteDeferredResult(controlFile, failedReasonFile string, dec AuthDecision) error {
	return WriteDeferredResultChecked(controlFile, failedReasonFile, nil, nil, dec)
}

// StartDeferredAuthWorker spawns a detached child process of the SAME Go binary (`ovpn-radius auth-worker`)
// so `ovpn-radius auth` can exit immediately with code 2 without blocking other OpenVPN users.
// Copies credentials into a private 0600 temp file (deleted immediately by the worker) — never passes secrets in argv.
// Leaves OpenVPN's pre-created empty auth_pending_file untouched (0 bytes) for OpenVPN 2.6.14 / 2.7.10 compatibility:
// silent phone_wait approval uses standard deferred auth with hand-window 70, and code mode uses CRV1 via auth_failed_reason_file.
func (p *Plugin) StartDeferredAuthWorker(credFilePath, envFileFlag string) error {
	controlFile := strings.TrimSpace(os.Getenv("auth_control_file"))
	if controlFile == "" {
		return errors.New("auth_control_file is required for deferred authentication")
	}
	ctrlInfo, err := os.Lstat(controlFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrAuthControlGone, controlFile)
		}
		return fmt.Errorf("stat auth_control_file: %w", err)
	}
	if !ctrlInfo.Mode().IsRegular() {
		return fmt.Errorf("auth_control_file %s is not a regular file", controlFile)
	}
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

func (p *Plugin) insertAuthLog(ctx context.Context, cfg *config.Config, username, callingIP, source, reply, reason string) {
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

func (p *Plugin) commitAcceptedAuth(ctx context.Context, cfg *config.Config, username, clientID, callingIP string, dec AuthDecision) error {
	p.insertAuthLog(ctx, cfg, username, callingIP, dec.AuthSource, "Access-Accept", dec.Reason)
	log.Infof("auth: user %q authorized via %s (client_id=%s, framed_ip=%s, session_timeout=%ds)",
		username, dec.AuthSource, clientID, dec.FramedIP, dec.SessionTimeout)

	// Persist a pre-connect "connecting" session whenever clientID is present (including LDAP-only / AuthenticationOnly
	// modes so client-connect preserves AuthSource, FramedIP, and SessionTimeout). External RADIUS Accounting packets
	// remain gated on cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly. Isolated hook tests without untrusted_ip
	// leave zero uncorrelatable orphan rows in PostgreSQL.
	if p.store != nil && strings.TrimSpace(clientID) != "" {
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
			Status:           store.SessionStatusConnecting,
		})
		if err != nil {
			return fmt.Errorf("persist connecting session state: %w", err)
		}
	}
	return nil
}

// RunDeferredAuthWorker runs inside the detached child process: reads and IMMEDIATELY deletes the private cred file,
// watches auth_control_file for handshake cancellation, delivers the verdict ONLY to existing OpenVPN-owned files,
// and commits Access-Accept / connecting session state ONLY after successful delivery.
func (p *Plugin) RunDeferredAuthWorker(ctx context.Context, privateCredFile string) error {
	defer func() {
		if privateCredFile != "" {
			_ = os.Remove(privateCredFile)
		}
	}()

	cfg, _, _, _ := p.snapshot()
	controlFile := strings.TrimSpace(os.Getenv("auth_control_file"))
	failedReasonFile := strings.TrimSpace(os.Getenv("auth_failed_reason_file"))
	clientID, callingIP := ClientIDFromEnv()

	username, password, credErr := ParseCredentials(privateCredFile)
	if privateCredFile != "" {
		_ = os.Remove(privateCredFile)
	}
	if credErr != nil {
		if controlFile != "" {
			_ = WriteDeferredResult(controlFile, failedReasonFile, AuthDecision{Accepted: false, Reason: "Invalid or missing credentials"})
		}
		return credErr
	}

	if controlFile == "" {
		return errors.New("auth_control_file path is required")
	}
	initialCtrlInfo, err := os.Lstat(controlFile)
	if err != nil || !initialCtrlInfo.Mode().IsRegular() {
		p.insertAuthLog(ctx, cfg, username, callingIP, "policy", "Access-Reject", "Client handshake cancelled before deferred authentication started")
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat auth_control_file: %w", err)
		}
		return fmt.Errorf("%w: %s", ErrAuthControlGone, controlFile)
	}
	var initialReasonInfo os.FileInfo
	if failedReasonFile != "" {
		if ri, rerr := os.Lstat(failedReasonFile); rerr == nil && ri.Mode().IsRegular() {
			initialReasonInfo = ri
		}
	}

	// Cancel in-flight RADIUS wait promptly if OpenVPN unlinks/replaces auth_control_file.
	workerCtx, cancel := context.WithCancel(ctx)
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatch:
				return
			case <-ticker.C:
				cur, lerr := os.Lstat(controlFile)
				if lerr != nil || !os.SameFile(initialCtrlInfo, cur) {
					cancel()
					return
				}
			}
		}
	}()

	dec := p.evaluateParsedCredentials(workerCtx, cfg, username, password, clientID, callingIP)
	close(stopWatch)
	<-watchDone
	cancel()

	werr := WriteDeferredResultChecked(controlFile, failedReasonFile, initialCtrlInfo, initialReasonInfo, dec)
	if werr != nil {
		if dec.Challenged {
			if dec.StateID != "" && p.store != nil {
				_, _ = p.store.ConsumeAuthChallenge(context.Background(), dec.StateID, username)
			}
			p.insertAuthLog(context.Background(), cfg, username, callingIP, "radius", "Access-Reject", "Challenge discarded: client disconnected before CRV1 delivery")
			log.Warnf("auth-worker: discarded undelivered CRV1 challenge for %q: %v", username, werr)
		} else if dec.Accepted {
			p.insertAuthLog(context.Background(), cfg, username, callingIP, dec.AuthSource, "Access-Reject", "Late approval discarded: client handshake cancelled before completion")
			log.Warnf("auth-worker: discarded late approval for %q (handshake cancelled): %v", username, werr)
		}
		return werr
	}

	if dec.Challenged {
		p.insertAuthLog(context.Background(), cfg, username, callingIP, "radius", "Access-Challenge", "Issued CRV1 challenge awaiting verification code")
		return errors.New(dec.Reason)
	}
	if !dec.Accepted {
		return errors.New(dec.Reason)
	}

	if err := p.commitAcceptedAuth(context.Background(), cfg, username, clientID, callingIP, dec); err != nil {
		_ = writeExistingDeferredFile(controlFile, initialCtrlInfo, []byte("0\n"))
		return err
	}
	return nil
}

// HandleAuth executes synchronous OpenVPN `auth-user-pass-verify` (used when auth_control_file is absent or in unit tests).
// When auth_control_file IS set, delivers the verdict FIRST before committing session state.
func (p *Plugin) HandleAuth(ctx context.Context, credFilePath string) error {
	cfg, _, _, _ := p.snapshot()
	username, password, err := ParseCredentials(credFilePath)
	if err != nil {
		return err
	}
	clientID, callingIP := ClientIDFromEnv()
	controlFile := strings.TrimSpace(os.Getenv("auth_control_file"))
	failedReasonFile := strings.TrimSpace(os.Getenv("auth_failed_reason_file"))

	dec := p.evaluateParsedCredentials(ctx, cfg, username, password, clientID, callingIP)
	if controlFile != "" {
		if werr := WriteDeferredResult(controlFile, failedReasonFile, dec); werr != nil {
			if dec.Challenged && dec.StateID != "" && p.store != nil {
				_, _ = p.store.ConsumeAuthChallenge(ctx, dec.StateID, username)
			}
			if dec.Accepted {
				p.insertAuthLog(ctx, cfg, username, callingIP, dec.AuthSource, "Access-Reject", "Late approval discarded: control file write failed")
			}
			return werr
		}
	} else if !dec.Accepted && dec.Challenged && dec.ChallengeLine != "" && failedReasonFile != "" {
		if werr := writeExistingDeferredFile(failedReasonFile, nil, []byte(dec.ChallengeLine+"\n")); werr != nil {
			if dec.StateID != "" && p.store != nil {
				_, _ = p.store.ConsumeAuthChallenge(ctx, dec.StateID, username)
			}
			return errors.Join(errors.New(dec.Reason), fmt.Errorf("write auth_failed_reason_file: %w", werr))
		}
	}

	if dec.Challenged {
		p.insertAuthLog(ctx, cfg, username, callingIP, "radius", "Access-Challenge", "Issued CRV1 challenge awaiting verification code")
		return errors.New(dec.Reason)
	}
	if !dec.Accepted {
		return errors.New(dec.Reason)
	}
	if err := p.commitAcceptedAuth(ctx, cfg, username, clientID, callingIP, dec); err != nil {
		return err
	}
	return nil
}

// EvaluateAuth evaluates a VPN authentication request under configured policy (radius_only or chain)
// and MFA mode (phone_wait or code with CRV1 + exact opaque State).
func (p *Plugin) EvaluateAuth(ctx context.Context, credFilePath string) AuthDecision {
	cfg, _, _, _ := p.snapshot()
	username, password, err := ParseCredentials(credFilePath)
	if err != nil {
		return AuthDecision{Accepted: false, Reason: "Invalid or missing credentials"}
	}
	clientID, callingIP := ClientIDFromEnv()
	dec := p.evaluateParsedCredentials(ctx, cfg, username, password, clientID, callingIP)
	if dec.Challenged {
		p.insertAuthLog(ctx, cfg, username, callingIP, "radius", "Access-Challenge", "Issued CRV1 challenge awaiting verification code")
		return dec
	}
	if dec.Accepted {
		if err := p.commitAcceptedAuth(ctx, cfg, username, clientID, callingIP, dec); err != nil {
			return AuthDecision{Accepted: false, Reason: "Failed to persist session state"}
		}
	}
	return dec
}

func (p *Plugin) evaluateParsedCredentials(ctx context.Context, cfg *config.Config, username, password, clientID, callingIP string) AuthDecision {
	_, radClient, ldapOverride, _ := p.snapshot()
	logAuth := func(source, reply, reason string) {
		p.insertAuthLog(ctx, cfg, username, callingIP, source, reply, reason)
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

	// 2. Enforce AuthPolicy: "radius_only", "local_only", "ldap_only", or ordered "chain".
	policy, order := config.NormalizeAuthPolicy(cfg.AuthPolicy, cfg.AuthOrder)

	mfaMode := strings.ToLower(strings.TrimSpace(cfg.Radius.MFAMode))
	if mfaMode == "" {
		mfaMode = "phone_wait"
	}

	// Check if incoming password is an OpenVPN CRV1 dynamic challenge continuation
	crvStateID, crvCode, isCRV1 := ParseCRV1Response(password)
	if isCRV1 && (policy == "local_only" || policy == "ldap_only") {
		reason := "Challenge code response rejected outside RADIUS code mode"
		logAuth(policy, "Access-Reject", reason)
		return AuthDecision{Accepted: false, Reason: reason}
	}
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
			if policy == "local_only" || policy == "ldap_only" {
				continue
			}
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
				return AuthDecision{
					Accepted:      false,
					Challenged:    true,
					StateID:       stateID,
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
			if policy == "radius_only" || policy == "local_only" || !cfg.LDAP.Enabled {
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
			if policy == "radius_only" || policy == "ldap_only" {
				continue
			}
			if isCRV1 {
				lastReasons = append(lastReasons, "local: challenge code response is not valid for local database login")
				continue
			}
			if dbUser == nil || dbUser.AuthSource != store.AuthSourceLocal || dbUser.PasswordHash == "" {
				_ = bcrypt.CompareHashAndPassword(dummyLocalBcryptHash, []byte(password))
				lastReasons = append(lastReasons, "local: invalid credentials")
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

	// Session creation & Access-Accept logging are committed by commitAcceptedAuth()
	// ONLY after deferred delivery (when auth_control_file is active) succeeds!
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
	if p.store != nil {
		_, _ = p.store.CleanupAbandonedSessions(ctx, store.DefaultConnectingSessionTTL)
		if clientID != "" {
			if existing, err := p.store.GetActiveSessionByClientID(ctx, clientID); err == nil && existing != nil {
				if existing.Username == "" || username == "" || strings.EqualFold(existing.Username, username) {
					sess = existing
				}
			}
			// If another user holds an active row on the same clientID (e.g. reused NAT ip:port),
			// still correlate our own unexpired pre-connect row by clientID + username!
			if sess == nil && username != "" {
				if connRows, cerr := p.store.ListSessions(ctx, store.SessionFilter{ClientID: clientID, Status: store.SessionStatusConnecting, Limit: 20}); cerr == nil {
					for i := range connRows {
						if strings.EqualFold(connRows[i].Username, username) && time.Since(connRows[i].LastUpdateTime) <= store.DefaultConnectingSessionTTL {
							sess = &connRows[i]
							break
						}
					}
				}
			}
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
	needExternalAcct := cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil
	sess.Status = store.SessionStatusActive
	sess.AcctStartPending = needExternalAcct

	if p.store != nil {
		started, err := p.store.StartSession(ctx, sess)
		if err != nil {
			return fmt.Errorf("start session in store: %w", err)
		}
		sess = started
	}

	if needExternalAcct {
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
		if p.store != nil {
			_ = p.store.MarkSessionAcctStarted(ctx, sess.AcctSessionID)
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
			if store.IsPreConnectStatus(s.Status) {
				// Handshake aborted before client-connect completed: remove pre-connect row with zero Accounting-Stop.
				_ = p.store.DeleteSessionByAcctID(ctx, s.AcctSessionID)
				log.Infof("disconnect: removed abandoned pre-connect session %s for user %q (no Accounting-Start sent)", s.AcctSessionID, s.Username)
				return nil
			}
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

	terminateCause := "User-Request"
	skipAcctStop := false
	if p.store != nil {
		won, finalSess, terr := p.store.TransitionActiveSessionToStopped(ctx, sess.AcctSessionID, duration, bytesIn, bytesOut, "User-Request")
		if terr == nil && finalSess != nil {
			if !won {
				// Already stopped by Session-Timeout enforcer or RFC 5176 DAS; only persist final OpenVPN byte counters.
				_ = p.store.StopSession(ctx, finalSess.AcctSessionID, duration, bytesIn, bytesOut, finalSess.TerminateCause)
				log.Infof("disconnect: session %s already terminated by %s; updated final counters", finalSess.AcctSessionID, finalSess.TerminateCause)
				return nil
			}
			if finalSess.TerminateCause != "" {
				terminateCause = finalSess.TerminateCause
			}
			if finalSess.AcctStartPending {
				skipAcctStop = true
			}
		} else {
			_ = p.store.StopSession(ctx, sess.AcctSessionID, duration, bytesIn, bytesOut, "User-Request")
		}
	}

	if !skipAcctStop && cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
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
			TerminateCause:   terminateCause,
		}); err != nil {
			return fmt.Errorf("send RADIUS Accounting-Stop: %w", err)
		}
	}

	log.Infof("disconnect: session %s stopped for user %q (cause=%s, duration=%ds, in=%d, out=%d)",
		sess.AcctSessionID, sess.Username, terminateCause, duration, bytesIn, bytesOut)
	return nil
}

func matchSessionToLiveClient(sess store.Session, clients []openvpn.ClientInfo) *openvpn.ClientInfo {
	for i := range clients {
		cl := &clients[i]
		if sess.OpenVPNCID != "" && cl.ClientID == sess.OpenVPNCID {
			return cl
		}
	}
	for i := range clients {
		cl := &clients[i]
		if sess.ClientID != "" && cl.RealAddress == sess.ClientID {
			if sess.Username == "" || strings.EqualFold(cl.Username, sess.Username) || strings.EqualFold(cl.CommonName, sess.Username) {
				return cl
			}
		}
	}
	for i := range clients {
		cl := &clients[i]
		if sess.FramedIP != "" && cl.VirtualAddress == sess.FramedIP {
			if sess.Username == "" || strings.EqualFold(cl.Username, sess.Username) || strings.EqualFold(cl.CommonName, sess.Username) {
				return cl
			}
		}
	}
	return nil
}

func (p *Plugin) enforceExpiredClient(
	ctx context.Context,
	cfg *config.Config,
	radClient RadiusClient,
	mgmt openvpn.Killer,
	sess *store.Session,
	cl *openvpn.ClientInfo,
) {
	p.expiryMu.Lock()
	defer p.expiryMu.Unlock()

	// Re-check session status under lock so concurrent deadline + interim ticks never double-kill.
	if p.store != nil {
		if latest, err := p.store.GetSessionByAcctID(ctx, sess.AcctSessionID); err == nil && latest != nil {
			if latest.Status != store.SessionStatusActive {
				return
			}
			sess = latest
		}
	}

	cid := sess.OpenVPNCID
	realAddr := sess.ClientID
	virtAddr := sess.FramedIP
	bytesIn := sess.InputOctets
	bytesOut := sess.OutputOctets
	if cl != nil {
		if cl.ClientID != "" {
			cid = cl.ClientID
		}
		if cl.RealAddress != "" {
			realAddr = cl.RealAddress
		}
		if cl.VirtualAddress != "" {
			virtAddr = cl.VirtualAddress
		}
		bytesIn = cl.BytesReceived
		bytesOut = cl.BytesSent
	}

	duration := int64(0)
	if !sess.StartTime.IsZero() {
		duration = int64(time.Since(sess.StartTime).Seconds())
	} else if cl != nil && !cl.ConnectedSince.IsZero() {
		duration = int64(time.Since(cl.ConnectedSince).Seconds())
	}
	if duration < 0 {
		duration = 0
	}

	log.Infof("session-timeout: session %s for user %q reached %ds >= %ds; disconnecting live tunnel",
		sess.AcctSessionID, sess.Username, duration, sess.SessionTimeout)

	// Persist pending terminate cause while keeping status='active' so client-disconnect never mislabels it User-Request.
	if p.store != nil {
		_ = p.store.SetSessionPendingTerminateCause(ctx, sess.AcctSessionID, "Session-Timeout")
	}

	killed, kerr := mgmt.DisconnectClient(ctx, cid, sess.Username, realAddr, virtAddr)
	if kerr != nil || killed == 0 {
		log.Warnf("session-timeout: failed to disconnect expired tunnel %s (%s): killed=%d err=%v",
			sess.AcctSessionID, sess.Username, killed, kerr)
		if p.store != nil {
			_ = p.store.UpdateSessionInterim(ctx, sess.AcctSessionID, virtAddr, duration, bytesIn, bytesOut)
		}
		return
	}

	target := openvpn.ClientTarget{
		ClientID:       cid,
		RealAddress:    realAddr,
		VirtualAddress: virtAddr,
		Username:       sess.Username,
	}
	maxChecks, pollDelay := p.closurePolicy()

	// Stage 1: fast check for immediate closure (returns in 0ms if tunnel already gone).
	stage1Checks := 3
	if maxChecks < stage1Checks {
		stage1Checks = maxChecks
	}
	verifyErr := openvpn.ConfirmClientClosed(ctx, mgmt, target, stage1Checks, pollDelay)
	// Stage 2: OpenVPN 2.6.14 client-kill schedules exit (~2-3s); issue targeted `kill <realAddr>` to terminate promptly.
	if verifyErr != nil && maxChecks > stage1Checks {
		if realAddr != "" {
			if directKiller, ok := mgmt.(interface {
				KillByTarget(context.Context, string) error
			}); ok {
				if err := directKiller.KillByTarget(ctx, realAddr); err != nil {
					log.Debugf("session-timeout: targeted kill fallback for %s (%s): %v", sess.AcctSessionID, realAddr, err)
				}
			}
		}
		verifyErr = openvpn.ConfirmClientClosed(ctx, mgmt, target, maxChecks-stage1Checks, pollDelay)
	}
	if verifyErr != nil {
		log.Warnf("session-timeout: closure unconfirmed for expired tunnel %s (%s): %v",
			sess.AcctSessionID, sess.Username, verifyErr)
		if p.store != nil {
			_ = p.store.UpdateSessionInterim(ctx, sess.AcctSessionID, virtAddr, duration, bytesIn, bytesOut)
		}
		return
	}

	won := true
	finalSess := sess
	if p.store != nil {
		var terr error
		won, finalSess, terr = p.store.TransitionActiveSessionToStopped(ctx, sess.AcctSessionID, duration, bytesIn, bytesOut, "Session-Timeout")
		if terr != nil {
			log.Warnf("session-timeout: failed to transition session %s to stopped: %v", sess.AcctSessionID, terr)
			return
		}
	}
	if !won || finalSess == nil || finalSess.AcctStartPending {
		return
	}
	if cfg.Radius.Enabled && !cfg.Radius.AuthenticationOnly && radClient != nil {
		if err := radClient.SendAccounting(ctx, radiusclient.AcctRequest{
			Status:           radiusclient.AcctStatusStop,
			SessionID:        finalSess.AcctSessionID,
			Username:         finalSess.Username,
			FramedIPAddress:  firstNonEmpty(virtAddr, finalSess.FramedIP),
			CallingStationID: finalSess.CallingStationID,
			ClassHex:         finalSess.ClassHex,
			SessionTime:      duration,
			InputOctets:      bytesIn,
			OutputOctets:     bytesOut,
			TerminateCause:   "Session-Timeout",
		}); err != nil {
			log.Warnf("session-timeout: failed to send Accounting-Stop for %s: %v", finalSess.AcctSessionID, err)
		}
	}
}

// EnforceSessionTimeouts checks active sessions against their exact authorized deadline (StartTime + SessionTimeout),
// decoupled from InterimSyncSeconds. It returns the sleep duration until the next earliest deadline check (<= 1s
// when timed sessions are active, or 2s idle when none exist).
func (p *Plugin) EnforceSessionTimeouts(ctx context.Context) (time.Duration, error) {
	const (
		idleSleep = 2 * time.Second
		maxSleep  = 1 * time.Second
		minSleep  = 50 * time.Millisecond
	)
	cfg, radClient, _, mgmt := p.snapshot()
	if p.store == nil || mgmt == nil {
		return idleSleep, nil
	}
	active, err := p.store.FindActiveSessions(ctx, "", "", "")
	if err != nil {
		return maxSleep, err
	}
	now := time.Now().UTC()
	var expired []store.Session
	nextWait := idleSleep
	hasTimed := false

	for _, sess := range active {
		if sess.SessionTimeout <= 0 || sess.StartTime.IsZero() {
			continue
		}
		hasTimed = true
		deadline := sess.StartTime.Add(time.Duration(sess.SessionTimeout) * time.Second)
		rem := deadline.Sub(now)
		if rem <= 0 {
			expired = append(expired, sess)
			continue
		}
		if rem < nextWait {
			nextWait = rem
		}
	}
	if len(expired) > 0 {
		clients, lerr := mgmt.ListClients(ctx)
		if lerr != nil {
			return maxSleep, lerr
		}
		for i := range expired {
			sess := &expired[i]
			cl := matchSessionToLiveClient(*sess, clients)
			if cl == nil {
				continue
			}
			p.enforceExpiredClient(ctx, cfg, radClient, mgmt, sess, cl)
		}
		nextWait = minSleep
	}
	if hasTimed && nextWait > maxSleep {
		nextWait = maxSleep
	}
	if nextWait < minSleep {
		nextWait = minSleep
	}
	return nextWait, nil
}

// SyncInterimSessions polls OpenVPN Management Interface `status 3`, updates live octets/CIDs in PostgreSQL,
// enforces Session-Timeout on expired real tunnels (killing ONLY the expired session!), and sends matching
// RFC 2866 Accounting Interim-Update packets ONLY for active sessions whose Accounting-Start has been acknowledged.
func (p *Plugin) SyncInterimSessions(ctx context.Context) error {
	cfg, radClient, _, mgmt := p.snapshot()
	if p.store != nil {
		_, _ = p.store.CleanupAbandonedSessions(ctx, store.DefaultConnectingSessionTTL)
	}
	if mgmt == nil || p.store == nil {
		return nil
	}
	clients, err := mgmt.ListClients(ctx)
	if err != nil {
		return err
	}

	for _, cl := range clients {
		// Strictly match ONLY status='active' sessions so SyncInterimSessions can never promote a connecting row
		// or emit Interim-Update before client-connect finishes Accounting-Start!
		sess, err := p.store.GetLiveSessionByClientID(ctx, cl.RealAddress)
		if err != nil || sess == nil {
			matches, ferr := p.store.FindActiveSessions(ctx, "", cl.Username, cl.VirtualAddress)
			if ferr == nil && len(matches) > 0 {
				sess = &matches[0]
			}
		}
		if sess == nil || sess.Status != store.SessionStatusActive {
			continue
		}

		// Anchor active duration at client-connect StartTime (never pre-auth TLS ConnectedSince).
		var elapsed time.Duration
		if !sess.StartTime.IsZero() {
			elapsed = time.Since(sess.StartTime)
		} else if !cl.ConnectedSince.IsZero() {
			elapsed = time.Since(cl.ConnectedSince)
		}
		duration := int64(elapsed.Seconds())
		if duration < 0 {
			duration = 0
		}

		// Persist OpenVPN CID if newly discovered (strictly without touching status or start_time).
		if cl.ClientID != "" && sess.OpenVPNCID != cl.ClientID {
			sess.OpenVPNCID = cl.ClientID
			_ = p.store.UpdateSessionOpenVPNCID(ctx, sess.AcctSessionID, cl.ClientID)
		}

		// Enforce Session-Timeout on the real live tunnel!
		if sess.SessionTimeout > 0 && elapsed >= time.Duration(sess.SessionTimeout)*time.Second {
			p.enforceExpiredClient(ctx, cfg, radClient, mgmt, sess, &cl)
			continue
		}

		_ = p.store.UpdateSessionInterim(ctx, sess.AcctSessionID, cl.VirtualAddress, duration, cl.BytesReceived, cl.BytesSent)

		// Never transmit Interim-Update before Accounting-Start has been acknowledged by Accounting-Response!
		if sess.AcctStartPending {
			continue
		}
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

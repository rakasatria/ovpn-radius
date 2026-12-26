package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

var (
	ErrNotFound        = errors.New("record not found")
	ErrDuplicate       = errors.New("record already exists")
	ErrLastActiveAdmin = errors.New("cannot disable the last active administrator")
	ErrSelfLockout     = errors.New("cannot disable your own administrator account")
)

const (
	AdminStatusActive   = "active"
	AdminStatusDisabled = "disabled"

	AuthSourceLocal = "local"
	AuthSourceLDAP  = "ldap"

	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"
	UserStatusArchived = "archived"

	SessionStatusAuthenticating = "authenticating" // legacy pre-connect status (treated as connecting)
	SessionStatusConnecting     = "connecting"     // RADIUS/policy accepted; awaiting OpenVPN client-connect
	SessionStatusActive         = "active"
	SessionStatusStopped        = "stopped"

	// DefaultConnectingSessionTTL bounds how long a pre-connect session may wait for client-connect before cleanup.
	DefaultConnectingSessionTTL = 120 * time.Second

	CertTypeServer = "server"
	CertTypeClient = "client"

	CertStatusActive  = "active"
	CertStatusRevoked = "revoked"
)

type AdminUser struct {
	ID                int64      `json:"id"`
	Username          string     `json:"username"`
	PasswordHash      string     `json:"-"`
	Role              string     `json:"role"`
	Status            string     `json:"status"` // "active", "disabled"
	SessionVersion    int64      `json:"-"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
	DisabledAt        *time.Time `json:"disabled_at,omitempty"`
	PasswordChangedAt *time.Time `json:"password_changed_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

type AdminAuditLog struct {
	ID             int64     `json:"id"`
	ActorUsername  string    `json:"actor_username"`
	Action         string    `json:"action"`
	TargetUsername string    `json:"target_username"`
	Result         string    `json:"result"`
	Reason         string    `json:"reason"`
	ClientIP       string    `json:"client_ip"`
	CreatedAt      time.Time `json:"created_at"`
}

type UserAttribute struct {
	ID             int64  `json:"id"`
	UserID         int64  `json:"user_id"`
	AttributeName  string `json:"attribute_name"`
	AttributeValue string `json:"attribute_value"`
	Op             string `json:"op"`
}

type User struct {
	ID                  int64           `json:"id"`
	Username            string          `json:"username"`
	PasswordHash        string          `json:"-"`
	AuthSource          string          `json:"auth_source"`
	FullName            string          `json:"full_name"`
	Email               string          `json:"email"`
	Enabled             bool            `json:"enabled"`
	Status              string          `json:"status"` // "active", "disabled", "archived"
	ArchivedAt          *time.Time      `json:"archived_at,omitempty"`
	FramedIP            string          `json:"framed_ip"`
	SessionTimeout      int             `json:"session_timeout"`
	IdleTimeout         int             `json:"idle_timeout"`
	AcctInterimInterval int             `json:"acct_interim_interval"`
	MaxSessions         int             `json:"max_sessions"`
	ClassName           string          `json:"class_name"`
	ExpiresAt           *time.Time      `json:"expires_at,omitempty"`
	Notes               string          `json:"notes"`
	Attributes          []UserAttribute `json:"attributes,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

type NASClient struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	IPAddress   string    `json:"ip_address"`
	Secret      string    `json:"-"` // Never expose decrypted NAS shared secrets in JSON API responses
	CoAPort     int       `json:"coa_port"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Session struct {
	ID               int64      `json:"id"`
	AcctSessionID    string     `json:"acct_session_id"`
	ClientID         string     `json:"client_id"`
	OpenVPNCID       string     `json:"openvpn_cid"`
	Username         string     `json:"username"`
	AuthSource       string     `json:"auth_source"`
	NASIP            string     `json:"nas_ip"`
	NASIdentifier    string     `json:"nas_identifier"`
	FramedIP         string     `json:"framed_ip"`
	CallingStationID string     `json:"calling_station_id"`
	ClassHex         string     `json:"class_hex"`
	Status           string     `json:"status"`
	StartTime        time.Time  `json:"start_time"`
	LastUpdateTime   time.Time  `json:"last_update_time"`
	StopTime         *time.Time `json:"stop_time,omitempty"`
	SessionTime           int64      `json:"session_time"`
	SessionTimeout        int        `json:"session_timeout"` // enforced max tunnel duration (seconds) from RADIUS Access-Accept / policy
	InputOctets           int64      `json:"input_octets"`
	OutputOctets          int64      `json:"output_octets"`
	TerminateCause        string     `json:"terminate_cause"`
	AcctStartPending      bool       `json:"acct_start_pending,omitempty"`      // true until Accounting-Start receives Accounting-Response
	PendingTerminateCause string     `json:"pending_terminate_cause,omitempty"` // server-recorded teardown reason before closure confirmed
}

// AuthChallenge stores a single-use short-lived RADIUS Access-Challenge opaque State for OpenVPN CRV1 code mode.
type AuthChallenge struct {
	StateID     string    `json:"state_id"`
	Username    string    `json:"username"`
	ClientID    string    `json:"client_id"`
	RadiusState []byte    `json:"-"` // exact opaque RFC 2865 Attribute 24 bytes
	Prompt      string    `json:"prompt"`
	Echo        bool      `json:"echo"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

type AuthLog struct {
	ID               int64     `json:"id"`
	Username         string    `json:"username"`
	AuthSource       string    `json:"auth_source"`
	NASIP            string    `json:"nas_ip"`
	CallingStationID string    `json:"calling_station_id"`
	Reply            string    `json:"reply"`
	Reason           string    `json:"reason"`
	CreatedAt        time.Time `json:"created_at"`
}

type PKICA struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Algorithm   string    `json:"algorithm"`
	Subject     string    `json:"subject"`
	Serial      string    `json:"serial"`
	CertPEM     string    `json:"cert_pem"`
	KeyPEM      string    `json:"-"`
	TLSCryptKey string    `json:"-"`
	ValidFrom   time.Time `json:"valid_from"`
	ValidTo     time.Time `json:"valid_to"`
	CreatedAt   time.Time `json:"created_at"`
}

type Certificate struct {
	ID           int64      `json:"id"`
	UserID       *int64     `json:"user_id,omitempty"`
	Username     string     `json:"username"`
	CertType     string     `json:"cert_type"`
	CommonName   string     `json:"common_name"`
	Algorithm    string     `json:"algorithm"`
	Serial       string     `json:"serial"`
	Fingerprint  string     `json:"fingerprint"`
	CertPEM      string     `json:"cert_pem"`
	KeyPEM       string     `json:"-"`
	Status       string     `json:"status"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
	ValidFrom    time.Time  `json:"valid_from"`
	ValidTo      time.Time  `json:"valid_to"`
	CreatedAt    time.Time  `json:"created_at"`
}

type DashboardStats struct {
	TotalUsers        int64 `json:"total_users"`
	EnabledUsers      int64 `json:"enabled_users"`
	DisabledUsers     int64 `json:"disabled_users"`
	ArchivedUsers     int64 `json:"archived_users"`
	LDAPUsers         int64 `json:"ldap_users"`
	ActiveSessions    int64 `json:"active_sessions"`
	ActiveCerts       int64 `json:"active_certs"`
	PQCCerts          int64 `json:"pqc_certs"`
	AuthAccept24h     int64 `json:"auth_accept_24h"`
	AuthReject24h     int64 `json:"auth_reject_24h"`
	TotalInputOctets  int64 `json:"total_input_octets"`
	TotalOutputOctets int64 `json:"total_output_octets"`
}

type SessionFilter struct {
	Status        string
	Username      string
	AcctSessionID string
	FramedIP      string
	ClientID      string
	NASIP         string
	Limit         int
}

// Store defines the persistence contract implemented by PostgreSQL (production) and MemoryStore (tests).
type Store interface {
	Close() error
	Migrate(ctx context.Context) error

	// Admin users & audit logs
	HasAdminUser(ctx context.Context) (bool, error)
	GetAdminByID(ctx context.Context, id int64) (*AdminUser, error)
	GetAdminByUsername(ctx context.Context, username string) (*AdminUser, error)
	ListAdmins(ctx context.Context, search string) ([]AdminUser, error)
	CreateAdmin(ctx context.Context, username, passwordHash, role string) (*AdminUser, error)
	BootstrapFirstAdmin(ctx context.Context, username, passwordHash, role, settingKey, settingValue string) (*AdminUser, error)
	DisableAdmin(ctx context.Context, id int64, actorUsername string) (*AdminUser, error)
	EnableAdmin(ctx context.Context, id int64) (*AdminUser, error)
	ResetAdminPassword(ctx context.Context, id int64, passwordHash string) (*AdminUser, error)
	RecordAdminLogin(ctx context.Context, id int64) error
	EnsureAdminUser(ctx context.Context, username, passwordHash string) error
	UpsertAdminUser(ctx context.Context, username, passwordHash string) error
	UpdateAdminPassword(ctx context.Context, username, passwordHash string) error
	InsertAdminAuditLog(ctx context.Context, entry *AdminAuditLog) error
	ListAdminAuditLogs(ctx context.Context, search string, limit int) ([]AdminAuditLog, error)

	// VPN/RADIUS Users (supports active, disabled, archived + reactivation)
	CreateUser(ctx context.Context, u *User) (*User, error)
	UpdateUser(ctx context.Context, u *User) (*User, error)
	SetUserStatus(ctx context.Context, id int64, status string) (*User, error)
	DeleteUser(ctx context.Context, id int64) error
	GetUserByID(ctx context.Context, id int64) (*User, error)
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	ListUsers(ctx context.Context, search, statusFilter string) ([]User, error)

	// NAS Clients (RFC 5176 Disconnect targets)
	CreateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error)
	UpdateNASClient(ctx context.Context, nas *NASClient) (*NASClient, error)
	DeleteNASClient(ctx context.Context, id int64) error
	GetNASClientByID(ctx context.Context, id int64) (*NASClient, error)
	FindNASClientByIP(ctx context.Context, ip string) (*NASClient, error)
	ListNASClients(ctx context.Context) ([]NASClient, error)

	// Sessions (radacct + OpenVPN active state)
	UpsertAuthSession(ctx context.Context, s *Session) (*Session, error)
	StartSession(ctx context.Context, s *Session) (*Session, error)
	UpdateSessionInterim(ctx context.Context, acctSessionID string, framedIP string, sessionTime, inputOctets, outputOctets int64) error
	UpdateSessionOpenVPNCID(ctx context.Context, acctSessionID, cid string) error
	MarkSessionAcctStarted(ctx context.Context, acctSessionID string) error
	SetSessionPendingTerminateCause(ctx context.Context, acctSessionID, cause string) error
	TransitionActiveSessionToStopped(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, fallbackCause string) (bool, *Session, error)
	StopSession(ctx context.Context, acctSessionID string, sessionTime, inputOctets, outputOctets int64, terminateCause string) error
	GetSessionByAcctID(ctx context.Context, acctSessionID string) (*Session, error)
	GetActiveSessionByClientID(ctx context.Context, clientID string) (*Session, error)
	GetLiveSessionByClientID(ctx context.Context, clientID string) (*Session, error)
	FindActiveSessions(ctx context.Context, acctSessionID, username, framedIP string) ([]Session, error)
	CountActiveSessionsByUser(ctx context.Context, username string) (int, error)
	ListSessions(ctx context.Context, filter SessionFilter) ([]Session, error)
	DeleteSessionByAcctID(ctx context.Context, acctSessionID string) error
	DeleteSessionByClientID(ctx context.Context, clientID string) error
	CleanupAbandonedSessions(ctx context.Context, maxAge time.Duration) (int64, error)

	// Auth Challenges (Access-Challenge opaque State for OpenVPN CRV1 code mode)
	CreateAuthChallenge(ctx context.Context, ch *AuthChallenge) error
	ConsumeAuthChallenge(ctx context.Context, stateID, username string) (*AuthChallenge, error)

	// Auth logs (radpostauth)
	InsertAuthLog(ctx context.Context, log *AuthLog) error
	ListAuthLogs(ctx context.Context, username string, limit int) ([]AuthLog, error)

	// PKI / PQC Certificates
	SaveCA(ctx context.Context, ca *PKICA) (*PKICA, error)
	GetActiveCA(ctx context.Context) (*PKICA, error)
	CreateCertificate(ctx context.Context, cert *Certificate) (*Certificate, error)
	GetCertificateByID(ctx context.Context, id int64) (*Certificate, error)
	ListCertificates(ctx context.Context, certType, username string) ([]Certificate, error)
	RevokeCertificate(ctx context.Context, id int64, reason string) error
	ListRevokedCertificates(ctx context.Context) ([]Certificate, error)

	// Settings (ALL application configuration persisted in PostgreSQL)
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error

	// Dashboard Stats
	GetDashboardStats(ctx context.Context) (*DashboardStats, error)
}

// IsPreConnectStatus reports whether status represents an authorized handshake that has not yet completed client-connect.
func IsPreConnectStatus(status string) bool {
	return status == SessionStatusConnecting || status == SessionStatusAuthenticating
}

// pickUnambiguousAdmin selects an administrator from case-insensitive matches.
// Exact case-sensitive match always wins (preserving legacy "Sam" vs "sam" coexistence).
// A single non-exact match is allowed for convenience on single-admin installs.
// Multiple non-exact matches return ErrNotFound to prevent silent collisions.
func pickUnambiguousAdmin(matches []AdminUser, requested string) (*AdminUser, error) {
	req := strings.TrimSpace(requested)
	if req == "" || len(matches) == 0 {
		return nil, ErrNotFound
	}
	for _, a := range matches {
		if a.Username == req {
			cp := cloneAdmin(a)
			return &cp, nil
		}
	}
	if len(matches) == 1 {
		cp := cloneAdmin(matches[0])
		return &cp, nil
	}
	return nil, ErrNotFound
}

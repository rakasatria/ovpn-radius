package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/viper"

	secretbox "gss.co.id/ovpn-radius/internal/crypto"
)

const (
	DefaultEnvFilePath = "/etc/openvpn/plugin/env"
	SettingKeyRuntime  = "runtime_config"
	SettingKeySetupDone = "setup_completed"
)

// Bootstrap holds the ONLY 2 environment variables required by ovpn-radius:
// 1) DATABASE_URL — PostgreSQL connection string
// 2) MASTER_KEY   — Master key for AES-256-GCM encryption of all secrets in PostgreSQL & session signing
type Bootstrap struct {
	DatabaseURL string
	MasterKey   string
}

// LoadBootstrap uses Viper to read ONLY DATABASE_URL and MASTER_KEY from environment variables
// (with optional fallback to an explicit --env-file or /etc/openvpn/plugin/env for OpenVPN hooks).
func LoadBootstrap(envFilePath string) (*Bootstrap, error) {
	v := viper.New()
	v.SetConfigType("env")
	_ = v.BindEnv("DATABASE_URL")
	_ = v.BindEnv("MASTER_KEY")
	v.AutomaticEnv()

	candidates := []string{}
	if strings.TrimSpace(envFilePath) != "" {
		candidates = append(candidates, envFilePath)
	} else {
		// Production default: never trust an unrequested relative .env in CWD
		candidates = append(candidates, DefaultEnvFilePath)
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil {
			if info.Mode().Perm()&0007 != 0 {
				return nil, fmt.Errorf("env file %s is world-accessible (mode %o); set chmod 600 or 640", p, info.Mode().Perm())
			}
			v.SetConfigFile(p)
			if err := v.ReadInConfig(); err == nil {
				break
			}
		}
	}

	b := &Bootstrap{
		DatabaseURL: strings.TrimSpace(v.GetString("DATABASE_URL")),
		MasterKey:   strings.TrimSpace(v.GetString("MASTER_KEY")),
	}
	if b.DatabaseURL == "" {
		return nil, errors.New("DATABASE_URL environment variable is required")
	}
	if b.MasterKey == "" {
		return nil, errors.New("MASTER_KEY environment variable is required")
	}
	return b, nil
}

// Config holds ALL runtime configuration stored in PostgreSQL (app_settings) with secrets encrypted via MASTER_KEY.
type Config struct {
	SetupCompleted    bool             `json:"SetupCompleted"`
	LogFile           string           `json:"LogFile"`
	LogLevel          string           `json:"LogLevel"`
	AuthPolicy        string           `json:"AuthPolicy"`        // "radius_only", "local_only", "ldap_only", or "chain"
	AuthOrder         []string         `json:"AuthOrder"`         // Ordered backends when AuthPolicy == "chain": e.g. ["radius", "ldap", "local"]
	RequirePortalUser bool             `json:"RequirePortalUser"` // If true, user must exist and have status='active' in Portal
	Database          DatabaseConfig   `json:"-"`                 // Populated only from DATABASE_URL env var
	ServerInfo        ServerInfoConfig `json:"ServerInfo"`
	Radius            RadiusConfig     `json:"Radius"`
	OpenVPN           OpenVPNConfig    `json:"OpenVPN"`
	PKI               PKIConfig        `json:"PKI"`
	LDAP              LDAPConfig       `json:"LDAP"`
	Portal            PortalConfig     `json:"Portal"`
}

// DatabaseConfig holds the PostgreSQL DSN (from DATABASE_URL) and pool tuning.
type DatabaseConfig struct {
	DSN             string `json:"-"`
	MaxOpenConns    int    `json:"-"`
	MaxIdleConns    int    `json:"-"`
	ConnMaxLifetime int    `json:"-"`
}

func (d DatabaseConfig) ConnectionString() string {
	return d.DSN
}

// ServerInfoConfig identifies this OpenVPN Community Edition NAS to external RADIUS servers.
type ServerInfoConfig struct {
	Identifier  string `json:"Identifier"`
	IpAddress   string `json:"IpAddress"`
	PortType    string `json:"PortType"`
	ServiceType string `json:"ServiceType"`
}

// RadiusConfig holds RADIUS client settings (Auth & Acct to external RADIUS server) and RFC 5176 DAS listener settings.
type RadiusConfig struct {
	Enabled                     bool            `json:"Enabled"`
	AuthenticationOnly          bool            `json:"AuthenticationOnly"`
	MFAMode                     string          `json:"MFAMode"`                     // "phone_wait" (default: push Approve/Deny, no OTP/OK prompt) or "code" (Access-Challenge + CRV1)
	AuthTimeoutSeconds          int             `json:"AuthTimeoutSeconds"`          // Bounded decision timeout for Access-Request (default 65s for 60s phone_wait)
	AuthRetries                 int             `json:"AuthRetries"`                 // Default 1 for phone_wait to prevent repeated push prompts
	TimeoutSeconds              int             `json:"TimeoutSeconds"`              // Accounting / Disconnect timeout (default 5s)
	Retries                     int             `json:"Retries"`                     // Accounting retries (default 3)
	RequireMessageAuthenticator bool            `json:"RequireMessageAuthenticator"` // Strictly verify RFC 3579 Message-Authenticator on Auth responses (default true)
	Authentication              RadiusEndpoint  `json:"Authentication"`
	Accounting                  RadiusEndpoint  `json:"Accounting"`
	Disconnect                  RadiusDASConfig `json:"Disconnect"` // RFC 5176 Dynamic Authorization Server (NAS listener)
}

// RadiusEndpoint points to an external RADIUS server (FreeRADIUS, NPS, ISE, etc.).
type RadiusEndpoint struct {
	Server string `json:"Server"`
	Secret string `json:"Secret"`
}

// RadiusDASConfig configures the RFC 5176 Dynamic Authorization Server (Disconnect-Message / CoA listener on UDP 3799).
type RadiusDASConfig struct {
	Enabled                     bool     `json:"Enabled"`
	ListenAddr                  string   `json:"ListenAddr"`                  // e.g. ":3799"
	Secret                      string   `json:"Secret"`                      // shared secret with RADIUS server / Portal
	AllowedClients              []string `json:"AllowedClients"`              // REQUIRED explicit IP/CIDR allowlist (fail-closed when empty)
	ReplayWindowSeconds         int      `json:"ReplayWindowSeconds"`         // Event-Timestamp freshness & replay window (default 300s)
	RequireMessageAuthenticator bool     `json:"RequireMessageAuthenticator"` // Require valid Message-Authenticator on incoming RFC 5176 requests
}

// OpenVPNConfig configures OpenVPN Community Edition integration (Management Interface & PQC profile defaults).
type OpenVPNConfig struct {
	ManagementNetwork  string `json:"ManagementNetwork"`  // "tcp" or "unix"
	ManagementAddress  string `json:"ManagementAddress"`  // e.g. "127.0.0.1:7505" or "/run/openvpn/server.sock"
	ManagementPassword string `json:"ManagementPassword"` // optional management password
	InterimSyncSeconds int    `json:"InterimSyncSeconds"` // periodic status sync & RADIUS Interim-Update interval (default 60)
	SubnetMask         string `json:"SubnetMask"`         // netmask used for ifconfig-push (default "255.255.255.0")
	RemoteHost         string `json:"RemoteHost"`         // public VPN hostname/IP for generated .ovpn client profiles
	RemotePort         int    `json:"RemotePort"`         // default 1194
	Proto              string `json:"Proto"`              // default "udp"
	TLSGroups          string `json:"TLSGroups"`          // PQC hybrid TLS 1.3 groups, e.g. "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1"
	DataCiphers        string `json:"DataCiphers"`        // e.g. "AES-256-GCM:CHACHA20-POLY1305"
}

// PKIConfig configures Post-Quantum Cryptography (PQC) Certificate Authority and OpenVPN certificates.
type PKIConfig struct {
	OpenSSLPath      string `json:"OpenSSLPath"`      // path to OpenSSL 3.5+ binary (default "openssl")
	DefaultAlgorithm string `json:"DefaultAlgorithm"` // "ML-DSA-65", "ML-DSA-87", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ED25519", "ECDSA-P384"
	CAValidityDays   int    `json:"CAValidityDays"`   // default 3650
	CertValidityDays int    `json:"CertValidityDays"` // default 825
	ExportDir        string `json:"ExportDir"`        // directory to export ca.crt, server.crt, crl.pem for OpenVPN
	Organization     string `json:"Organization"`     // default "OpenVPN PQC PKI"
}

// LDAPConfig configures LDAP / Active Directory / OpenLDAP client authentication and directory lookup.
type LDAPConfig struct {
	Enabled            bool   `json:"Enabled"`
	DirectoryType      string `json:"DirectoryType"`      // "openldap", "ad", "generic"
	URL                string `json:"URL"`                // e.g. "ldap://127.0.0.1:389" or "ldaps://ad.example.com:636"
	StartTLS           bool   `json:"StartTLS"`
	InsecureSkipVerify bool   `json:"InsecureSkipVerify"`
	Domain             string `json:"Domain"`             // Optional AD domain (e.g. "corp.example.com") for UPN direct bind
	BindDN             string `json:"BindDN"`             // Service account DN
	BindPassword       string `json:"BindPassword"`
	BaseDN             string `json:"BaseDN"`             // Search base DN
	UserFilter         string `json:"UserFilter"`         // OpenLDAP: "(&(objectClass=inetOrgPerson)(uid=%s))" | AD: "(&(objectClass=user)(sAMAccountName=%s))"
	UserDNTemplate     string `json:"UserDNTemplate"`     // Optional direct bind template if BindDN is empty
	GroupDN            string `json:"GroupDN"`            // Optional required group DN for VPN authorization
	GroupFilter        string `json:"GroupFilter"`        // Optional group filter
	NestedGroups       bool   `json:"NestedGroups"`       // Active Directory LDAP_MATCHING_RULE_IN_CHAIN
	AttrUsername       string `json:"AttrUsername"`       // OpenLDAP: "uid", AD: "sAMAccountName"
	AttrFullName       string `json:"AttrFullName"`       // default "cn" (or "displayName" for AD)
	AttrEmail          string `json:"AttrEmail"`          // default "mail"
	AutoProvision      bool   `json:"AutoProvision"`      // Auto-create/sync user row in PostgreSQL upon successful LDAP/AD auth
	TimeoutSeconds     int    `json:"TimeoutSeconds"`
}

// PortalConfig configures the Admin Web Portal.
type PortalConfig struct {
	Enabled    bool   `json:"Enabled"`
	ListenAddr string `json:"ListenAddr"` // default ":8080"
	BaseURL    string `json:"BaseURL"`
}

// SettingsStore is the minimal interface needed to load/save Config in PostgreSQL app_settings.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// DefaultConfig returns a Config populated with safe defaults.
func DefaultConfig() *Config {
	return &Config{
		SetupCompleted: false,
		LogFile:        "",
		LogLevel:       "info",
		AuthPolicy:     "radius_only",
		AuthOrder:      []string{"radius"},
		Database: DatabaseConfig{
			MaxOpenConns:    25,
			MaxIdleConns:    5,
			ConnMaxLifetime: 3600,
		},
		ServerInfo: ServerInfoConfig{
			Identifier:  "OpenVPN-CE-01",
			IpAddress:   "127.0.0.1",
			PortType:    "5",
			ServiceType: "2",
		},
		Radius: RadiusConfig{
			Enabled:                     true,
			AuthenticationOnly:          false,
			MFAMode:                     "phone_wait",
			AuthTimeoutSeconds:          65,
			AuthRetries:                 1,
			TimeoutSeconds:              5,
			Retries:                     3,
			RequireMessageAuthenticator: true,
			Authentication: RadiusEndpoint{
				Server: "127.0.0.1:1812",
				Secret: "",
			},
			Accounting: RadiusEndpoint{
				Server: "127.0.0.1:1813",
				Secret: "",
			},
			Disconnect: RadiusDASConfig{
				Enabled:                     true,
				ListenAddr:                  ":3799",
				Secret:                      "",
				AllowedClients:              []string{"127.0.0.1"},
				ReplayWindowSeconds:         300,
				RequireMessageAuthenticator: true,
			},
		},
		OpenVPN: OpenVPNConfig{
			ManagementNetwork:  "tcp",
			ManagementAddress:  "127.0.0.1:7505",
			InterimSyncSeconds: 60,
			SubnetMask:         "255.255.255.0",
			RemoteHost:         "vpn.example.com",
			RemotePort:         1194,
			Proto:              "udp",
			TLSGroups:          "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1",
			DataCiphers:        "AES-256-GCM:CHACHA20-POLY1305",
		},
		PKI: PKIConfig{
			OpenSSLPath:      "openssl",
			DefaultAlgorithm: "ML-DSA-65",
			CAValidityDays:   3650,
			CertValidityDays: 825,
			ExportDir:        "/etc/openvpn/pki",
			Organization:     "OpenVPN PQC PKI",
		},
		LDAP: LDAPConfig{
			Enabled:        false,
			DirectoryType:  "openldap",
			URL:            "ldap://127.0.0.1:389",
			BaseDN:         "ou=users,dc=example,dc=com",
			UserFilter:     "(&(objectClass=inetOrgPerson)(uid=%s))",
			AttrUsername:   "uid",
			AttrFullName:   "cn",
			AttrEmail:      "mail",
			AutoProvision:  true,
			TimeoutSeconds: 5,
		},
		Portal: PortalConfig{
			Enabled:    true,
			ListenAddr: ":8080",
		},
	}
}

// LoadFromStore loads the runtime Config from PostgreSQL app_settings and decrypts all secrets with box (MASTER_KEY).
func LoadFromStore(ctx context.Context, st SettingsStore, box *secretbox.Box, dbURL string) (*Config, error) {
	cfg := DefaultConfig()
	cfg.Database.DSN = dbURL

	if st != nil {
		if raw, err := st.GetSetting(ctx, SettingKeyRuntime); err == nil && strings.TrimSpace(raw) != "" {
			if err := json.Unmarshal([]byte(raw), cfg); err != nil {
				return nil, fmt.Errorf("unmarshal runtime_config from database: %w", err)
			}
			if box != nil {
				if err := decryptConfigSecrets(cfg, box); err != nil {
					return nil, err
				}
			}
		}
	}

	cfg.Database.DSN = dbURL
	ApplyDefaults(cfg)
	return cfg, nil
}

// Clone returns a deep copy of Config (preventing shared slice mutation across goroutines).
func (c *Config) Clone() *Config {
	cp := *c
	if c.AuthOrder != nil {
		cp.AuthOrder = append([]string(nil), c.AuthOrder...)
	}
	if c.Radius.Disconnect.AllowedClients != nil {
		cp.Radius.Disconnect.AllowedClients = append([]string(nil), c.Radius.Disconnect.AllowedClients...)
	}
	return &cp
}

// MarshalEncryptedConfig clones cfg, applies defaults, encrypts all secrets with MASTER_KEY AAD, and returns JSON.
func MarshalEncryptedConfig(box *secretbox.Box, cfg *Config) (string, error) {
	cp := cfg.Clone()
	ApplyDefaults(cp)
	if box != nil {
		if err := encryptConfigSecrets(cp, box); err != nil {
			return "", err
		}
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// SaveToStore encrypts all secrets in cfg using box (MASTER_KEY) with context AAD and persists to PostgreSQL app_settings.
func SaveToStore(ctx context.Context, st SettingsStore, box *secretbox.Box, cfg *Config) error {
	if st == nil {
		return errors.New("settings store is nil")
	}
	raw, err := MarshalEncryptedConfig(box, cfg)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, SettingKeyRuntime, raw)
}

func encryptConfigSecrets(cfg *Config, box *secretbox.Box) error {
	var err error
	if cfg.Radius.Authentication.Secret, err = box.EncryptWithAAD(cfg.Radius.Authentication.Secret, "runtime_config:radius_auth_secret"); err != nil {
		return err
	}
	if cfg.Radius.Accounting.Secret, err = box.EncryptWithAAD(cfg.Radius.Accounting.Secret, "runtime_config:radius_acct_secret"); err != nil {
		return err
	}
	if cfg.Radius.Disconnect.Secret, err = box.EncryptWithAAD(cfg.Radius.Disconnect.Secret, "runtime_config:radius_das_secret"); err != nil {
		return err
	}
	if cfg.OpenVPN.ManagementPassword, err = box.EncryptWithAAD(cfg.OpenVPN.ManagementPassword, "runtime_config:openvpn_mgmt_password"); err != nil {
		return err
	}
	if cfg.LDAP.BindPassword, err = box.EncryptWithAAD(cfg.LDAP.BindPassword, "runtime_config:ldap_bind_password"); err != nil {
		return err
	}
	return nil
}

func decryptConfigSecrets(cfg *Config, box *secretbox.Box) error {
	var err error
	if cfg.Radius.Authentication.Secret, err = box.DecryptWithAAD(cfg.Radius.Authentication.Secret, "runtime_config:radius_auth_secret"); err != nil {
		return err
	}
	if cfg.Radius.Accounting.Secret, err = box.DecryptWithAAD(cfg.Radius.Accounting.Secret, "runtime_config:radius_acct_secret"); err != nil {
		return err
	}
	if cfg.Radius.Disconnect.Secret, err = box.DecryptWithAAD(cfg.Radius.Disconnect.Secret, "runtime_config:radius_das_secret"); err != nil {
		return err
	}
	if cfg.OpenVPN.ManagementPassword, err = box.DecryptWithAAD(cfg.OpenVPN.ManagementPassword, "runtime_config:openvpn_mgmt_password"); err != nil {
		return err
	}
	if cfg.LDAP.BindPassword, err = box.DecryptWithAAD(cfg.LDAP.BindPassword, "runtime_config:ldap_bind_password"); err != nil {
		return err
	}
	return nil
}

// RedactedCopy returns a deep copy of Config with secret fields blanked (safe for UI/API GET responses).
func (c *Config) RedactedCopy() Config {
	cp := c.Clone()
	cp.Radius.Authentication.Secret = ""
	cp.Radius.Accounting.Secret = ""
	cp.Radius.Disconnect.Secret = ""
	cp.OpenVPN.ManagementPassword = ""
	cp.LDAP.BindPassword = ""
	return *cp
}

// NormalizeAuthPolicy normalizes AuthPolicy and enforces its effective AuthOrder.
// Supported policies:
//   - "radius_only": strict external RADIUS only (zero LDAP or local DB fallback)
//   - "local_only":  strict PostgreSQL local user database only (zero RADIUS or LDAP calls)
//   - "ldap_only":   strict LDAP/AD/OpenLDAP directory bind only (zero RADIUS or local fallback)
//   - "chain":       ordered multi-backend evaluation using order (default: radius, ldap, local)
func NormalizeAuthPolicy(policy string, order []string) (string, []string) {
	p := strings.ToLower(strings.TrimSpace(policy))
	switch p {
	case "radius_only":
		return "radius_only", []string{"radius"}
	case "local_only":
		return "local_only", []string{"local"}
	case "ldap_only":
		return "ldap_only", []string{"ldap"}
	case "chain":
		var clean []string
		for _, item := range order {
			tok := strings.ToLower(strings.TrimSpace(item))
			switch tok {
			case "radius", "ldap", "local":
				clean = append(clean, tok)
			case "openldap", "ad":
				clean = append(clean, "ldap")
			}
		}
		if len(clean) == 0 {
			clean = []string{"radius", "ldap", "local"}
		}
		return "chain", clean
	default:
		if len(order) == 1 {
			switch strings.ToLower(strings.TrimSpace(order[0])) {
			case "local":
				return "local_only", []string{"local"}
			case "ldap", "openldap", "ad":
				return "ldap_only", []string{"ldap"}
			case "radius":
				return "radius_only", []string{"radius"}
			}
		}
		if len(order) > 0 {
			return NormalizeAuthPolicy("chain", order)
		}
		return "radius_only", []string{"radius"}
	}
}

// ApplyDefaults fills empty config fields with safe defaults.
func ApplyDefaults(cfg *Config) {
	cfg.AuthPolicy, cfg.AuthOrder = NormalizeAuthPolicy(cfg.AuthPolicy, cfg.AuthOrder)
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.Radius.MFAMode == "" {
		cfg.Radius.MFAMode = "phone_wait"
	}
	if cfg.Radius.AuthTimeoutSeconds <= 0 {
		cfg.Radius.AuthTimeoutSeconds = 65
	}
	if cfg.Radius.AuthRetries <= 0 {
		cfg.Radius.AuthRetries = 1
	}
	if cfg.Radius.TimeoutSeconds <= 0 {
		cfg.Radius.TimeoutSeconds = 5
	}
	if cfg.Radius.Retries <= 0 {
		cfg.Radius.Retries = 3
	}
	if cfg.Radius.Disconnect.ListenAddr == "" {
		cfg.Radius.Disconnect.ListenAddr = "127.0.0.1:3799"
	}
	if cfg.Radius.Disconnect.ReplayWindowSeconds <= 0 {
		cfg.Radius.Disconnect.ReplayWindowSeconds = 300
	}
	if cfg.OpenVPN.ManagementNetwork == "" {
		cfg.OpenVPN.ManagementNetwork = "tcp"
	}
	if cfg.OpenVPN.SubnetMask == "" {
		cfg.OpenVPN.SubnetMask = "255.255.255.0"
	}
	if cfg.OpenVPN.RemotePort <= 0 {
		cfg.OpenVPN.RemotePort = 1194
	}
	if cfg.OpenVPN.Proto == "" {
		cfg.OpenVPN.Proto = "udp"
	}
	if cfg.OpenVPN.TLSGroups == "" {
		cfg.OpenVPN.TLSGroups = "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1"
	}
	if cfg.OpenVPN.DataCiphers == "" {
		cfg.OpenVPN.DataCiphers = "AES-256-GCM:CHACHA20-POLY1305"
	}
	if cfg.PKI.OpenSSLPath == "" {
		cfg.PKI.OpenSSLPath = "openssl"
	}
	if cfg.PKI.DefaultAlgorithm == "" {
		cfg.PKI.DefaultAlgorithm = "ML-DSA-65"
	}
	if cfg.PKI.CAValidityDays <= 0 {
		cfg.PKI.CAValidityDays = 3650
	}
	if cfg.PKI.CertValidityDays <= 0 {
		cfg.PKI.CertValidityDays = 825
	}
	if cfg.PKI.Organization == "" {
		cfg.PKI.Organization = "OpenVPN PQC PKI"
	}
	if cfg.LDAP.DirectoryType == "" {
		cfg.LDAP.DirectoryType = "openldap"
	}
	if cfg.LDAP.AttrUsername == "" {
		if strings.EqualFold(cfg.LDAP.DirectoryType, "ad") {
			cfg.LDAP.AttrUsername = "sAMAccountName"
		} else {
			cfg.LDAP.AttrUsername = "uid"
		}
	}
	if cfg.LDAP.AttrFullName == "" {
		if strings.EqualFold(cfg.LDAP.DirectoryType, "ad") {
			cfg.LDAP.AttrFullName = "displayName"
		} else {
			cfg.LDAP.AttrFullName = "cn"
		}
	}
	if cfg.LDAP.AttrEmail == "" {
		cfg.LDAP.AttrEmail = "mail"
	}
	if cfg.LDAP.TimeoutSeconds <= 0 {
		cfg.LDAP.TimeoutSeconds = 5
	}
	if cfg.Portal.ListenAddr == "" {
		cfg.Portal.ListenAddr = ":8080"
	}
}

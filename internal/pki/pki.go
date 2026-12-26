package pki

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/store"
)

var (
	reHostname    = regexp.MustCompile(`^[a-zA-Z0-9*]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	reSafeTokens  = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
	reSafeFilename = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

// SupportedAlgorithms lists the supported Post-Quantum and classical signature algorithms.
var SupportedAlgorithms = []AlgorithmInfo{
	{Name: "ML-DSA-65", Label: "ML-DSA-65 (NIST FIPS 204 PQC - Level 3, Recommended)", PQC: true, OpenSSLKeyAlg: "ML-DSA-65"},
	{Name: "ML-DSA-87", Label: "ML-DSA-87 (NIST FIPS 204 PQC - Level 5, Maximum)", PQC: true, OpenSSLKeyAlg: "ML-DSA-87"},
	{Name: "ML-DSA-44", Label: "ML-DSA-44 (NIST FIPS 204 PQC - Level 2, Compact)", PQC: true, OpenSSLKeyAlg: "ML-DSA-44"},
	{Name: "SLH-DSA-SHA2-128s", Label: "SLH-DSA-SHA2-128s (NIST FIPS 205 Hash-Based PQC)", PQC: true, OpenSSLKeyAlg: "SLH-DSA-SHA2-128s"},
	{Name: "SLH-DSA-SHAKE-256f", Label: "SLH-DSA-SHAKE-256f (NIST FIPS 205 Hash-Based PQC)", PQC: true, OpenSSLKeyAlg: "SLH-DSA-SHAKE-256f"},
	{Name: "ED25519", Label: "Ed25519 (Classical Fallback for Legacy Clients)", PQC: false, OpenSSLKeyAlg: "ED25519"},
	{Name: "ECDSA-P384", Label: "ECDSA P-384 (Classical Fallback for Legacy Clients)", PQC: false, OpenSSLKeyAlg: "EC"},
}

type AlgorithmInfo struct {
	Name          string `json:"name"`
	Label         string `json:"label"`
	PQC           bool   `json:"pqc"`
	OpenSSLKeyAlg string `json:"-"`
}

type Capabilities struct {
	OpenSSLPath    string          `json:"openssl_path"`
	OpenSSLVersion string          `json:"openssl_version"`
	PQCSupported   bool            `json:"pqc_supported"`
	MLDSASupported bool            `json:"ml_dsa_supported"`
	SLHDSASupported bool           `json:"slh_dsa_supported"`
	MLKEMSupported bool            `json:"ml_kem_supported"`
	Algorithms     []AlgorithmInfo `json:"algorithms"`
}

// Manager manages Post-Quantum Cryptography (PQC) CA, Server/Client certificates, CRL, and OpenVPN .ovpn profiles.
type Manager struct {
	cfg     config.PKIConfig
	ovpnCfg config.OpenVPNConfig
	store   store.Store
}

func NewManager(pkiCfg config.PKIConfig, ovpnCfg config.OpenVPNConfig, st store.Store) *Manager {
	if pkiCfg.OpenSSLPath == "" {
		pkiCfg.OpenSSLPath = "openssl"
	}
	if pkiCfg.DefaultAlgorithm == "" {
		pkiCfg.DefaultAlgorithm = "ML-DSA-65"
	}
	if pkiCfg.CAValidityDays <= 0 {
		pkiCfg.CAValidityDays = 3650
	}
	if pkiCfg.CertValidityDays <= 0 {
		pkiCfg.CertValidityDays = 825
	}
	if pkiCfg.Organization == "" {
		pkiCfg.Organization = "OpenVPN PQC PKI"
	}
	return &Manager{cfg: pkiCfg, ovpnCfg: ovpnCfg, store: st}
}

func (m *Manager) runOpenSSL(ctx context.Context, args ...string) (string, error) {
	// Always execute the system "openssl" binary (never an untrusted DB-supplied path)
	// with a minimal sanitized environment so MASTER_KEY and DATABASE_URL can NEVER be leaked via OpenSSL $ENV:: expansion.
	cmd := exec.CommandContext(ctx, "openssl", args...)
	cmd.Env = []string{
		"PATH=/opt/homebrew/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/nonexistent",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("openssl %s failed: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// DetectCapabilities inspects the installed OpenSSL binary for NIST FIPS 203/204/205 PQC support.
func (m *Manager) DetectCapabilities(ctx context.Context) Capabilities {
	caps := Capabilities{
		OpenSSLPath: m.cfg.OpenSSLPath,
		Algorithms:  SupportedAlgorithms,
	}
	if ver, err := m.runOpenSSL(ctx, "version"); err == nil {
		caps.OpenSSLVersion = strings.TrimSpace(ver)
	}
	if sigs, err := m.runOpenSSL(ctx, "list", "-signature-algorithms"); err == nil {
		upper := strings.ToUpper(sigs)
		caps.MLDSASupported = strings.Contains(upper, "ML-DSA-65") || strings.Contains(upper, "MLDSA65")
		caps.SLHDSASupported = strings.Contains(upper, "SLH-DSA")
	}
	if kems, err := m.runOpenSSL(ctx, "list", "-kem-algorithms"); err == nil {
		upper := strings.ToUpper(kems)
		caps.MLKEMSupported = strings.Contains(upper, "ML-KEM-768") || strings.Contains(upper, "MLKEM768")
	}
	caps.PQCSupported = caps.MLDSASupported || caps.SLHDSASupported
	return caps
}

func resolveAlgorithm(alg string) (AlgorithmInfo, error) {
	if strings.TrimSpace(alg) == "" {
		alg = "ML-DSA-65"
	}
	for _, info := range SupportedAlgorithms {
		if strings.EqualFold(info.Name, strings.TrimSpace(alg)) {
			return info, nil
		}
	}
	return AlgorithmInfo{}, fmt.Errorf("unsupported certificate algorithm %q", alg)
}

func (m *Manager) genKey(ctx context.Context, alg AlgorithmInfo, outPath string) error {
	var args []string
	if alg.Name == "ECDSA-P384" {
		args = []string{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", outPath}
	} else {
		args = []string{"genpkey", "-algorithm", alg.OpenSSLKeyAlg, "-out", outPath}
	}
	_, err := m.runOpenSSL(ctx, args...)
	return err
}

func generateRandomSerialHex() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[0] &= 0x7f // ensure positive ASN.1 INTEGER
	if b[0] == 0 {
		b[0] = 0x01
	}
	return strings.ToUpper(hex.EncodeToString(b[:])), nil
}

// GenerateTLSCryptKey generates a 2048-bit OpenVPN static key (quantum-resistant symmetric key for tls-crypt).
func GenerateTLSCryptKey() (string, error) {
	var raw [256]byte // 2048 bits
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("#\n# 2048 bit OpenVPN static key (tls-crypt)\n#\n")
	sb.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	hexStr := hex.EncodeToString(raw[:])
	for i := 0; i < len(hexStr); i += 32 {
		end := i + 32
		if end > len(hexStr) {
			end = len(hexStr)
		}
		sb.WriteString(hexStr[i:end])
		sb.WriteByte('\n')
	}
	sb.WriteString("-----END OpenVPN Static key V1-----\n")
	return sb.String(), nil
}

func certFingerprintSHA256(certPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return "", errors.New("invalid PEM certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}

func validateDNValue(field, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(s) > 64 {
		return "", fmt.Errorf("%s exceeds 64 characters", field)
	}
	if strings.ContainsAny(s, "\r\n\t\x00$#\\/,\"'") {
		return "", fmt.Errorf("%s contains forbidden characters", field)
	}
	return s, nil
}

func sanitizeDNValue(s string) string {
	r := strings.NewReplacer("/", "_", "\n", "", "\r", "", "\t", "", "$", "", "#", "", "\\", "", ",", "")
	return strings.TrimSpace(r.Replace(s))
}

func validateSAN(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\r\n\t\x00$,#\\\"' ") {
		return "", fmt.Errorf("invalid SAN %q", raw)
	}
	if strings.HasPrefix(s, "IP:") {
		ipStr := strings.TrimPrefix(s, "IP:")
		if net.ParseIP(ipStr) == nil {
			return "", fmt.Errorf("invalid IP SAN %q", raw)
		}
		return "IP:" + ipStr, nil
	}
	if strings.HasPrefix(s, "DNS:") {
		dnsStr := strings.TrimPrefix(s, "DNS:")
		if !reHostname.MatchString(dnsStr) {
			return "", fmt.Errorf("invalid DNS SAN %q", raw)
		}
		return "DNS:" + dnsStr, nil
	}
	if net.ParseIP(s) != nil {
		return "IP:" + s, nil
	}
	if reHostname.MatchString(s) {
		return "DNS:" + s, nil
	}
	return "", fmt.Errorf("invalid SAN %q (must be valid IP or RFC 1123 hostname)", raw)
}

// InitCA creates a new PQC (default ML-DSA-65) Root CA and tls-crypt static key and persists it in PostgreSQL.
func (m *Manager) InitCA(ctx context.Context, commonName, algorithm string, validityDays int) (*store.PKICA, error) {
	if strings.TrimSpace(commonName) == "" {
		commonName = "OpenVPN PQC Root CA"
	}
	if algorithm == "" {
		algorithm = m.cfg.DefaultAlgorithm
	}
	algInfo, err := resolveAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	if validityDays <= 0 {
		validityDays = m.cfg.CAValidityDays
	}

	tmpDir, err := os.MkdirTemp("", "ovpn-pqc-ca-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	keyPath := filepath.Join(tmpDir, "ca.key")
	certPath := filepath.Join(tmpDir, "ca.crt")
	extPath := filepath.Join(tmpDir, "ca.cnf")

	if err := m.genKey(ctx, algInfo, keyPath); err != nil {
		return nil, fmt.Errorf("generate CA key (%s): %w", algInfo.Name, err)
	}

	serialHex, err := generateRandomSerialHex()
	if err != nil {
		return nil, err
	}

	cleanCN, err := validateDNValue("common_name", commonName)
	if err != nil {
		return nil, err
	}
	cleanOrg, err := validateDNValue("organization", m.cfg.Organization)
	if err != nil {
		return nil, err
	}
	commonName = cleanCN
	subj := fmt.Sprintf("/O=%s/CN=%s", cleanOrg, cleanCN)
	caCfg := `[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
O = ` + sanitizeDNValue(m.cfg.Organization) + `
CN = ` + sanitizeDNValue(commonName) + `

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
`
	if err := os.WriteFile(extPath, []byte(caCfg), 0600); err != nil {
		return nil, err
	}

	_, err = m.runOpenSSL(ctx,
		"req", "-new", "-x509",
		"-key", keyPath,
		"-out", certPath,
		"-days", fmt.Sprintf("%d", validityDays),
		"-set_serial", "0x"+serialHex,
		"-config", extPath,
	)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	tlsCrypt, err := GenerateTLSCryptKey()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	ca := &store.PKICA{
		Name:        commonName,
		Algorithm:   algInfo.Name,
		Subject:     subj,
		Serial:      serialHex,
		CertPEM:     string(certBytes),
		KeyPEM:      string(keyBytes),
		TLSCryptKey: tlsCrypt,
		ValidFrom:   now,
		ValidTo:     now.Add(time.Duration(validityDays) * 24 * time.Hour),
	}
	saved, err := m.store.SaveCA(ctx, ca)
	if err != nil {
		return nil, err
	}
	return saved, nil
}

// IssueCertificate issues a PQC Server or Client certificate signed by the active Root CA.
func (m *Manager) IssueCertificate(ctx context.Context, certType, commonName, username string, userID *int64, algorithm string, sans []string, validityDays int) (*store.Certificate, error) {
	ca, err := m.store.GetActiveCA(ctx)
	if err != nil {
		return nil, fmt.Errorf("no active CA found (initialize CA first): %w", err)
	}
	if certType != store.CertTypeServer && certType != store.CertTypeClient {
		return nil, fmt.Errorf("invalid cert_type %q (must be 'server' or 'client')", certType)
	}
	if strings.TrimSpace(commonName) == "" {
		return nil, errors.New("common_name is required")
	}
	if algorithm == "" {
		algorithm = ca.Algorithm
	}
	algInfo, err := resolveAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}
	if validityDays <= 0 {
		validityDays = m.cfg.CertValidityDays
	}

	tmpDir, err := os.MkdirTemp("", "ovpn-pqc-cert-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	caCertPath := filepath.Join(tmpDir, "ca.crt")
	caKeyPath := filepath.Join(tmpDir, "ca.key")
	keyPath := filepath.Join(tmpDir, "leaf.key")
	csrPath := filepath.Join(tmpDir, "leaf.csr")
	certPath := filepath.Join(tmpDir, "leaf.crt")
	extPath := filepath.Join(tmpDir, "ext.cnf")

	if err := os.WriteFile(caCertPath, []byte(ca.CertPEM), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(caKeyPath, []byte(ca.KeyPEM), 0600); err != nil {
		return nil, err
	}
	if err := m.genKey(ctx, algInfo, keyPath); err != nil {
		return nil, fmt.Errorf("generate %s key (%s): %w", certType, algInfo.Name, err)
	}

	cleanCN, err := validateDNValue("common_name", commonName)
	if err != nil {
		return nil, err
	}
	cleanOrg, err := validateDNValue("organization", m.cfg.Organization)
	if err != nil {
		return nil, err
	}
	commonName = cleanCN
	subj := fmt.Sprintf("/O=%s/CN=%s", cleanOrg, cleanCN)
	if _, err := m.runOpenSSL(ctx, "req", "-new", "-key", keyPath, "-subj", subj, "-out", csrPath); err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}

	var extBuf strings.Builder
	extBuf.WriteString("basicConstraints = critical, CA:FALSE\n")
	extBuf.WriteString("subjectKeyIdentifier = hash\n")
	extBuf.WriteString("authorityKeyIdentifier = keyid,issuer\n")
	if certType == store.CertTypeServer {
		extBuf.WriteString("keyUsage = critical, digitalSignature\n")
		extBuf.WriteString("extendedKeyUsage = serverAuth\n")
		var sanEntries []string
		for _, san := range sans {
			if strings.TrimSpace(san) == "" {
				continue
			}
			validated, verr := validateSAN(san)
			if verr != nil {
				return nil, verr
			}
			sanEntries = append(sanEntries, validated)
		}
		if len(sanEntries) == 0 {
			validated, verr := validateSAN(commonName)
			if verr != nil {
				return nil, verr
			}
			sanEntries = append(sanEntries, validated)
		}
		extBuf.WriteString("subjectAltName = " + strings.Join(sanEntries, ", ") + "\n")
	} else {
		extBuf.WriteString("keyUsage = critical, digitalSignature\n")
		extBuf.WriteString("extendedKeyUsage = clientAuth\n")
	}
	if err := os.WriteFile(extPath, []byte(extBuf.String()), 0600); err != nil {
		return nil, err
	}

	serialHex, err := generateRandomSerialHex()
	if err != nil {
		return nil, err
	}

	_, err = m.runOpenSSL(ctx,
		"x509", "-req",
		"-in", csrPath,
		"-CA", caCertPath,
		"-CAkey", caKeyPath,
		"-set_serial", "0x"+serialHex,
		"-out", certPath,
		"-days", fmt.Sprintf("%d", validityDays),
		"-extfile", extPath,
	)
	if err != nil {
		return nil, fmt.Errorf("sign certificate: %w", err)
	}

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	fp, err := certFingerprintSHA256(string(certBytes))
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	rec := &store.Certificate{
		UserID:      userID,
		Username:    username,
		CertType:    certType,
		CommonName:  commonName,
		Algorithm:   algInfo.Name,
		Serial:      serialHex,
		Fingerprint: fp,
		CertPEM:     string(certBytes),
		KeyPEM:      string(keyBytes),
		Status:      store.CertStatusActive,
		ValidFrom:   now,
		ValidTo:     now.Add(time.Duration(validityDays) * 24 * time.Hour),
	}
	return m.store.CreateCertificate(ctx, rec)
}

func isIP(s string) bool {
	if strings.Contains(s, ":") {
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// GenerateCRL generates a PEM-encoded X.509 Certificate Revocation List signed by the active PQC CA.
func (m *Manager) GenerateCRL(ctx context.Context) (string, error) {
	ca, err := m.store.GetActiveCA(ctx)
	if err != nil {
		return "", err
	}
	revoked, err := m.store.ListRevokedCertificates(ctx)
	if err != nil {
		return "", err
	}

	tmpDir, err := os.MkdirTemp("", "ovpn-pqc-crl-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	caCertPath := filepath.Join(tmpDir, "ca.crt")
	caKeyPath := filepath.Join(tmpDir, "ca.key")
	indexPath := filepath.Join(tmpDir, "index.txt")
	crlNumPath := filepath.Join(tmpDir, "crlnumber")
	crlPath := filepath.Join(tmpDir, "crl.pem")
	confPath := filepath.Join(tmpDir, "ca.cnf")

	if err := os.WriteFile(caCertPath, []byte(ca.CertPEM), 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(caKeyPath, []byte(ca.KeyPEM), 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(crlNumPath, []byte("01\n"), 0600); err != nil {
		return "", err
	}

	var idx strings.Builder
	for _, c := range revoked {
		revTime := time.Now().UTC()
		if c.RevokedAt != nil {
			revTime = c.RevokedAt.UTC()
		}
		expTime := c.ValidTo.UTC()
		// OpenSSL index.txt format: status \t expiry(YYMMDDHHMMSSZ) \t revocation(YYMMDDHHMMSSZ) \t serial \t filename \t subject
		idx.WriteString(fmt.Sprintf("R\t%s\t%s\t%s\tunknown\t/CN=%s\n",
			expTime.Format("060102150405Z"),
			revTime.Format("060102150405Z"),
			strings.ToUpper(c.Serial),
			sanitizeDNValue(c.CommonName),
		))
	}
	if err := os.WriteFile(indexPath, []byte(idx.String()), 0600); err != nil {
		return "", err
	}

	caConf := fmt.Sprintf(`[ca]
default_ca = CA_default

[CA_default]
database = %s
crlnumber = %s
certificate = %s
private_key = %s
default_crl_days = 30
default_md = default
`, indexPath, crlNumPath, caCertPath, caKeyPath)
	if err := os.WriteFile(confPath, []byte(caConf), 0600); err != nil {
		return "", err
	}

	if _, err := m.runOpenSSL(ctx, "ca", "-config", confPath, "-gencrl", "-out", crlPath); err != nil {
		return "", fmt.Errorf("generate CRL: %w", err)
	}
	crlBytes, err := os.ReadFile(crlPath)
	if err != nil {
		return "", err
	}
	return string(crlBytes), nil
}

// GenerateOVPNProfile renders an inline OpenVPN Community Edition PQC .ovpn client configuration.
func (m *Manager) GenerateOVPNProfile(ctx context.Context, certID int64, remoteHost string, remotePort int, proto string) (string, string, error) {
	ca, err := m.store.GetActiveCA(ctx)
	if err != nil {
		return "", "", err
	}
	cert, err := m.store.GetCertificateByID(ctx, certID)
	if err != nil {
		return "", "", err
	}
	if cert.CertType != store.CertTypeClient {
		return "", "", errors.New("can only generate .ovpn profile for client certificates")
	}
	if cert.Status != store.CertStatusActive {
		return "", "", errors.New("certificate is revoked")
	}

	if remoteHost == "" {
		remoteHost = m.ovpnCfg.RemoteHost
	}
	if remotePort <= 0 {
		remotePort = m.ovpnCfg.RemotePort
	}
	if proto == "" {
		proto = m.ovpnCfg.Proto
	}
	tlsGroups := m.ovpnCfg.TLSGroups
	if tlsGroups == "" {
		tlsGroups = "X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1"
	}
	dataCiphers := m.ovpnCfg.DataCiphers
	if dataCiphers == "" {
		dataCiphers = "AES-256-GCM:CHACHA20-POLY1305"
	}

	// Strictly validate all interpolated .ovpn fields to prevent client-side OpenVPN directive injection.
	remoteHost = strings.TrimSpace(remoteHost)
	if net.ParseIP(remoteHost) == nil && !reHostname.MatchString(remoteHost) {
		return "", "", fmt.Errorf("invalid OpenVPN remote host %q", remoteHost)
	}
	if remotePort < 1 || remotePort > 65535 {
		return "", "", fmt.Errorf("invalid OpenVPN remote port %d", remotePort)
	}
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp", "udp4", "udp6", "tcp", "tcp-client", "tcp4-client", "tcp6-client":
		proto = strings.ToLower(strings.TrimSpace(proto))
	default:
		return "", "", fmt.Errorf("unsupported OpenVPN proto %q", proto)
	}
	if !reSafeTokens.MatchString(tlsGroups) {
		return "", "", errors.New("invalid TLSGroups characters")
	}
	if !reSafeTokens.MatchString(dataCiphers) {
		return "", "", errors.New("invalid DataCiphers characters")
	}

	safeCN := sanitizeDNValue(cert.CommonName)
	safeAlg := sanitizeDNValue(cert.Algorithm)

	var sb strings.Builder
	sb.WriteString("# OpenVPN 2.x Community Edition Client Profile (Post-Quantum Ready)\n")
	sb.WriteString(fmt.Sprintf("# Common Name: %s | Certificate Algorithm: %s\n", safeCN, safeAlg))
	sb.WriteString(fmt.Sprintf("# TLS 1.3 Hybrid PQC Groups: %s\n", tlsGroups))
	sb.WriteString("client\n")
	sb.WriteString("dev tun\n")
	sb.WriteString(fmt.Sprintf("proto %s\n", proto))
	sb.WriteString(fmt.Sprintf("remote %s %d\n", remoteHost, remotePort))
	sb.WriteString("resolv-retry infinite\n")
	sb.WriteString("nobind\n")
	sb.WriteString("persist-key\n")
	sb.WriteString("persist-tun\n")
	sb.WriteString("remote-cert-tls server\n")
	sb.WriteString("auth-user-pass\n")
	sb.WriteString("hand-window 70\n")
	sb.WriteString("tls-version-min 1.3\n")
	sb.WriteString(fmt.Sprintf("tls-groups %s\n", tlsGroups))
	sb.WriteString(fmt.Sprintf("data-ciphers %s\n", dataCiphers))
	sb.WriteString("auth SHA512\n")
	sb.WriteString("verb 3\n\n")

	sb.WriteString("<ca>\n")
	sb.WriteString(strings.TrimSpace(ca.CertPEM))
	sb.WriteString("\n</ca>\n\n")

	sb.WriteString("<cert>\n")
	sb.WriteString(strings.TrimSpace(cert.CertPEM))
	sb.WriteString("\n</cert>\n\n")

	sb.WriteString("<key>\n")
	sb.WriteString(strings.TrimSpace(cert.KeyPEM))
	sb.WriteString("\n</key>\n")

	if strings.TrimSpace(ca.TLSCryptKey) != "" {
		sb.WriteString("\n<tls-crypt>\n")
		sb.WriteString(strings.TrimSpace(ca.TLSCryptKey))
		sb.WriteString("\n</tls-crypt>\n")
	}

	cleanFile := reSafeFilename.ReplaceAllString(safeCN, "_")
	if cleanFile == "" {
		cleanFile = "client"
	}
	filename := fmt.Sprintf("%s.ovpn", cleanFile)
	return sb.String(), filename, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ovpn-pki-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := os.Chmod(tmpPath, mode); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

// ExportToDir atomically exports ca.crt, tls-crypt.key, crl.pem, and latest server.crt/server.key to OpenVPN's PKI directory.
func (m *Manager) ExportToDir(ctx context.Context, dir string) error {
	if dir == "" {
		dir = m.cfg.ExportDir
	}
	if dir == "" {
		return errors.New("export directory is empty")
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	ca, err := m.store.GetActiveCA(ctx)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, "ca.crt"), []byte(ca.CertPEM), 0644); err != nil {
		return err
	}
	if ca.TLSCryptKey != "" {
		if err := writeFileAtomic(filepath.Join(dir, "tls-crypt.key"), []byte(ca.TLSCryptKey), 0600); err != nil {
			return err
		}
	}
	crlPEM, err := m.GenerateCRL(ctx)
	if err != nil {
		return fmt.Errorf("generate CRL during export: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(dir, "crl.pem"), []byte(crlPEM), 0644); err != nil {
		return err
	}
	serverCerts, err := m.store.ListCertificates(ctx, store.CertTypeServer, "")
	if err != nil {
		return err
	}
	for _, sc := range serverCerts {
		if sc.Status == store.CertStatusActive {
			fullSC, err := m.store.GetCertificateByID(ctx, sc.ID)
			if err != nil {
				return err
			}
			if err := writeFileAtomic(filepath.Join(dir, "server.crt"), []byte(fullSC.CertPEM), 0644); err != nil {
				return err
			}
			if err := writeFileAtomic(filepath.Join(dir, "server.key"), []byte(fullSC.KeyPEM), 0600); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

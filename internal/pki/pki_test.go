package pki

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/store"
)

func TestPQCCALifecycleAndOVPNProfile(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	mgr := NewManager(cfg.PKI, cfg.OpenVPN, st)

	caps := mgr.DetectCapabilities(ctx)
	alg := "ED25519"
	if caps.MLDSASupported {
		alg = "ML-DSA-65"
	}
	t.Logf("Detected OpenSSL: %s (PQC ML-DSA=%v, SLH-DSA=%v, ML-KEM=%v) — testing with %s",
		caps.OpenSSLVersion, caps.MLDSASupported, caps.SLHDSASupported, caps.MLKEMSupported, alg)

	ca, err := mgr.InitCA(ctx, "Test PQC Root CA", alg, 365)
	if err != nil {
		t.Fatalf("InitCA(%s) failed: %v", alg, err)
	}
	if ca.Algorithm != alg || !strings.Contains(ca.CertPEM, "BEGIN CERTIFICATE") || !strings.Contains(ca.TLSCryptKey, "OpenVPN Static key V1") {
		t.Fatalf("unexpected CA output: alg=%s", ca.Algorithm)
	}

	srv, err := mgr.IssueCertificate(ctx, store.CertTypeServer, "vpn.example.com", "", nil, alg, []string{"vpn.example.com", "10.10.10.123"}, 365)
	if err != nil {
		t.Fatalf("IssueCertificate(server) failed: %v", err)
	}
	if srv.Fingerprint == "" || srv.Serial == "" {
		t.Fatalf("expected server cert fingerprint and serial")
	}

	cli, err := mgr.IssueCertificate(ctx, store.CertTypeClient, "alice", "alice", nil, alg, nil, 365)
	if err != nil {
		t.Fatalf("IssueCertificate(client) failed: %v", err)
	}

	profile, filename, err := mgr.GenerateOVPNProfile(ctx, cli.ID, "vpn.example.com", 1194, "udp")
	if err != nil {
		t.Fatalf("GenerateOVPNProfile failed: %v", err)
	}
	if filename != "alice.ovpn" {
		t.Fatalf("unexpected filename %q", filename)
	}
	for _, want := range []string{"tls-version-min 1.3", "X25519MLKEM768", "AES-256-GCM", "<ca>", "<cert>", "<key>", "<tls-crypt>"} {
		if !strings.Contains(profile, want) {
			t.Fatalf("generated .ovpn missing %q", want)
		}
	}

	// Revoke & generate PQC CRL
	if err := st.RevokeCertificate(ctx, cli.ID, "test revocation"); err != nil {
		t.Fatalf("RevokeCertificate failed: %v", err)
	}
	crl, err := mgr.GenerateCRL(ctx)
	if err != nil {
		t.Fatalf("GenerateCRL failed: %v", err)
	}
	if !strings.Contains(crl, "BEGIN X509 CRL") {
		t.Fatalf("expected valid X509 CRL PEM")
	}

	// Export PKI files to OpenVPN directory
	exportDir := filepath.Join(t.TempDir(), "pki")
	if err := mgr.ExportToDir(ctx, exportDir); err != nil {
		t.Fatalf("ExportToDir failed: %v", err)
	}
	for _, fname := range []string{"ca.crt", "server.crt", "server.key", "tls-crypt.key", "crl.pem"} {
		if _, err := os.Stat(filepath.Join(exportDir, fname)); err != nil {
			t.Fatalf("expected exported file %s: %v", fname, err)
		}
	}
}

func TestPKIRejectsOpenSSLConfigAndOVPNDirectiveInjection(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemoryStore()
	cfg := config.DefaultConfig()
	mgr := NewManager(cfg.PKI, cfg.OpenVPN, st)

	if _, err := mgr.InitCA(ctx, "Safe CA", "ED25519", 365); err != nil {
		t.Fatalf("InitCA failed: %v", err)
	}
	// Reject $ENV::MASTER_KEY and newline injection in CN/SAN
	for _, badCN := range []string{"$ENV::MASTER_KEY", "alice\n[evil]", "alice/O=bad"} {
		if _, err := mgr.IssueCertificate(ctx, store.CertTypeClient, badCN, "alice", nil, "ED25519", nil, 365); err == nil {
			t.Fatalf("expected injection CN %q to be rejected", badCN)
		}
	}
	for _, badSAN := range []string{"$ENV::MASTER_KEY", "vpn.example.com\nscript-security 3"} {
		if _, err := mgr.IssueCertificate(ctx, store.CertTypeServer, "vpn.example.com", "", nil, "ED25519", []string{badSAN}, 365); err == nil {
			t.Fatalf("expected injection SAN %q to be rejected", badSAN)
		}
	}

	cli, err := mgr.IssueCertificate(ctx, store.CertTypeClient, "safe-user", "safe-user", nil, "ED25519", nil, 365)
	if err != nil {
		t.Fatalf("safe IssueCertificate failed: %v", err)
	}
	// Reject directive injection in remoteHost or invalid proto
	if _, _, err := mgr.GenerateOVPNProfile(ctx, cli.ID, "vpn.example.com\nscript-security 3\nup /bin/sh", 1194, "udp"); err == nil {
		t.Fatalf("expected remoteHost directive injection to be rejected")
	}
	if _, _, err := mgr.GenerateOVPNProfile(ctx, cli.ID, "vpn.example.com", 1194, "udp\nauth-nocache"); err == nil {
		t.Fatalf("expected invalid proto injection to be rejected")
	}
}

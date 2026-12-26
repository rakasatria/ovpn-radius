package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secretbox "gss.co.id/ovpn-radius/internal/crypto"
)

type memSettings map[string]string

func (m memSettings) GetSetting(_ context.Context, k string) (string, error) { return m[k], nil }
func (m memSettings) SetSetting(_ context.Context, k, v string) error        { m[k] = v; return nil }

func TestLoadBootstrapViperTwoEnvOnly(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "env")
	content := "DATABASE_URL=postgres://u:p@127.0.0.1:5432/db?sslmode=disable\nMASTER_KEY=test-master-key-1234567890\n"
	if err := os.WriteFile(envFile, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DATABASE_URL", "")
	t.Setenv("MASTER_KEY", "")

	boot, err := LoadBootstrap(envFile)
	if err != nil {
		t.Fatalf("LoadBootstrap failed: %v", err)
	}
	if boot.DatabaseURL != "postgres://u:p@127.0.0.1:5432/db?sslmode=disable" {
		t.Fatalf("unexpected DatabaseURL: %q", boot.DatabaseURL)
	}
	if boot.MasterKey != "test-master-key-1234567890" {
		t.Fatalf("unexpected MasterKey: %q", boot.MasterKey)
	}

	// World-readable env file must be rejected
	worldFile := filepath.Join(dir, "env-world")
	_ = os.WriteFile(worldFile, []byte(content), 0644)
	_ = os.Chmod(worldFile, 0644)
	if _, err := LoadBootstrap(worldFile); err == nil {
		t.Fatalf("expected LoadBootstrap to reject world-readable env file")
	}
}

func TestSaveAndLoadEncryptedSecretsInStore(t *testing.T) {
	box, err := secretbox.New("my-strong-master-key-32-bytes!!!")
	if err != nil {
		t.Fatal(err)
	}
	st := memSettings{}

	cfg := DefaultConfig()
	cfg.SetupCompleted = true
	cfg.Radius.Authentication.Secret = "rad-auth-s3cr3t"
	cfg.Radius.Disconnect.Secret = "das-s3cr3t"
	cfg.LDAP.BindPassword = "ldap-bind-pw"
	cfg.OpenVPN.ManagementPassword = "mgmt-pw"

	if err := SaveToStore(context.Background(), st, box, cfg); err != nil {
		t.Fatalf("SaveToStore failed: %v", err)
	}

	raw := st[SettingKeyRuntime]
	for _, secret := range []string{"rad-auth-s3cr3t", "das-s3cr3t", "ldap-bind-pw", "mgmt-pw"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("plaintext secret %q leaked into stored DB JSON!", secret)
		}
	}

	loaded, err := LoadFromStore(context.Background(), st, box, "postgres://test")
	if err != nil {
		t.Fatalf("LoadFromStore failed: %v", err)
	}
	if loaded.Radius.Authentication.Secret != "rad-auth-s3cr3t" ||
		loaded.Radius.Disconnect.Secret != "das-s3cr3t" ||
		loaded.LDAP.BindPassword != "ldap-bind-pw" ||
		loaded.OpenVPN.ManagementPassword != "mgmt-pw" {
		t.Fatalf("decrypted secrets do not match original values")
	}
}

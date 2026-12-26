package preflight

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/store"
)

func TestParseProcLimitsNPROC(t *testing.T) {
	debianDefault := `Limit                     Soft Limit           Hard Limit           Units
Max cpu time              unlimited            unlimited            seconds
Max processes             10                   10                   processes
Max open files            524288               524288               files
`
	soft, hard, unlim, ok := ParseProcLimitsNPROC(debianDefault)
	if !ok || unlim || soft != 10 || hard != 10 {
		t.Fatalf("unexpected parse result: soft=%d hard=%d unlim=%v ok=%v", soft, hard, unlim, ok)
	}
	if soft >= MinRecommendedNPROC {
		t.Fatalf("Debian default LimitNPROC=10 must be flagged below %d", MinRecommendedNPROC)
	}

	sized := "Max processes             48                   48                   processes\n"
	soft, hard, unlim, ok = ParseProcLimitsNPROC(sized)
	if !ok || unlim || soft != 48 || hard != 48 || soft < MinRecommendedNPROC {
		t.Fatalf("expected 48 to pass minimum threshold, got soft=%d hard=%d unlim=%v ok=%v", soft, hard, unlim, ok)
	}

	unlimited := "Max processes             unlimited            unlimited            processes\n"
	_, _, unlim, ok = ParseProcLimitsNPROC(unlimited)
	if !ok || !unlim {
		t.Fatalf("expected unlimited to parse cleanly, got unlim=%v ok=%v", unlim, ok)
	}
}

func TestRunPreflightChecksTmpDirEnvAndUnixSocket(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// 1. World-readable env file -> WARN
	envPath := filepath.Join(dir, "env")
	if err := os.WriteFile(envPath, []byte("DATABASE_URL=postgres://x\nMASTER_KEY=y\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envPath, 0644); err != nil {
		t.Fatal(err)
	}

	// 2. Writable 0770 tmp-dir -> OK, AND leaves zero probe files behind!
	tmpDir := filepath.Join(dir, "ovpn-tmp")
	if err := os.Mkdir(tmpDir, 0770); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(tmpDir, 0770)

	cfg := config.DefaultConfig()
	cfg.SetupCompleted = true
	cfg.OpenVPN.ManagementNetwork = "unix"
	cfg.OpenVPN.ManagementAddress = filepath.Join(dir, "missing.sock")

	st := store.NewMemoryStore()
	_, _ = st.CreateAdmin(ctx, "admin", "hash", "admin")

	rep := Run(ctx, Options{
		EnvFile: envPath,
		TmpDir:  tmpDir,
		Config:  cfg,
		Store:   st,
	})

	byName := map[string]CheckResult{}
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}
	if byName["env_file"].Status != "WARN" {
		t.Fatalf("expected WARN for 0644 env file, got %+v", byName["env_file"])
	}
	if byName["openvpn_tmp_dir"].Status != "OK" {
		t.Fatalf("expected OK for writable 0770 tmp-dir, got %+v", byName["openvpn_tmp_dir"])
	}
	entries, _ := os.ReadDir(tmpDir)
	if len(entries) != 0 {
		t.Fatalf("preflight tmp-dir probe must leave 0 files, found %d", len(entries))
	}
	if byName["openvpn_management"].Status != "WARN" || !strings.Contains(byName["openvpn_management"].Detail, "management-client-group") {
		t.Fatalf("expected WARN with management-client-group hint for missing Unix socket, got %+v", byName["openvpn_management"])
	}
	if byName["database"].Status != "OK" {
		t.Fatalf("expected database OK, got %+v", byName["database"])
	}

	// 3. Tight 0640 env file -> OK
	_ = os.Chmod(envPath, 0640)
	rep2 := Run(ctx, Options{EnvFile: envPath, TmpDir: tmpDir, Config: cfg, Store: st})
	for _, c := range rep2.Checks {
		if c.Name == "env_file" && c.Status != "OK" {
			t.Fatalf("expected OK for 0640 env file, got %+v", c)
		}
	}
}

func TestRunPreflightChecksUnderUmask077(t *testing.T) {
	oldMask := syscall.Umask(0077)
	defer syscall.Umask(oldMask)
	TestRunPreflightChecksTmpDirEnvAndUnixSocket(t)
}

package preflight

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gss.co.id/ovpn-radius/internal/config"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/pki"
	"gss.co.id/ovpn-radius/internal/store"
)

// MinRecommendedNPROC is the minimum safe RLIMIT_NPROC for a UID running Go deferred auth-workers.
// Debian/Ubuntu openvpn-server@.service defaults to LimitNPROC=10, which causes Go fork/exec EAGAIN
// (especially if OpenVPN and ovpn-radius share a UID). Sizing formula: 16 + 10 * max_simultaneous_auths.
const MinRecommendedNPROC uint64 = 48

// CheckResult reports a single runtime readiness / sizing check.
type CheckResult struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "OK", "WARN", "FAIL"
	Summary string `json:"summary"`
	Detail  string `json:"detail,omitempty"`
}

// Report aggregates preflight results.
type Report struct {
	Checks []CheckResult `json:"checks"`
	Failed int           `json:"failed"`
	Warned int           `json:"warned"`
}

// Options supplies runtime dependencies for Run.
type Options struct {
	EnvFile string
	TmpDir  string
	Config  *config.Config
	Store   store.Store
	Mgmt    openvpn.Killer
	PKI     *pki.Manager
}

// ParseProcLimitsNPROC extracts the "Max processes" (RLIMIT_NPROC) row from Linux /proc/self/limits text.
func ParseProcLimitsNPROC(content string) (soft, hard uint64, unlimited, ok bool) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "Max processes") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "Max processes"))
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return 0, 0, false, false
		}
		if strings.EqualFold(fields[0], "unlimited") {
			return 0, 0, true, true
		}
		sVal, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, 0, false, false
		}
		var hVal uint64
		if !strings.EqualFold(fields[1], "unlimited") {
			hVal, _ = strconv.ParseUint(fields[1], 10, 64)
		}
		return sVal, hVal, false, true
	}
	return 0, 0, false, false
}

// Run executes host, systemd limit, tmp-dir, management socket, database, and PQC preflight checks.
func Run(ctx context.Context, opts Options) Report {
	var rep Report
	add := func(r CheckResult) {
		rep.Checks = append(rep.Checks, r)
		switch r.Status {
		case "FAIL":
			rep.Failed++
		case "WARN":
			rep.Warned++
		}
	}

	// 1. Process limit (RLIMIT_NPROC) — catches Debian/Ubuntu openvpn-server@ LimitNPROC=10 EAGAIN
	soft, hard, unlimited, supported := detectProcessLimitNPROC()
	switch {
	case !supported:
		add(CheckResult{Name: "nproc_limit", Status: "WARN", Summary: "Unable to inspect RLIMIT_NPROC on this platform"})
	case unlimited || soft >= MinRecommendedNPROC:
		summary := "unlimited"
		if !unlimited {
			summary = fmt.Sprintf("soft=%d hard=%d (>= %d required)", soft, hard, MinRecommendedNPROC)
		}
		add(CheckResult{Name: "nproc_limit", Status: "OK", Summary: summary})
	default:
		add(CheckResult{
			Name:    "nproc_limit",
			Status:  "FAIL",
			Summary: fmt.Sprintf("RLIMIT_NPROC is %d (< %d minimum)", soft, MinRecommendedNPROC),
			Detail:  "Debian/Ubuntu openvpn-server@.service defaults to LimitNPROC=10, causing Go auth-worker fork/exec EAGAIN. Install deploy/systemd/openvpn-server-override.conf (LimitNPROC=128, TasksMax=128) and run ovpn-radius.service on dedicated User=ovpnradius.",
		})
	}

	// 2. Environment file readability & permissions
	envPath := strings.TrimSpace(opts.EnvFile)
	if envPath == "" {
		envPath = "/etc/openvpn/plugin/env"
	}
	if fi, err := os.Stat(envPath); err != nil {
		add(CheckResult{Name: "env_file", Status: "WARN", Summary: fmt.Sprintf("Env file %s not accessible: %v", envPath, err)})
	} else if fi.Mode().Perm()&0007 != 0 {
		add(CheckResult{
			Name:    "env_file",
			Status:  "WARN",
			Summary: fmt.Sprintf("Env file %s is world-accessible (mode %04o)", envPath, fi.Mode().Perm()),
			Detail:  "Recommend chmod 0640 and chown root:ovpnradius so DATABASE_URL and MASTER_KEY are not world-readable.",
		})
	} else {
		add(CheckResult{Name: "env_file", Status: "OK", Summary: fmt.Sprintf("%s readable (mode %04o)", envPath, fi.Mode().Perm())})
	}

	// 3. Database / Store readiness
	if opts.Store == nil {
		add(CheckResult{Name: "database", Status: "FAIL", Summary: "Store not connected"})
	} else if hasAdmin, err := opts.Store.HasAdminUser(ctx); err != nil {
		add(CheckResult{Name: "database", Status: "FAIL", Summary: fmt.Sprintf("Store query failed: %v", err)})
	} else {
		state := "setup pending (no portal admin yet)"
		if hasAdmin && opts.Config != nil && opts.Config.SetupCompleted {
			state = "connected & setup completed"
		} else if hasAdmin {
			state = "connected (admin exists)"
		}
		add(CheckResult{Name: "database", Status: "OK", Summary: state})
	}

	// 4. OpenVPN hook tmp-dir check (atomic probe create + unlink leaves zero files)
	tmpDir := strings.TrimSpace(opts.TmpDir)
	if tmpDir == "" {
		if _, err := os.Stat("/run/openvpn/tmp"); err == nil {
			tmpDir = "/run/openvpn/tmp"
		}
	}
	if tmpDir == "" {
		add(CheckResult{
			Name:    "openvpn_tmp_dir",
			Status:  "WARN",
			Summary: "/run/openvpn/tmp not found",
			Detail:  "Install deploy/systemd/ovpn-radius-tmpfiles.conf and run systemd-tmpfiles --create to provision /run/openvpn/tmp (0770 openvpn:ovpnradius).",
		})
	} else {
		add(checkTmpDir(tmpDir))
	}

	// 5. OpenVPN Management socket / TCP check
	if opts.Config == nil || strings.TrimSpace(opts.Config.OpenVPN.ManagementAddress) == "" {
		add(CheckResult{
			Name:    "openvpn_management",
			Status:  "WARN",
			Summary: "OpenVPN management interface not configured",
			Detail:  "Required for RFC 5176 Disconnect confirmation, interim accounting, and Session-Timeout enforcement.",
		})
	} else {
		netType := strings.ToLower(strings.TrimSpace(opts.Config.OpenVPN.ManagementNetwork))
		addr := strings.TrimSpace(opts.Config.OpenVPN.ManagementAddress)
		if netType == "unix" {
			if fi, err := os.Stat(addr); err != nil {
				add(CheckResult{
					Name:    "openvpn_management",
					Status:  "WARN",
					Summary: fmt.Sprintf("Unix socket %s not reachable: %v", addr, err),
					Detail:  "Ensure OpenVPN configures 'management /run/openvpn/server.sock unix' + 'management-client-group ovpnradius', and ovpn-radius.service includes ReadWritePaths=/run/openvpn.",
				})
			} else if opts.Mgmt != nil {
				pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				_, lerr := opts.Mgmt.ListClients(pCtx)
				cancel()
				if lerr != nil {
					add(CheckResult{
						Name:    "openvpn_management",
						Status:  "WARN",
						Summary: fmt.Sprintf("Unix socket %s (mode %04o) status query failed: %v", addr, fi.Mode().Perm(), lerr),
						Detail:  "Verify group membership (ovpnradius) and management-client-group permissions.",
					})
				} else {
					add(CheckResult{Name: "openvpn_management", Status: "OK", Summary: fmt.Sprintf("Unix socket %s reachable (mode %04o)", addr, fi.Mode().Perm())})
				}
			} else {
				add(CheckResult{Name: "openvpn_management", Status: "OK", Summary: fmt.Sprintf("Unix socket %s exists (mode %04o)", addr, fi.Mode().Perm())})
			}
		} else if opts.Mgmt != nil {
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, lerr := opts.Mgmt.ListClients(pCtx)
			cancel()
			if lerr != nil {
				add(CheckResult{Name: "openvpn_management", Status: "WARN", Summary: fmt.Sprintf("Management %s://%s not reachable: %v", netType, addr, lerr)})
			} else {
				add(CheckResult{Name: "openvpn_management", Status: "OK", Summary: fmt.Sprintf("Management %s://%s reachable", netType, addr)})
			}
		} else {
			add(CheckResult{Name: "openvpn_management", Status: "OK", Summary: fmt.Sprintf("Configured %s://%s", netType, addr)})
		}
	}

	// 6. OpenSSL PQC capability
	if opts.PKI != nil {
		caps := opts.PKI.DetectCapabilities(ctx)
		if caps.PQCSupported {
			add(CheckResult{Name: "openssl_pqc", Status: "OK", Summary: fmt.Sprintf("PQC ready (%s)", caps.OpenSSLVersion)})
		} else if caps.OpenSSLVersion != "" {
			add(CheckResult{Name: "openssl_pqc", Status: "WARN", Summary: fmt.Sprintf("Classical only (%s)", caps.OpenSSLVersion)})
		} else {
			add(CheckResult{Name: "openssl_pqc", Status: "WARN", Summary: "OpenSSL binary not detected"})
		}
	}

	return rep
}

func checkTmpDir(dir string) CheckResult {
	fi, err := os.Stat(dir)
	if err != nil {
		return CheckResult{
			Name:    "openvpn_tmp_dir",
			Status:  "FAIL",
			Summary: fmt.Sprintf("tmp-dir %s not accessible: %v", dir, err),
			Detail:  "Install deploy/systemd/ovpn-radius-tmpfiles.conf (0770 openvpn:ovpnradius).",
		}
	}
	if !fi.IsDir() {
		return CheckResult{Name: "openvpn_tmp_dir", Status: "FAIL", Summary: fmt.Sprintf("%s is not a directory", dir)}
	}
	probe, err := os.CreateTemp(dir, ".ovpn-preflight-*")
	if err != nil {
		return CheckResult{
			Name:    "openvpn_tmp_dir",
			Status:  "FAIL",
			Summary: fmt.Sprintf("tmp-dir %s is not writable by current UID: %v", dir, err),
			Detail:  "Ensure tmp-dir ownership is openvpn:ovpnradius mode 0770 and systemd ReadWritePaths includes it.",
		}
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(filepath.Clean(name))
	if fi.Mode().Perm()&0007 != 0 {
		return CheckResult{
			Name:    "openvpn_tmp_dir",
			Status:  "WARN",
			Summary: fmt.Sprintf("tmp-dir %s writable but world-accessible (mode %04o)", dir, fi.Mode().Perm()),
			Detail:  "Restrict tmp-dir to mode 0770 (openvpn:ovpnradius) to prevent unauthorized access to OpenVPN temp files.",
		}
	}
	return CheckResult{Name: "openvpn_tmp_dir", Status: "OK", Summary: fmt.Sprintf("%s writable (mode %04o)", dir, fi.Mode().Perm())}
}

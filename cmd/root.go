package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"gss.co.id/ovpn-radius/internal/config"
	secretbox "gss.co.id/ovpn-radius/internal/crypto"
	"gss.co.id/ovpn-radius/internal/openvpn"
	"gss.co.id/ovpn-radius/internal/pki"
	"gss.co.id/ovpn-radius/internal/plugin"
	"gss.co.id/ovpn-radius/internal/portal"
	"gss.co.id/ovpn-radius/internal/preflight"
	radiusclient "gss.co.id/ovpn-radius/internal/radius"
	"gss.co.id/ovpn-radius/internal/store"
)

var (
	envFileFlag string
	version     = "0.2.1"
)

var rootCmd = &cobra.Command{
	Use:          "ovpn-radius",
	Short:        "OpenVPN 2.x Community Edition RADIUS Client (RFC 5176 DAS), LDAP/AD/OpenLDAP Client, PQC PKI & HTMX Portal",
	Version:      version,
	SilenceUsage: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&envFileFlag, "env-file", "", "Optional 2-variable env file containing DATABASE_URL and MASTER_KEY (default: /etc/openvpn/plugin/env)")

	rootCmd.AddCommand(
		newServeCmd(),
		newAuthCmd(),
		newAuthWorkerCmd(),
		newAcctCmd(),
		newStopCmd(),
		newDisconnectCmd(),
		newPKICmd(),
		newMigrateCmd(),
		newPreflightCmd(),
		newEnvCmd(),
	)
}

func loadRuntime(ctx context.Context, runMigrations, isHook bool) (*config.Config, *store.PostgresStore, *secretbox.Box, error) {
	boot, err := config.LoadBootstrap(envFileFlag)
	if err != nil {
		return nil, nil, nil, err
	}
	box, err := secretbox.New(boot.MasterKey)
	if err != nil {
		return nil, nil, nil, err
	}
	pgCfg := config.DatabaseConfig{
		DSN:             boot.DatabaseURL,
		MaxOpenConns:    25,
		MaxIdleConns:    5,
		ConnMaxLifetime: 3600,
	}
	if isHook {
		pgCfg.MaxOpenConns = 2
		pgCfg.MaxIdleConns = 1
	}
	pgStore, err := store.NewPostgresStore(ctx, pgCfg, box, runMigrations)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg, err := config.LoadFromStore(ctx, pgStore, box, boot.DatabaseURL)
	if err != nil {
		pgStore.Close()
		return nil, nil, nil, err
	}
	setupLogging(cfg, isHook)
	return cfg, pgStore, box, nil
}

func setupLogging(cfg *config.Config, isHook bool) {
	log.SetFormatter(&log.TextFormatter{FullTimestamp: true})
	if lvl, err := log.ParseLevel(cfg.LogLevel); err == nil {
		log.SetLevel(lvl)
	}
	if !isHook && strings.TrimSpace(cfg.LogFile) != "" {
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
		if err == nil {
			log.SetOutput(io.MultiWriter(os.Stderr, f))
		}
	}
}

func newServeCmd() *cobra.Command {
	var listenAddr string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start HTMX Web Portal (with Setup page), RFC 5176 DAS UDP listener, and Interim/Session-Timeout syncer",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pgStore, box, err := loadRuntime(ctx, true, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()

			if listenAddr != "" {
				cfg.Portal.ListenAddr = listenAddr
			}

			radClient := radiusclient.NewClient(cfg.Radius, cfg.ServerInfo)
			mgmt := openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
			pkiMgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			plug := plugin.New(cfg, pgStore, radClient, nil, mgmt)

			dasSrv := radiusclient.NewDASServer(cfg.Radius.Disconnect, cfg.ServerInfo, pgStore, mgmt, radClient)
			if cfg.Radius.Disconnect.Enabled {
				go func() {
					if err := dasSrv.ListenAndServe(); err != nil {
						log.Errorf("rfc5176-das stopped: %v", err)
					}
				}()
			}

			portalSrv := portal.NewServer(cfg, pgStore, box, radClient, pkiMgr)
			portalSrv.SetOnConfigChanged(func(updated *config.Config) {
				setupLogging(updated, false)
				newRad := radiusclient.NewClient(updated.Radius, updated.ServerInfo)
				newMgmt := openvpn.NewManagementClient(updated.OpenVPN.ManagementNetwork, updated.OpenVPN.ManagementAddress, updated.OpenVPN.ManagementPassword)
				dasSrv.UpdateConfig(updated.Radius.Disconnect, updated.ServerInfo, newMgmt, newRad)
				plug.UpdateConfig(updated, newRad, newMgmt)
				log.Info("serve: hot-reloaded configuration (RADIUS, RFC 5176 DAS, OpenVPN mgmt, interim/timeout syncer)")
			})

			syncCtx, cancelSync := context.WithCancel(ctx)
			defer cancelSync()
			if n, err := pgStore.CleanupAbandonedSessions(syncCtx, store.DefaultConnectingSessionTTL); err == nil && n > 0 {
				log.Infof("serve: cleaned up %d abandoned pre-connect session(s) on startup", n)
			}
			// Always prune abandoned pre-connect rows periodically, even when OpenVPN management is unconfigured.
			go func() {
				ticker := time.NewTicker(30 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-syncCtx.Done():
						return
					case <-ticker.C:
						if _, err := pgStore.CleanupAbandonedSessions(syncCtx, store.DefaultConnectingSessionTTL); err != nil {
							log.Debugf("cleanup: %v", err)
						}
					}
				}
			}()
			// Always-on deadline-driven Session-Timeout enforcer (decoupled from InterimSyncSeconds, hot-reload aware).
			go func() {
				timer := time.NewTimer(500 * time.Millisecond)
				defer timer.Stop()
				for {
					select {
					case <-syncCtx.Done():
						return
					case <-timer.C:
						wait, err := plug.EnforceSessionTimeouts(syncCtx)
						if err != nil {
							log.Debugf("session-timeout-enforcer: %v", err)
						}
						if wait <= 0 {
							wait = 500 * time.Millisecond
						}
						timer.Reset(wait)
					}
				}
			}()
			// Dynamic Interim-Update syncer (re-reads InterimSyncSeconds & management config on every cycle for hot-reload).
			go func() {
				for {
					intervalSec, mgmtOK := plug.InterimSyncConfig()
					wait := 2 * time.Second
					if intervalSec > 0 && mgmtOK {
						wait = time.Duration(intervalSec) * time.Second
						if wait < 5*time.Second {
							wait = 5 * time.Second
						}
					}
					timer := time.NewTimer(wait)
					select {
					case <-syncCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					if intervalSec > 0 && mgmtOK {
						if err := plug.SyncInterimSessions(syncCtx); err != nil {
							log.Debugf("interim-sync: %v", err)
						}
					}
				}
			}()

			if cfg.Portal.Enabled {
				go func() {
					if err := portalSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
						log.Fatalf("portal server error: %v", err)
					}
				}()
			}

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			sig := <-sigCh
			log.Infof("received signal %s, shutting down...", sig)

			cancelSync()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = dasSrv.Shutdown(shutdownCtx)
			if cfg.Portal.Enabled {
				return portalSrv.Shutdown(shutdownCtx)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "", "Override HTTP portal listen address (default from DB or :8080)")
	return cmd
}

func newAuthCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "auth [cred-file]",
		Short: "OpenVPN 2.x auth-user-pass-verify hook (supports non-blocking deferred phone_wait & CRV1 code mode)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pgStore, _, err := loadRuntime(ctx, false, true)
			if err != nil {
				return err
			}
			defer pgStore.Close()

			radClient := radiusclient.NewClient(cfg.Radius, cfg.ServerInfo)
			mgmt := openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
			p := plugin.New(cfg, pgStore, radClient, nil, mgmt)

			var credFile string
			if len(args) > 0 {
				credFile = args[0]
			}

			// OpenVPN 2.x non-blocking deferred authentication: hand off to detached single-binary auth-worker and exit 2!
			if strings.TrimSpace(os.Getenv("auth_control_file")) != "" {
				err := p.StartDeferredAuthWorker(credFile, envFileFlag)
				if errors.Is(err, plugin.ErrDeferred) {
					os.Exit(plugin.ExitCodeDeferred)
				}
				return err
			}

			return p.HandleAuth(ctx, credFile)
		},
	}
}

func newAuthWorkerCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "auth-worker <private-cred-file>",
		Short:  "Internal detached deferred authentication worker spawned by `ovpn-radius auth`",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pgStore, _, err := loadRuntime(ctx, false, true)
			if err != nil {
				if werr := plugin.WriteDeferredResult(
					strings.TrimSpace(os.Getenv("auth_control_file")),
					strings.TrimSpace(os.Getenv("auth_failed_reason_file")),
					plugin.AuthDecision{Accepted: false, Reason: "Authentication backend unavailable"},
				); werr != nil {
					log.Errorf("auth-worker: failed to write deferred failure result: %v", werr)
				}
				_ = os.Remove(args[0])
				return err
			}
			defer pgStore.Close()

			radClient := radiusclient.NewClient(cfg.Radius, cfg.ServerInfo)
			mgmt := openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
			p := plugin.New(cfg, pgStore, radClient, nil, mgmt)
			return p.RunDeferredAuthWorker(ctx, args[0])
		},
	}
}

func newAcctCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "acct [client-config-file]",
		Short: "OpenVPN 2.x client-connect hook (validated static IP/routes + RADIUS Accounting-Start)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pgStore, _, err := loadRuntime(ctx, false, true)
			if err != nil {
				return err
			}
			defer pgStore.Close()

			radClient := radiusclient.NewClient(cfg.Radius, cfg.ServerInfo)
			mgmt := openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
			p := plugin.New(cfg, pgStore, radClient, nil, mgmt)

			var ccdFile string
			if len(args) > 0 {
				ccdFile = args[0]
			}
			return p.HandleConnect(ctx, ccdFile)
		},
	}
}

func newStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "OpenVPN 2.x client-disconnect hook (RADIUS Accounting-Stop with octets & duration)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			cfg, pgStore, _, err := loadRuntime(ctx, false, true)
			if err != nil {
				return err
			}
			defer pgStore.Close()

			radClient := radiusclient.NewClient(cfg.Radius, cfg.ServerInfo)
			mgmt := openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
			p := plugin.New(cfg, pgStore, radClient, nil, mgmt)
			return p.HandleDisconnect(ctx)
		},
	}
}

func newDisconnectCmd() *cobra.Command {
	var target, secret, user, sessionID, framedIP, nasIP string
	cmd := &cobra.Command{
		Use:   "disconnect",
		Short: "Send an RFC 5176 RADIUS Disconnect-Request packet to an OpenVPN NAS DAS listener",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if secret == "" {
				if cfg, pgStore, _, err := loadRuntime(ctx, false, true); err == nil {
					secret = cfg.Radius.Disconnect.Secret
					pgStore.Close()
				}
			}
			resp, err := radiusclient.SendDisconnect(ctx, target, secret, radiusclient.DisconnectRequest{
				AcctSessionID:   sessionID,
				Username:        user,
				FramedIPAddress: framedIP,
				NASIPAddress:    nasIP,
			}, 5*time.Second)
			if err != nil {
				return err
			}
			enc, _ := json.MarshalIndent(resp, "", "  ")
			fmt.Println(string(enc))
			if !resp.Accepted {
				return fmt.Errorf("disconnect rejected: %s (%s)", resp.Code, resp.ErrorCauseText)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&target, "target", "127.0.0.1:3799", "NAS RFC 5176 DAS host:port")
	cmd.Flags().StringVar(&secret, "secret", "", "RFC 5176 shared secret (prefer leaving empty to read encrypted secret from DB)")
	cmd.Flags().StringVar(&user, "user", "", "User-Name to disconnect")
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Acct-Session-Id to disconnect")
	cmd.Flags().StringVar(&framedIP, "framed-ip", "", "Framed-IP-Address to disconnect")
	cmd.Flags().StringVar(&nasIP, "nas-ip", "", "Optional NAS-IP-Address")
	return cmd
}

func newPKICmd() *cobra.Command {
	pkiCmd := &cobra.Command{
		Use:   "pki",
		Short: "Manage Post-Quantum (ML-DSA / SLH-DSA) CA, Server/Client certificates, CRL & .ovpn profiles",
	}

	pkiCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Check OpenSSL 3.5+ PQC (ML-DSA / SLH-DSA / ML-KEM) capabilities",
		Run: func(cmd *cobra.Command, args []string) {
			mgr := pki.NewManager(config.DefaultConfig().PKI, config.DefaultConfig().OpenVPN, nil)
			enc, _ := json.MarshalIndent(mgr.DetectCapabilities(cmd.Context()), "", "  ")
			fmt.Println(string(enc))
		},
	})

	var caCN, caAlg string
	var caDays int
	initCACmd := &cobra.Command{
		Use:   "init-ca",
		Short: "Initialize a Post-Quantum (default ML-DSA-65) Root CA in PostgreSQL",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pgStore, _, err := loadRuntime(cmd.Context(), true, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()
			mgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			ca, err := mgr.InitCA(cmd.Context(), caCN, caAlg, caDays)
			if err != nil {
				return err
			}
			fmt.Printf("Initialized PQC CA %q (algorithm=%s, serial=%s)\n", ca.Name, ca.Algorithm, ca.Serial)
			return nil
		},
	}
	initCACmd.Flags().StringVar(&caCN, "cn", "OpenVPN PQC Root CA", "CA Common Name")
	initCACmd.Flags().StringVar(&caAlg, "alg", "ML-DSA-65", "Algorithm (ML-DSA-65, ML-DSA-87, ML-DSA-44, SLH-DSA-SHA2-128s, ED25519)")
	initCACmd.Flags().IntVar(&caDays, "days", 3650, "Validity days")
	pkiCmd.AddCommand(initCACmd)

	var srvCN, srvAlg, srvSANs string
	var srvDays int
	issueSrvCmd := &cobra.Command{
		Use:   "issue-server",
		Short: "Issue a PQC OpenVPN server certificate",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pgStore, _, err := loadRuntime(cmd.Context(), false, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()
			mgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			var sans []string
			if srvSANs != "" {
				sans = strings.Split(srvSANs, ",")
			}
			cert, err := mgr.IssueCertificate(cmd.Context(), store.CertTypeServer, srvCN, "", nil, srvAlg, sans, srvDays)
			if err != nil {
				return err
			}
			fmt.Printf("Issued Server cert %q (algorithm=%s, serial=%s)\n", cert.CommonName, cert.Algorithm, cert.Serial)
			return nil
		},
	}
	issueSrvCmd.Flags().StringVar(&srvCN, "cn", "vpn.example.com", "Server Common Name")
	issueSrvCmd.Flags().StringVar(&srvAlg, "alg", "", "Algorithm (defaults to CA algorithm)")
	issueSrvCmd.Flags().StringVar(&srvSANs, "sans", "", "Comma-separated SANs (DNS or IP)")
	issueSrvCmd.Flags().IntVar(&srvDays, "days", 825, "Validity days")
	pkiCmd.AddCommand(issueSrvCmd)

	var cliCN, cliAlg, cliOut string
	var cliDays int
	issueCliCmd := &cobra.Command{
		Use:   "issue-client",
		Short: "Issue a PQC OpenVPN client certificate (and optionally write .ovpn profile)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pgStore, _, err := loadRuntime(cmd.Context(), false, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()
			mgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			cert, err := mgr.IssueCertificate(cmd.Context(), store.CertTypeClient, cliCN, cliCN, nil, cliAlg, nil, cliDays)
			if err != nil {
				return err
			}
			fmt.Printf("Issued Client cert %q (algorithm=%s, serial=%s, id=%d)\n", cert.CommonName, cert.Algorithm, cert.Serial, cert.ID)
			if cliOut != "" {
				profile, _, err := mgr.GenerateOVPNProfile(cmd.Context(), cert.ID, "", 0, "")
				if err != nil {
					return err
				}
				if err := os.WriteFile(cliOut, []byte(profile), 0600); err != nil {
					return err
				}
				fmt.Printf("Wrote PQC OpenVPN profile to %s\n", cliOut)
			}
			return nil
		},
	}
	issueCliCmd.Flags().StringVar(&cliCN, "cn", "", "Client Common Name / username")
	issueCliCmd.Flags().StringVar(&cliAlg, "alg", "", "Algorithm (defaults to CA algorithm)")
	issueCliCmd.Flags().IntVar(&cliDays, "days", 825, "Validity days")
	issueCliCmd.Flags().StringVar(&cliOut, "out", "", "Optional output path for .ovpn profile")
	_ = issueCliCmd.MarkFlagRequired("cn")
	pkiCmd.AddCommand(issueCliCmd)

	pkiCmd.AddCommand(&cobra.Command{
		Use:   "export [dir]",
		Short: "Atomically export ca.crt, server.crt, server.key, tls-crypt.key, crl.pem to OpenVPN PKI directory",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, pgStore, _, err := loadRuntime(cmd.Context(), false, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()
			dir := cfg.PKI.ExportDir
			if len(args) > 0 {
				dir = args[0]
			}
			mgr := pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			if err := mgr.ExportToDir(cmd.Context(), dir); err != nil {
				return err
			}
			fmt.Printf("Exported PKI files to %s\n", dir)
			return nil
		},
	})

	return pkiCmd
}

func newMigrateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Run PostgreSQL schema migrations",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, pgStore, _, err := loadRuntime(cmd.Context(), true, false)
			if err != nil {
				return err
			}
			defer pgStore.Close()
			log.Info("PostgreSQL schema migrated successfully (complete setup via Web UI /setup)")
			return nil
		},
	}
}

func newPreflightCmd() *cobra.Command {
	var tmpDir string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Verify RLIMIT_NPROC, env file, database, OpenVPN tmp-dir, management socket, and PQC readiness",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			opts := preflight.Options{
				EnvFile: envFileFlag,
				TmpDir:  tmpDir,
			}
			cfg, pgStore, _, loadErr := loadRuntime(ctx, false, true)
			if loadErr == nil {
				defer pgStore.Close()
				opts.Config = cfg
				opts.Store = pgStore
				opts.Mgmt = openvpn.NewManagementClient(cfg.OpenVPN.ManagementNetwork, cfg.OpenVPN.ManagementAddress, cfg.OpenVPN.ManagementPassword)
				opts.PKI = pki.NewManager(cfg.PKI, cfg.OpenVPN, pgStore)
			} else {
				opts.PKI = pki.NewManager(config.DefaultConfig().PKI, config.DefaultConfig().OpenVPN, nil)
			}

			rep := preflight.Run(ctx, opts)
			if loadErr != nil {
				rep.Checks = append(rep.Checks, preflight.CheckResult{
					Name:    "runtime_load",
					Status:  "FAIL",
					Summary: fmt.Sprintf("Failed to load runtime config/database: %v", loadErr),
				})
				rep.Failed++
			}

			if asJSON {
				enc, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(enc))
			} else {
				for _, c := range rep.Checks {
					fmt.Printf("[%-4s] %-20s %s\n", c.Status, c.Name, c.Summary)
					if c.Detail != "" && c.Status != "OK" {
						fmt.Printf("       -> %s\n", c.Detail)
					}
				}
			}
			if rep.Failed > 0 {
				return fmt.Errorf("preflight failed with %d error(s), %d warning(s)", rep.Failed, rep.Warned)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&tmpDir, "tmp-dir", "", "OpenVPN hook temp dir to check (default: /run/openvpn/tmp if present)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output preflight report as JSON")
	return cmd
}

func newEnvCmd() *cobra.Command {
	allowed := []string{
		"common_name", "username", "trusted_ip", "trusted_port",
		"untrusted_ip", "untrusted_port", "ifconfig_pool_remote_ip",
		"bytes_sent", "bytes_received", "time_duration",
		"IV_VER", "IV_PLAT", "IV_PROTO", "IV_SSO",
	}
	return &cobra.Command{
		Use:   "env",
		Short: "Print safe allowlisted OpenVPN hook environment variables (never prints secrets)",
		Run: func(cmd *cobra.Command, args []string) {
			for _, k := range allowed {
				if v, ok := os.LookupEnv(k); ok {
					fmt.Printf("%s=%s\n", k, v)
				}
			}
		},
	}
}

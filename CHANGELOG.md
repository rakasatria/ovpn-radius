# Changelog

All notable changes to `ovpn-radius` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.2.1] - 2026-12-26

### Added
- **Standalone Local PostgreSQL Database Login (`local_only` & `ldap_only` Auth Policies)**:
  - Expanded `AuthPolicy` into four first-class modes across configuration, Setup Wizard, Authenticated System Setup, and REST API (`PUT /api/setup`): `radius_only`, `local_only` (PostgreSQL bcrypt login with zero external RADIUS/LDAP required), `ldap_only` (directory bind only, zero fallback), and `chain` (ordered multi-backend evaluation with 1-click presets: `RADIUS → Local`, `LDAP → Local`, `All 3`).
  - Added constant-time dummy bcrypt verification (`AuthenticateLocalUser`) for missing/non-local users, explicit `CRV1` rejection outside RADIUS code mode, and automatic local RFC 5176 DAS secret + `127.0.0.1` allowlist provisioning so 1-click live tunnel disconnects work out-of-the-box in `local_only` and `ldap_only` deployments.
  - Added a **Test Local Database VPN Login** self-test panel under **VPN Users** displaying resolved `Framed-IP`, `Session-Timeout`, and `Max-Sessions` without ever echoing or logging passwords.
- **Post-Quantum Cryptography (PQC) Setup Presets & Auto-Init**:
  - Added 1-click **Post-Quantum Security Profile** presets to both the Setup Wizard and System Setup: **Hybrid Recommended** (`ML-DSA-65` + `X25519MLKEM768`), **CNSA 2.0 Max Level 5** (`ML-DSA-87` + `SecP384r1MLKEM1024`), **Hash-Based** (`SLH-DSA-SHA2-128s`), and **Classical Fallback** (`ED25519`).
  - Exposed live OpenSSL PQC engine capability status in Setup, added all 7 supported algorithms (including `SLH-DSA-SHAKE-256f` and `ECDSA-P384`) consistently across Setup, PKI, and User Detail forms, and added optional **Auto-initialize Root CA & 2048-bit `tls-crypt` key** on first-run setup completion.
  - Added `Post-Quantum Security` summary and mode-aware credential store posture on **Overview**.
- **Guided 4-Step First-Run Setup Wizard**:
  - Replaced the long single-page setup form with a step-by-step wizard (Administrator → Identity & Auth → OpenVPN & PQC → Review & Save) with visible progress, Back/Next navigation, review before one final save, explicit password confirmation, accessible Show/Hide password toggles, inline server-side validation, no secret echo on error, actual prerequisite readiness indicators, conditional RADIUS/chain field visibility, and clear "Approve on phone" vs "Verification code (CRV1)" MFA labels.
- **Dedicated Admin Accounts Management (`/ui/admins`, `/api/admins`)**:
  - Separated portal administrator management from VPN Users and from general System Setup saves (general config saves never create or overwrite admin accounts).
  - Searchable admin table showing username, role, status (with text labels), last sign-in, password updated time, and creation date.
  - Create administrator (with confirmation & case-insensitive duplicate rejection), change/reset password with confirmation, disable and re-enable administrators (no destructive delete).
  - Additive PostgreSQL schema upgrades (`status`, `session_version`, `last_login_at`, `disabled_at`, `password_changed_at`, `admin_audit_logs`, `acct_start_pending`, `pending_terminate_cause`) preserving all existing admin accounts and credentials.
  - Immediate session invalidation on disable or password reset via monotonic `session_version`, preventing automatic restoration of pre-disable sessions on re-enable.
  - Atomic concurrency-safe protection against self-lockout and disabling the last active administrator.
  - Dedicated `admin_audit_logs` recording actor, target, timestamp, action, result, and reason without secrets.
- **UI & Mobile (`390px`) Console Refinements**:
  - Single restrained primary accent, improved text hierarchy/contrast, visible focus rings, text-paired status indicators, and accessible collapsible mobile drawer navigation at `390px` without horizontal page overflow.
  - Streamlined Overview prioritizing Live Connections, separately labeled Auth Accepts and Auth Denials, Service Health vs Active Configuration, freshness timestamp, and post-setup guidance.
  - Refined VPN Users toolbar (`+ Add VPN user` beside search, readable durations, compact accessible `Actions` menu, `Disconnect` replacing `Kick`, explicit target/scope confirmations) and Sessions page (Live Sessions first, `Connecting` filter tab distinguishing pre-tunnel handshakes from active tunnels, manual multi-NAS moved to collapsible Advanced panel, pending vs confirmed disconnect feedback).
- **Preflight CLI & Deployment Sizing (`ovpn-radius preflight`, `deploy/systemd/*`)**:
  - Added `ovpn-radius preflight` checking `RLIMIT_NPROC` (catching Debian/Ubuntu `LimitNPROC=10` Go `auth-worker` `EAGAIN` failures), env file permissions, PostgreSQL readiness, `/run/openvpn/tmp` write/unlink probe, Unix management socket group access, and OpenSSL PQC capability.
  - Added `deploy/systemd/openvpn-server-override.conf` (`LimitNPROC=128`, `TasksMax=128`, `SupplementaryGroups=ovpnradius`), `deploy/systemd/ovpn-radius-tmpfiles.conf` (`/run/openvpn` `0750`, `/run/openvpn/tmp` `0770`), and updated `deploy/systemd/ovpn-radius.service` with `LimitNPROC=128`, `TasksMax=128`, and `ReadWritePaths=/etc/openvpn/pki /run/openvpn`.
  - Bundled `openvpn-server-override.conf` and `ovpn-radius-tmpfiles.conf` into CI and Release artifacts (`SHA256SUMS.txt`).
- **Comprehensive Documentation**: Rewrote `README.md` with PQC profile matrix, 4-mode comparison table, step-by-step setup guides (including standalone Local PostgreSQL + PQC), `systemd`/`LimitNPROC`/`preflight` deployment instructions, CLI reference, and troubleshooting guide.

### Fixed
- **Deadline-Exact `Session-Timeout` Enforcement (Decoupled from `InterimSyncSeconds`)**:
  - Replaced `InterimSyncSeconds`-coupled expiry polling with an independent deadline-driven `EnforceSessionTimeouts` scheduler in `ovpn-radius serve` that wakes at `StartTime + SessionTimeout` even when `InterimSyncSeconds=0` or hot-reloaded after startup.
  - Anchored `StartTime` at `client-connect` activation (not pre-auth TLS `ConnectedSince`) so slow MFA handshakes never shorten authorized tunnel uptime.
  - Implemented two-stage teardown (`client-kill <cid>` followed by targeted `kill <real_addr>` fallback for OpenVPN `2.6.14`'s delayed `schedule_exit`), realistic bounded positive closure verification (`40 × 75ms`), `pending_terminate_cause = "Session-Timeout"` persistence while `status='active'`, and atomic `TransitionActiveSessionToStopped` so exactly one `Accounting-Stop` is sent with the true `TerminateCause` (never duplicated or mislabeled `User-Request`).
- **Accounting `Start` → `Interim-Update` → `Stop` Strict Ordering**:
  - Fixed two sender-side races where `SyncInterimSessions` could run before `ovpn-radius acct` completed `Accounting-Start`: switched `SyncInterimSessions` to strict `active`-only `GetLiveSessionByClientID`, replaced `StartSession` CID updates with `UpdateSessionOpenVPNCID`, and added `acct_start_pending` gating so external UDP `Interim-Update` packets are held until `Accounting-Start` receives `Accounting-Response` (`MarkSessionAcctStarted`).
  - Applied `SetSessionPendingTerminateCause("Admin-Reset")` and atomic `TransitionActiveSessionToStopped` in RFC 5176 `DASServer` to prevent duplicate `Accounting-Stop` packets during concurrent `client-disconnect`.
- **OpenVPN 2.6.14 / 2.7.10 Deferred Auth File Semantics (RADIUS `phone_wait`, `code`, `LDAP-only`, and `local_only`)**:
  - Stopped writing a blank pending auth method line into `auth_pending_file` (leaving OpenVPN's pre-created 0-byte file untouched), added `IV_SSO`-validated `WriteAuthPendingSSO`, never recreate removed OpenVPN temp files (no `O_CREATE`), watch for handshake cancellation to discard late approvals and undelivered `CRV1` challenges, and propagate all file write errors.
- **Session Lifecycle & Cleanup**:
  - Distinguished `Authorized` (`auth_logs`), `Connecting` (pre-tunnel `sessions` row skipped when `client_id` is empty and cleaned up after 120s TTL or aborted `client-disconnect`), and `Active` (live tunnel). Excluded pre-connect rows from RFC 5176 DAS `FindActiveSessions` and live tunnel counts, and enabled PostgreSQL `connecting` → `active` tracking for `LDAP-only`, `local_only`, and `AuthenticationOnly` flows.
- **QA Round 1 Hardening**:
  - Prevented premature Step 1 Enter submission on the Setup Wizard (client JS + server-side `wizard_mode=1` Step 4 review gate).
  - Fixed PostgreSQL 18 legacy case-colliding admin migration (`Sam` + `sam`) by dropping the unique `LOWER(username)` index and enforcing transactional case-insensitive uniqueness for new admins while preserving exact legacy access.
  - Made first-run admin creation and initial `app_settings` persistence atomic in a single transaction (`BootstrapFirstAdmin`).
  - Removed unimplemented `Operator` role option (single genuine `admin` role) and made failed `admin_audit_logs` writes visible via structured error logs, `X-Audit-Warning` header, and UI alert banner without leaking secrets.
  - Preserved search input focus and open create-form drafts via `#admins-results` / `#users-results` partial swaps, compacted mobile `390x844` setup Step 1 above the fold, prevented desktop lower-row action menu clipping, displayed `Unknown`/error on failed Overview reads, and reported truthful disconnect failures across Users, User Detail, Sessions, and Overview.
  - Required positive `ListClients` closure evidence in RFC 5176 DAS (both DB-backed and no-DB-row fallback) and `Session-Timeout` before ACK, `StopSession`, or `Accounting-Stop`.
- **Test Portability Under `umask 077`**: Explicitly applied `os.Chmod(envPath, 0644)` in `internal/preflight/preflight_test.go` and added `TestRunPreflightChecksUnderUmask077`.

### Integration Notes
- Verified locally with `-race` under `umask 077`, loopback RADIUS/DAS/Management sockets, synthetic stores, and real headless Chrome checks (`1440px` desktop & `390px` mobile).
- Prior Debian OpenVPN Community `2.6.14` lab retest confirmed RADIUS OTP, simulated phone approval, LDAP-only tunnel, and confirmed Admin disconnect. Deadline-exact `Session-Timeout`, `Start → Interim` race fixes, physical phone push approval, and OpenVPN `2.7.x` remain to be verified in the live staging lab after republishing `v0.2.1`.

## [v0.2.0] - 2026-12-26

### Added
- **Single Static Go Binary (Cobra + Viper)**: Replaced the legacy shell/SQLite prototype with a standalone zero-shell-script CLI (`serve`, `auth`, `acct`, `stop`, `disconnect`, `pki`, `migrate`, `env`).
- **Two-Variable Security Model**: Only `DATABASE_URL` and `MASTER_KEY` are loaded from the environment; all configuration and secrets persist in PostgreSQL (`app_settings`) with HKDF context-bound **AES-256-GCM** encryption at rest.
- **Native Go RADIUS Client (RFC 2865 / 2866 / 2869 / 3579)**:
  - Removed `/usr/bin/radclient` shell-outs completely.
  - Strict Blast-RADIUS (CVE-2024-3596) verification requiring `Message-Authenticator` (prepended first) and valid `Response-Authenticator`.
  - Non-blocking deferred OpenVPN 2.x authentication (`exit 2`, `auth_control_file`, `auth_pending_file`, `auth_failed_reason_file`).
  - `phone_wait` push MFA mode (silent bounded wait up to 65s with `hand-window 70`, no OTP/OK prompt) and separate `code` mode (`Access-Challenge` preserving exact opaque binary `State` via OpenVPN `CRV1`).
  - Strict `radius_only` policy with zero LDAP or local fallback.
  - Real-tunnel `Session-Timeout` enforcement via OpenVPN Management and correlated `Acct-Session-Id` across Accounting `Start`, `Interim-Update`, and `Stop`.
- **Fail-Closed RFC 5176 Dynamic Authorization Server (DAS, UDP `:3799`)**:
  - Explicit IP/CIDR `AllowedClients` allowlist, Request-Authenticator & `Message-Authenticator` verification, `Event-Timestamp` freshness window, and bounded replay cache.
  - Explicitly NAKs unsupported `CoA-Request` (`405 Unsupported-Service`) and unknown/unmatched sessions (`503`).
  - Confirms live tunnel teardown via OpenVPN Management `status 3` before replying `Disconnect-ACK` (`41`), leaving other connected users unaffected, and sends RADIUS `Accounting-Stop` (`Admin-Reset`).
  - Multi-NAS fan-out disconnect support from Portal UI and CLI.
- **LDAP / Active Directory / OpenLDAP Client**:
  - `LDAPS` and `StartTLS` (preferring PQC hybrid `X25519MLKEM768`), OpenLDAP & AD presets, nested group checks, live directory search, and 1-click user import.
- **Post-Quantum Cryptography (PQC) PKI & `.ovpn` Generator**:
  - OpenSSL 3.5+ native **NIST FIPS 204 (`ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44`)** and **FIPS 205 (`SLH-DSA`)** CA, server, and client certificates (with `ED25519` / `ECDSA-P384` fallback).
  - 2048-bit `tls-crypt`, PQC-signed CRLs, and downloadable `.ovpn` profiles configured for TLS 1.3 `X25519MLKEM768` and `AES-256-GCM`.
- **shadcn/ui (Zinc) + HTMX Go `html/template` Admin Portal & Built-in Setup UI**:
  - Zero CDN dependencies, Dark/Light theme toggle, strict CSP (`script-src 'self'`), CSRF/origin protection, and revocable session cookies.
  - First-run Setup Wizard (`/setup`) and live settings (`/ui/setup`) with hot-reload.
  - User lifecycle (**Active / Disable / Archive / Make Active Again**) with immediate RFC 5176 disconnect and comprehensive per-client detail page (VPN toggle, live tunnels, PQC `.ovpn` certs, connection history, and safe zero-secret audit logs).
- **Deployment & CI/CD**:
  - Production `Dockerfile`, `docker-compose.yml`, hardened `systemd` unit (`deploy/systemd/ovpn-radius.service`), and OpenVPN 2.x example configs.
  - GitHub Actions CI (`ci.yml`) with `-race` tests, cross-compiled downloadable static binaries (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`), and Docker PQC smoke tests.
  - GitHub Actions Release (`release.yml`) publishing multi-platform binaries, `SHA256SUMS.txt`, `systemd` files, and multi-arch GHCR container images.

### Removed
- Removed legacy `src/` SQLite prototype, `/usr/bin/radclient` shell dependency, and all shell scripts.

## [v0.1.0] - Legacy

- Initial Go OpenVPN RADIUS authentication and accounting plugin using SQLite3 and `radclient` (PRs #4, #9, #10, #11).

[v0.2.1]: https://github.com/rakasatria/ovpn-radius/releases/tag/v0.2.1
[v0.2.0]: https://github.com/rakasatria/ovpn-radius/releases/tag/v0.2.0

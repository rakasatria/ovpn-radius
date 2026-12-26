<div align="center">

<h1>ovpn-radius</h1>

<p><strong>Post-Quantum Ready OpenVPN 2.x Community Edition Identity, PKI &amp; Session Control Platform — in One Static Go Binary.</strong></p>

<p>
  <a href="https://github.com/rakasatria/ovpn-radius/actions/workflows/ci.yml"><img src="https://github.com/rakasatria/ovpn-radius/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/rakasatria/ovpn-radius/actions/workflows/release.yml"><img src="https://github.com/rakasatria/ovpn-radius/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="https://github.com/rakasatria/ovpn-radius/releases/latest"><img src="https://img.shields.io/github/v/release/rakasatria/ovpn-radius?color=2563eb&label=release" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/Go-1.24%2B%20%C2%B7%20CGO__ENABLED%3D0-00ADD8?logo=go&logoColor=white" alt="Go 1.24+">
  <img src="https://img.shields.io/badge/PQC-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-7c3aed" alt="Post-Quantum FIPS 203 204 205">
  <img src="https://img.shields.io/badge/Auth-PostgreSQL%20%C2%B7%20RADIUS%20%C2%B7%20LDAP%2FAD-059669" alt="Auth Modes">
  <img src="https://img.shields.io/badge/RFC%205176-Fail--Closed%20DAS-d97706" alt="RFC 5176 Fail-Closed DAS">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/rakasatria/ovpn-radius" alt="License"></a>
</p>

<p>
  <a href="#why-ovpn-radius">Why ovpn-radius</a> ·
  <a href="#key-highlights">Highlights</a> ·
  <a href="#post-quantum-cryptography-pqc-profiles">PQC Profiles</a> ·
  <a href="#web-console-tour">Console Tour</a> ·
  <a href="#quick-start-docker-compose">Quick Start</a> ·
  <a href="#identity-mode-setup-guides">Setup Modes</a> ·
  <a href="#production-deployment-single-static-binary--systemd">Production systemd</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

<p>
  <img src="docs/screenshots/overview.png" alt="ovpn-radius Operations Overview Console" width="100%">
</p>

</div>

> [!TIP]
> **Zero external IdP required to start:** Deploy a complete **Post-Quantum OpenVPN 2.x** gateway with **PostgreSQL local user login** (`local_only`), **1-click `ML-DSA-65 + X25519MLKEM768` PKI**, and **RFC 5176 live disconnect** using only two environment variables: `DATABASE_URL` and `MASTER_KEY`.

---

## Why `ovpn-radius`?

Protect OpenVPN 2.x Community Edition against **Harvest Now, Decrypt Later** quantum threats with native **NIST FIPS 203 / 204 / 205 Post-Quantum Cryptography (PQC)** while replacing fragile bash glue with a single statically compiled Go binary, embedded **shadcn/ui (Zinc) + HTMX** web console (zero CDN), and PostgreSQL-backed encrypted configuration.

| Capability | Legacy OpenVPN Scripts | `ovpn-radius` (Single Go Binary) |
|---|---|---|
| **Quantum-Safe TLS & PKI** | Manual Easy-RSA (RSA/ECDSA) | Built-in **OpenSSL 3.5+ PQC CA**: `ML-DSA-65`/`87`/`44` (FIPS 204), `SLH-DSA` (FIPS 205), hybrid TLS 1.3 `X25519MLKEM768` / `SecP384r1MLKEM1024` (FIPS 203), 2048-bit `tls-crypt`, PQC CRLs & 1-click `.ovpn` generator |
| **Standalone Local Database Login** | Flat files / shell scripts | Built-in **PostgreSQL bcrypt user directory** (`local_only` or chain fallback) — no external RADIUS or LDAP required, with live login self-test, static IPs, and session limits |
| **RADIUS Client & MFA** | Shell-out `radclient` (blocking) | Native Go RFC 2865/2866/2869/3579 client, **Blast-RADIUS (CVE-2024-3596)** `Message-Authenticator` verification, non-blocking deferred `exit 2`, silent `phone_wait` push & `CRV1` code mode |
| **LDAP / AD / OpenLDAP** | External PAM glue | Native verified LDAPS / StartTLS (preferring PQC hybrid TLS 1.3), OpenLDAP & AD nested group checks, live directory search & 1-click user import |
| **Exact `Session-Timeout` & Accounting** | Drifting cron / unaligned timer | Dedicated **deadline-driven expiry scheduler** (independent of `InterimSyncSeconds`), active uptime anchored at `client-connect`, strict **`Start` → `Interim-Update` → `Stop`** ordering |
| **Live Tunnel Disconnect (RFC 5176)** | Best-effort `kill` | Fail-closed UDP `:3799` **RFC 5176 DAS** with IP/CIDR allowlist, replay protection, targeted `client-kill`, **positive `status 3` closure confirmation** before `Disconnect-ACK`, multi-NAS fan-out |
| **Secrets & Configuration** | Scattered `.conf` & plaintext keys | **Only `DATABASE_URL` and `MASTER_KEY` in env** — all settings & PKI private keys stored in PostgreSQL encrypted with **HKDF context-bound AES-256-GCM** |
| **Operations & Deployment** | Fragile bash + SQLite | Zero shell scripts, Cobra + Viper CLI, built-in `preflight` checks, hardened `systemd` drop-ins, Docker multi-arch images, and strict CSP/CSRF web UI |

---

## Key Highlights

### 4 Turnkey Identity Modes

| Mode | Policy Value | External Server Required? | Highlights |
|---|---|---|---|
| **Local Database Only** | `local_only` | None | PostgreSQL bcrypt passwords, static IPs (`Framed-IP`), routes (`Framed-Route`), `Max-Sessions`, exact `Session-Timeout`, live login self-test, auto-provisioned local RFC 5176 DAS |
| **RADIUS Only** | `radius_only` | External RADIUS | Strict zero LDAP/local fallback, `phone_wait` silent push Approve/Deny (65s window) or `CRV1` code mode (exact opaque `State`), Blast-RADIUS `Message-Authenticator` enforcement |
| **LDAP / AD / OpenLDAP Only** | `ldap_only` | LDAPS / StartTLS | Strict zero RADIUS/local fallback, OpenLDAP `groupOfNames`/`posixGroup` & AD nested `memberOf` group checks, live search & 1-click import |
| **Ordered Multi-Backend Chain** | `chain` | Optional | Left-to-right fallback with 1-click presets: `radius,local`, `ldap,local`, or `radius,ldap,local` |

### Exact Deadline `Session-Timeout` & Guaranteed Accounting Order

- **Decoupled Deadline Scheduler**: `ovpn-radius serve` runs an independent deadline-driven `Session-Timeout` enforcer that wakes at the exact authorized `StartTime + SessionTimeout` deadline — **never delayed by `InterimSyncSeconds`** (works even when `InterimSyncSeconds=0` or hot-reloaded after startup).
- **Active Uptime Anchoring**: `StartTime` resets upon `client-connect` activation so slow MFA approvals never cut into a user's authorized tunnel time.
- **Two-Stage Teardown & Single `Stop`**: Issues `client-kill <cid>` with targeted `kill <real_addr>` fallback for OpenVPN `2.6.14`'s delayed `schedule_exit`, holds `pending_terminate_cause = "Session-Timeout"` until `status 3` confirms closure, and atomically transitions `active → stopped` so **exactly one** `Accounting-Stop` is emitted with the accurate `TerminateCause`.
- **Cross-Process Ordering Guarantee**: `SyncInterimSessions` matches strictly `status = 'active'` sessions (`GetLiveSessionByClientID`), updates CIDs via `UpdateSessionOpenVPNCID`, and gates external UDP `Interim-Update` packets on `!acct_start_pending` until `Accounting-Start` receives `Accounting-Response`.

### Fail-Closed RFC 5176 DAS & Role-Separated Admin Console

- **RFC 5176 Dynamic Authorization Server (`UDP :3799`)**: Explicit `AllowedClients` IP/CIDR allowlist (rejects all when empty), `Request-Authenticator` & `Message-Authenticator` verification, `Event-Timestamp` freshness window, bounded replay cache, clean `CoA-NAK` (`405`), and positive `status 3` closure verification before replying `Disconnect-ACK` while all other users stay connected.
- **Dedicated Admin Accounts Console (`/ui/admins`, `/api/admins`)**: Completely separated from VPN Users and general System Setup saves, with monotonic `session_version` immediate invalidation on disable/reset, concurrency-safe self-lockout & last-active-admin protection, legacy case-colliding PostgreSQL admin coexistence (`Sam` + `sam`), and `admin_audit_logs` with visible write-failure alerts.
- **Guided 4-Step Setup Wizard (`/setup`)**: Keyboard-safe Step 1 → Step 4 review gate, atomic `BootstrapFirstAdmin` persistence, prerequisite readiness indicators, zero secret echo on validation errors, and 1-click PQC & Auth Chain presets.

---

## Architecture Diagram

![ovpn-radius Architecture Diagram](radius-diagram.png)

---

## Post-Quantum Cryptography (PQC) Profiles

| Profile | Certificate Signature | TLS 1.3 Key Exchange (`tls-groups`) | Use Case |
|---|---|---|---|
| **Hybrid Recommended** *(Default)* | `ML-DSA-65` *(NIST FIPS 204 Level 3)* | `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1` | Production OpenVPN 2.x + OpenSSL 3.5+ gateways |
| **CNSA 2.0 Max** | `ML-DSA-87` *(NIST FIPS 204 Level 5)* | `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1:X25519` | High-security government / regulated environments |
| **Stateless Hash-Based** | `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-256f` *(FIPS 205)* | `X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1` | Conservative hash-based root / long-lived CA signatures |
| **Classical Fallback** | `ED25519` or `ECDSA-P384` | `X25519:secp384r1:prime256v1` | Legacy OpenVPN clients without OpenSSL 3.5+ |

> [!NOTE]
> All profiles pair with a **2048-bit symmetric `tls-crypt` key** and **`AES-256-GCM:CHACHA20-POLY1305`** data ciphers. First-run Setup includes an optional **Auto-initialize Root CA & `tls-crypt` key** toggle.

---

## Web Console Tour

### Guided 4-Step Setup Wizard (Desktop & `390px` Mobile)

| Desktop (`1440px`) | Mobile (`390px`) |
|---|---|
| ![Initial Setup Page](docs/screenshots/setup.png) | ![Mobile Setup Page](docs/screenshots/mobile-setup.png) |

### Operations Overview (Dark & Light Themes)

| Dark Mode | Light Mode |
|---|---|
| ![Dashboard Overview Dark](docs/screenshots/overview.png) | ![Dashboard Overview Light](docs/screenshots/overview-light.png) |

### Client Detail Page (VPN Toggle, Live Tunnels, RFC 5176 Disconnect, PQC `.ovpn` & Logs)

![Client Detail Page](docs/screenshots/client-detail.png)

### VPN User Management — Disable, Archive & Reactivate

| Active & Disabled Users | Archived Users ("Make Active Again") |
|---|---|
| ![Users Active](docs/screenshots/users.png) | ![Users Archived](docs/screenshots/users-archived.png) |

### Admin Accounts & Live Sessions (Multi-NAS RFC 5176 Disconnect)

| Admin Accounts & Audit Trail | Live Sessions, `Connecting` Tab & RFC 5176 |
|---|---|
| ![Admin Accounts](docs/screenshots/admins.png) | ![Sessions and RFC 5176 Disconnect](docs/screenshots/sessions-rfc5176.png) |

### Post-Quantum PKI & LDAP / Active Directory / OpenLDAP

| PQC Certificates (`ML-DSA` / `SLH-DSA`) | LDAP / AD / OpenLDAP Client |
|---|---|
| ![PQC Certificates](docs/screenshots/pki-pqc.png) | ![LDAP AD OpenLDAP Client](docs/screenshots/ldap.png) |

<details>
<summary><strong>View more mobile (<code>390px</code>) console screenshots</strong></summary>

<br>

| Mobile Overview | Mobile VPN Users |
|---|---|
| ![Mobile Overview](docs/screenshots/mobile-overview.png) | ![Mobile VPN Users](docs/screenshots/mobile-users.png) |

| Mobile Admin Accounts | Mobile Sessions |
|---|---|
| ![Mobile Admin Accounts](docs/screenshots/mobile-admins.png) | ![Mobile Sessions](docs/screenshots/mobile-sessions.png) |

</details>

---

## Security Model: Only 2 Environment Variables

`ovpn-radius` uses **Viper** to load **only two environment variables**:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (e.g. `postgres://ovpn_radius:pass@127.0.0.1:5432/ovpn_radius?sslmode=require`) |
| `MASTER_KEY` | 32-byte random secret (`openssl rand -hex 32`) deriving HKDF context-bound **AES-256-GCM** encryption keys for all secrets & PKI private keys in PostgreSQL, plus portal HMAC session signing keys |

Everything else — identity policies, RADIUS secrets, LDAP bind credentials, RFC 5176 DAS secrets, OpenVPN Management password, PQC CA/server/client keys, and `tls-crypt` key — is encrypted at rest in PostgreSQL and hot-reloaded without restarting.

---

## Quick Start: Docker Compose

```bash
git clone https://github.com/rakasatria/ovpn-radius.git
cd ovpn-radius

# Create .env with ONLY 2 variables
cp .env.example .env
# Generate MASTER_KEY: openssl rand -hex 32

# Start PostgreSQL + ovpn-radius (Portal :8080 + RFC 5176 DAS UDP :3799)
docker compose up -d --build

# Optional: include local OpenLDAP for directory testing
docker compose --profile ldap up -d --build
```

Open **`http://localhost:8080`** to launch the guided 4-step Setup Wizard.

---

## Production Deployment: Single Static Binary + `systemd`

### 1. Build or Download Single Static Binary (No CGO, No Shell Scripts)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ovpn-radius .
sudo install -m 0755 ovpn-radius /usr/local/bin/ovpn-radius
```

Prebuilt static binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` — plus `SHA256SUMS.txt` and all `systemd` / `tmpfiles.d` files — are attached to every [GitHub Release](https://github.com/rakasatria/ovpn-radius/releases/latest).

### 2. Provision Service Account & 2-Variable Env File

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin ovpnradius
sudo mkdir -p /etc/openvpn/plugin /etc/openvpn/pki /var/log/openvpn
sudo cp deploy/systemd/env.example /etc/openvpn/plugin/env
sudo chown root:ovpnradius /etc/openvpn/plugin/env
sudo chmod 0640 /etc/openvpn/plugin/env
sudo chown -R ovpnradius:ovpnradius /etc/openvpn/pki /var/log/openvpn
```

Edit `/etc/openvpn/plugin/env`:
```env
DATABASE_URL=postgres://ovpn_radius:strong_password@127.0.0.1:5432/ovpn_radius?sslmode=require
MASTER_KEY=<output-of-openssl-rand-hex-32>
```

### 3. Install `systemd` Unit & `tmpfiles.d`

Keep `ovpn-radius.service` on `User=ovpnradius` (separate from OpenVPN's `User=openvpn`), sharing `/run/openvpn/server.sock` and `/run/openvpn/tmp` via the `ovpnradius` group:

```bash
sudo cp deploy/systemd/ovpn-radius.service /etc/systemd/system/ovpn-radius.service
sudo cp deploy/systemd/ovpn-radius-tmpfiles.conf /etc/tmpfiles.d/ovpn-radius.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/ovpn-radius.conf
sudo systemctl daemon-reload
sudo systemctl enable --now ovpn-radius
```

### 4. Debian/Ubuntu OpenVPN `LimitNPROC` Sizing & `preflight`

> [!IMPORTANT]
> Debian and Ubuntu ship `openvpn-server@.service` with `LimitNPROC=10`. Because each Go `ovpn-radius auth` hook and detached `auth-worker` spawns multiple Go runtime threads, leaving `LimitNPROC=10` causes `fork/exec ... resource temporarily unavailable` (`EAGAIN`) before any RADIUS, LDAP, or PostgreSQL request runs.

Install the override (`LimitNPROC >= 16 + 10 * max_simultaneous_auths`; minimum `48`, `128` recommended) and verify with `ovpn-radius preflight`:

```bash
sudo mkdir -p /etc/systemd/system/openvpn-server@server.service.d
sudo cp deploy/systemd/openvpn-server-override.conf /etc/systemd/system/openvpn-server@server.service.d/ovpn-radius.conf
sudo systemctl daemon-reload
sudo systemctl restart openvpn-server@server

sudo -u ovpnradius /usr/local/bin/ovpn-radius preflight --tmp-dir /run/openvpn/tmp
```

---

## Identity Mode Setup Guides

### Mode A: Standalone PQC VPN + Local PostgreSQL Database Login *(Zero External IdP)*
1. Open **`http://<host>:8080/setup`**, create your Portal Administrator on **Step 1**.
2. On **Step 2**, select **Authentication policy → `Local Database only (PostgreSQL users & passwords)`**.
   - External RADIUS fields hide automatically; local **RFC 5176 Disconnect (`UDP :3799`)** stays enabled with an auto-generated secret and `127.0.0.1` allowlist for immediate 1-click portal disconnects.
3. On **Step 3**, select a **Post-Quantum Security Profile** (e.g., **Hybrid Recommended `ML-DSA-65 + ML-KEM-768`**) and leave **Initialize Root CA & 2048-bit `tls-crypt` key automatically** checked.
4. Review on **Step 4** and click **Complete setup & sign in**.
5. Under **VPN Users** → **+ Add VPN user**, choose **`Local (PostgreSQL)`**, set a password, optional static IP (`10.8.0.50`), `Session-Timeout`, and `Max Sessions`. Test immediately via **Test Local Database VPN Login**.
6. Open the user's detail page → **+ Issue Cert** → download `<username>.ovpn` and connect with OpenVPN 2.x.

### Mode B: RADIUS Push MFA (`phone_wait`) or OTP (`code`) — Strict `radius_only`
1. On **Step 2**, choose **`RADIUS only (external MFA / push / code, no fallback)`**.
2. Configure **Auth (`host:1812`)**, **Acct (`host:1813`)**, shared secrets, and **MFA experience**:
   - **`Approve on phone` (`phone_wait`)**: Set decision timeout to `65` seconds (matches 60s push window + OpenVPN `hand-window 70`). Clients wait silently after username + password with no OTP/OK prompt.
   - **`Verification code` (`code`)**: Uses OpenVPN `CRV1` dynamic challenge preserving exact opaque RADIUS `State` bytes.
3. Enable **RFC 5176 DAS (`UDP :3799`)** and set explicit **Allowed client IPs / CIDRs** (fail-closed when empty).

### Mode C: LDAP / Active Directory / OpenLDAP (`ldap_only`)
1. On **Step 2**, choose **`LDAP / AD / OpenLDAP only (no fallback)`** and complete the wizard.
2. Open **LDAP / AD Client**, click the **OpenLDAP** or **Active Directory** preset, configure your verified `ldaps://` URL, bind DN/password, search base, and required VPN group DN.
3. Click **Save** → **Test Bind** → **Search Directory** to import users in one click.

### Mode D: Ordered Multi-Backend Chain (`chain`)
1. On **Step 2**, choose **`Ordered chain (RADIUS / LDAP / Local Database)`**.
2. Click a 1-click preset (**RADIUS → Local**, **LDAP → Local**, or **All 3**) or enter a comma-separated sequence. Backends are evaluated left-to-right; first verified acceptance wins.

---

## OpenVPN 2.x Community Edition Configuration

Export your PQC CA, server cert/key, `tls-crypt.key`, and CRL from **PQC Certificates → Export to OpenVPN Dir** (or `ovpn-radius pki export /etc/openvpn/pki`), then configure `/etc/openvpn/server/server.conf` (template in [`deploy/openvpn/server.conf.example`](deploy/openvpn/server.conf.example)):

```conf
port 1194
proto udp
dev tun
topology subnet
server 10.8.0.0 255.255.255.0

# Post-Quantum PKI (ML-DSA-65) & Hybrid TLS 1.3 Key Exchange (X25519MLKEM768)
ca /etc/openvpn/pki/ca.crt
cert /etc/openvpn/pki/server.crt
key /etc/openvpn/pki/server.key
dh none
tls-crypt /etc/openvpn/pki/tls-crypt.key
crl-verify /etc/openvpn/pki/crl.pem
remote-cert-tls client
tls-version-min 1.3
tls-groups X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512

# Single-Binary OpenVPN 2.x Deferred Auth & Accounting Hooks
script-security 2
tmp-dir /run/openvpn/tmp
hand-window 70
auth-user-pass-verify "/usr/local/bin/ovpn-radius auth" via-file
client-connect "/usr/local/bin/ovpn-radius acct"
client-disconnect "/usr/local/bin/ovpn-radius stop"

# OpenVPN Management Interface (Required for RFC 5176 Disconnect & Exact Session-Timeout)
management /run/openvpn/server.sock unix
management-client-group ovpnradius
```

`auth_pending_file` is intentionally left empty (0 bytes) across RADIUS `phone_wait`, RADIUS `code` (`CRV1`), `ldap_only`, and `local_only` flows so OpenVPN `2.6.14` / `2.7.x` never rejects an unsupported pending method against client `IV_SSO`. Workers open pre-created OpenVPN files strictly without `O_CREATE`, watch for handshake cancellation, and discard late approvals with zero leftover temp files or orphaned session rows.

---

## RFC 5176 Disconnect-Message (CLI & FreeRADIUS)

```bash
# Built-in CLI (reads encrypted DAS secret from PostgreSQL when --secret is omitted)
ovpn-radius disconnect --target 127.0.0.1:3799 --user alice
ovpn-radius disconnect --target 10.10.10.123:3799 --session-id 6d2a49f1-... --framed-ip 10.8.0.50

# FreeRADIUS radclient
echo "User-Name=alice,Acct-Session-Id=6d2a49f1-...,Framed-IP-Address=10.8.0.50" | \
  radclient -x 10.10.10.123:3799 disconnect s3cr3t
```

---

## CLI Reference

```text
ovpn-radius [command]

Commands:
  serve       Start HTMX Web Portal (:8080), RFC 5176 DAS listener (UDP :3799),
              deadline-driven Session-Timeout enforcer, and Interim-Update syncer
  auth        OpenVPN auth-user-pass-verify hook (RADIUS / LDAP / AD / Local PostgreSQL)
  acct        OpenVPN client-connect hook (validated static IP/routes + Accounting-Start)
  stop        OpenVPN client-disconnect hook (correlated Accounting-Stop with octets/cause)
  disconnect  Send an RFC 5176 Disconnect-Request to an OpenVPN NAS DAS listener
  pki         Manage PQC (ML-DSA / SLH-DSA) CA, server/client certs, CRL & .ovpn profiles
  migrate     Run additive PostgreSQL schema migrations
  preflight   Verify RLIMIT_NPROC, env perms, DB, tmp-dir, management socket & PQC support
  env         Print sanitized OpenVPN hook environment variables
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `fork/exec ... resource temporarily unavailable` | Debian/Ubuntu `openvpn-server@` `LimitNPROC=10` | Install `deploy/systemd/openvpn-server-override.conf` (`LimitNPROC=128`, `TasksMax=128`) and run `ovpn-radius preflight` |
| `env file ... is world-accessible` | Mode `0644` on `/etc/openvpn/plugin/env` | Run `sudo chown root:ovpnradius /etc/openvpn/plugin/env && sudo chmod 0640 /etc/openvpn/plugin/env` |
| `OpenSSL PQC: Classical only` | System OpenSSL `< 3.5` | Upgrade to OpenSSL 3.5+ for `ML-DSA`/`SLH-DSA`/`ML-KEM`, or select `ED25519` / `ECDSA-P384` fallback |
| Local DB users rejected on VPN | Active `AuthPolicy` is `radius_only` or `ldap_only` | Switch **Authentication policy** to `local_only` or `chain` (e.g. `radius,local`) in **System Setup** |
| RFC 5176 Disconnect returns `NAK 504` | OpenVPN management socket unreachable or client still active | Verify `management-client-group ovpnradius`, socket permissions, and run `ovpn-radius preflight` |

---

## Development & Testing

```bash
go vet ./...
umask 077 && go test -count=1 -race ./...
```

CI/CD pipelines live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`-race` tests, cross-compiled static binaries, `systemd` & `tmpfiles.d` bundle, Docker PQC smoke test) and [`.github/workflows/release.yml`](.github/workflows/release.yml) (multi-arch GitHub Releases & GHCR images on `v*.*.*` tags).

## License

See [LICENSE](LICENSE).

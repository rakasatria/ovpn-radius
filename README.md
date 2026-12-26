# ovpn-radius

A **single-binary** Go solution for **[OpenVPN 2.x Community Edition (latest)](https://openvpn.net/community/)** providing:

- **Native Go RADIUS Client (RFC 2865 / 2866 / 2869 / 3579)** — zero `radclient` shell-out, strict Blast-RADIUS (CVE-2024-3596) Response-Authenticator & `Message-Authenticator` verification, **non-blocking deferred authentication** (`exit 2`, `auth_control_file`, `auth_pending_file`, `auth_failed_reason_file`), **`phone_wait` Push MFA UX** (username + password, then tap Approve/Deny on phone — no OTP/OK prompt, 65s aligned decision window), separate **`code` mode** (`Access-Challenge` preserving exact opaque `State` via OpenVPN `CRV1`), strict **`radius_only` policy** (no LDAP/local fallback), consistent `Acct-Session-Id` across Start/Interim/Stop, and real tunnel **`Session-Timeout`** enforcement
- **Strict RFC 5176 Dynamic Authorization Server (DAS, UDP `:3799`)** — fail-closed explicit `AllowedClients` allowlist, Request-Authenticator & `Message-Authenticator` verification, `Event-Timestamp` freshness & bounded replay cache, NAKs unsupported `CoA-Request` (`405`), kills only the matching live OpenVPN tunnel via Management Interface, **confirms tunnel closure before sending `Disconnect-ACK`** (other users stay connected), sends `Accounting-Stop` (`Admin-Reset`), and supports **multi-NAS fan-out disconnect**
- **LDAP / Active Directory / OpenLDAP Client** — LDAPS & StartTLS (preferring PQC hybrid `X25519MLKEM768`), service-account search + user bind or direct DN/UPN bind, OpenLDAP `groupOfNames`/`posixGroup` & Active Directory nested `memberOf` group authorization, live directory search & 1-click user import (bypassed completely under `radius_only`)
- **Post-Quantum Cryptography (PQC) PKI & `.ovpn` Generator** — OpenSSL 3.5+ native **NIST FIPS 204 (`ML-DSA-65`, `ML-DSA-87`, `ML-DSA-44`)** & **FIPS 205 (`SLH-DSA`)** certificates (with Ed25519 / ECDSA P-384 fallback), quantum-safe 2048-bit `tls-crypt`, PQC-signed CRLs, and downloadable `.ovpn` profiles configured for **TLS 1.3 hybrid `X25519MLKEM768`**, `AES-256-GCM`, and `hand-window 70`
- **shadcn/ui (Zinc) + HTMX Go `html/template` Admin Portal & Built-in Setup UI** — zero CDN dependencies, dark/light theme toggle, strict CSP (`script-src 'self'`), CSRF/origin checks, PostgreSQL-backed user management with **Active / Disable / Archive / Make Active Again**, comprehensive per-client detail page (VPN toggle, live tunnels, confirmed RFC 5176 Disconnect, PQC `.ovpn` issuance/revocation, connection history, and zero-secret audit logs)
- **Zero-Sprawl Configuration (Only 2 Environment Variables)** — only `DATABASE_URL` and `MASTER_KEY` are stored in the environment; **all configuration is saved in PostgreSQL** via the Web UI Setup page, with every secret & PKI private key encrypted at rest using **HKDF context-bound AES-256-GCM** derived from `MASTER_KEY`
- **Cobra + Viper CLI** & **Single Static Binary** — no shell scripts required, ready for **systemd** and **Docker / Container** deployments

---

## Architecture Diagram

![ovpn-radius Architecture Diagram](radius-diagram.png)

---

## Portal UI Screenshots

### Initial Setup Page (All Config Saved in PostgreSQL)
On first launch, `ovpn-radius` opens `/setup`. Only `DATABASE_URL` and `MASTER_KEY` live in the environment — admin credentials, RADIUS Auth/Acct/DAS endpoints, OpenVPN Management, and PQC PKI defaults are all configured in the UI and encrypted at rest in PostgreSQL.

![Initial Setup Page](docs/screenshots/setup.png)

### Dashboard Overview
![Dashboard Overview](docs/screenshots/overview.png)

### Comprehensive Client Detail Page (Enable/Disable VPN, Live Tunnels, RFC 5176 Disconnect, PQC `.ovpn`, History & Logs)
Click any client to manage their VPN access status, edit static IP & timeout policies, inspect live tunnels, send an immediate RFC 5176 Disconnect, issue/download/revoke PQC `.ovpn` certificates, and audit connection history & authentication logs.

![Client Detail Page](docs/screenshots/client-detail.png)

### User Management — Disable, Archive & Make Active Again
Users can be disabled or archived (automatically disconnecting active VPN sessions via RFC 5176) without losing history, and restored back to active at any time from the **Archived** view.

| Active & Disabled Users | Archived Users ("Make Active Again") |
|---|---|
| ![Users Active](docs/screenshots/users.png) | ![Users Archived](docs/screenshots/users-archived.png) |

### Active Sessions & Multi-NAS RFC 5176 Disconnect
![Sessions and RFC 5176 Disconnect](docs/screenshots/sessions-rfc5176.png)

### Post-Quantum Cryptography (PQC) Certificates (ML-DSA-65 / ML-DSA-87 / SLH-DSA)
![PQC Certificates](docs/screenshots/pki-pqc.png)

### LDAP / Active Directory / OpenLDAP Client
![LDAP AD OpenLDAP Client](docs/screenshots/ldap.png)

---

## Security Model: Only 2 Environment Variables

`ovpn-radius` uses **Viper** to load **only two environment variables**:

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection URL (e.g. `postgres://ovpn_radius:pass@127.0.0.1:5432/ovpn_radius?sslmode=require`) |
| `MASTER_KEY` | 32-byte random secret (`openssl rand -hex 32`) used to derive AES-256-GCM encryption keys for all secrets in PostgreSQL (RADIUS shared secrets, LDAP bind password, OpenVPN management password, PQC CA/server/client private keys, `tls-crypt` key) and portal session signing keys |

Everything else is configured via the Web Portal (`/setup` and `/ui/setup`), stored in PostgreSQL, and hot-reloaded without restarting.

---

## Quick Start: Container (Docker / Compose)

```bash
git clone https://github.com/rakasatria/ovpn-radius.git
cd ovpn-radius

# Create .env with ONLY 2 variables
cp .env.example .env
# Edit .env and set a random MASTER_KEY (e.g. openssl rand -hex 32)

# Start PostgreSQL + ovpn-radius (Portal :8080 + RFC 5176 DAS UDP :3799)
docker compose up -d --build

# Optional: include a local OpenLDAP server for testing
docker compose --profile ldap up -d --build
```

Open **`http://localhost:8080`** — you will be redirected to `/setup` to create your admin account and configure RADIUS, OpenVPN, and PQC PKI.

---

## Production Deployment: Single Binary + systemd

### 1. Build Single Static Binary (No CGO, No Shell Scripts)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ovpn-radius .
sudo install -m 0755 ovpn-radius /usr/local/bin/ovpn-radius
```

### 2. Create User & 2-Variable Environment File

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

### 3. Install & Start systemd Service

Keep `ovpn-radius.service` on its dedicated `User=ovpnradius` UID (separate from OpenVPN's `User=openvpn`), sharing `/run/openvpn/server.sock` and `/run/openvpn/tmp` via the `ovpnradius` group:

```bash
sudo cp deploy/systemd/ovpn-radius.service /etc/systemd/system/ovpn-radius.service
sudo cp deploy/systemd/ovpn-radius-tmpfiles.conf /etc/tmpfiles.d/ovpn-radius.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/ovpn-radius.conf
sudo systemctl daemon-reload
sudo systemctl enable --now ovpn-radius
sudo systemctl status ovpn-radius
```

### 4. Debian/Ubuntu OpenVPN `LimitNPROC` Sizing & Preflight Check

Debian and Ubuntu ship `openvpn-server@.service` with `LimitNPROC=10`. Because each Go `ovpn-radius auth` hook and detached `auth-worker` spawns multiple Go runtime threads, leaving `LimitNPROC=10` (especially if services share a UID) causes `fork/exec ... resource temporarily unavailable` (`EAGAIN`) before any RADIUS or LDAP packet is sent.

Install the instance drop-in override (`LimitNPROC >= 16 + 10 * max_simultaneous_auths`; minimum `48`, `128` recommended):

```bash
sudo mkdir -p /etc/systemd/system/openvpn-server@server.service.d
sudo cp deploy/systemd/openvpn-server-override.conf /etc/systemd/system/openvpn-server@server.service.d/ovpn-radius.conf
sudo systemctl daemon-reload
sudo systemctl restart openvpn-server@server

# Verify host limits, tmp-dir permissions, management socket group access, DB, and PQC readiness
sudo -u ovpnradius /usr/local/bin/ovpn-radius preflight --tmp-dir /run/openvpn/tmp
```

---

## OpenVPN Community Edition (PQC) Setup

1. Open the Portal (`http://<host>:8080`) and complete **Setup**.
2. Go to **PQC Certificates** → **Initialize PQC Root CA** (`ML-DSA-65`, NIST FIPS 204) → **Issue Server Certificate** → click **Export to OpenVPN Dir** (or run `ovpn-radius pki export /etc/openvpn/pki`).
3. Configure `/etc/openvpn/server/server.conf` using [`deploy/openvpn/server.conf.example`](deploy/openvpn/server.conf.example):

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
tls-version-min 1.3
tls-groups X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA512

# Single-binary OpenVPN 2.x Deferred Auth & Accounting Hooks
script-security 2
hand-window 70
auth-user-pass-verify "/usr/local/bin/ovpn-radius auth" via-file
client-connect "/usr/local/bin/ovpn-radius acct"
client-disconnect "/usr/local/bin/ovpn-radius stop"

# OpenVPN Management Interface (for RFC 5176 Disconnect, status 3 & Session-Timeout)
management 127.0.0.1 7505
```

> **OpenVPN 2.x Client Support & Limits:**
> - **OpenVPN 2.x (2.6.14 / 2.7.x)**: Uses standard silent deferred `auth-user-pass-verify` (`exit 2`, `auth_control_file`, `auth_failed_reason_file`). `auth_pending_file` is intentionally left empty (0 bytes) across RADIUS `phone_wait`, RADIUS `code` (`CRV1`), and `LDAP-only` flows so OpenVPN never rejects a blank pending method against client `IV_SSO`, and `hand-window 70` covers a 60s push approval window without OTP/OK prompts.
> - **Deferred File & Session Lifecycle**: `ovpn-radius` writes only to existing OpenVPN-owned `auth_control_file` / `auth_failed_reason_file` (never `O_CREATE`), watches for handshake cancellation, and records `Authorized` (`auth_logs`), `Connecting` (pre-tunnel `sessions` row purged after 120s TTL or aborted `client-disconnect`), and `Active` (live tunnel with `Accounting-Start`). Late approvals after client cancellation are discarded with zero leftover files or session rows.
> - **PQC (`ML-DSA-65` + `X25519MLKEM768`)**: Requires OpenVPN 2.x linked against OpenSSL 3.5+. Legacy clients without OpenSSL 3.5 can be issued `ED25519` or `ECDSA-P384` certificates from the same portal while keeping `tls-crypt` and `AES-256-GCM`.
> - **Important**: Automated tests verify protocol, file-lifecycle, DAS confirmation, LDAP-only, and browser behaviors locally with synthetic fixtures; real mobile phone push approval and live OpenVPN 2.6.14 / 2.7.x + OpenLDAP 2.6.10 tunnel tests must still be re-run in staging with the new `0.2.1` binary.

---

## Step-by-Step How-To Guide

### 1. How to Configure RADIUS Push MFA (`phone_wait`) or OTP (`code`) in Setup

1. Start `ovpn-radius` (via Docker Compose or systemd) with **only** `DATABASE_URL` and `MASTER_KEY` set, then open **`http://<host>:8080/setup`** (or **Setup (DB Config)** in the sidebar later).
2. In **2. NAS Identity & Authentication Policy**:
   - Set **NAS-Identifier** (e.g., `OpenVPN-CE-01`) and **NAS-IP-Address** (your OpenVPN server IP).
   - Select **Authentication Policy** → **`RADIUS Only (No LDAP / Local fallback)`** to guarantee zero fallback to LDAP or local PostgreSQL passwords.
   - Optionally check **Require VPN user to be explicitly enabled in Portal** so disabled/archived users are blocked before RADIUS is contacted.
3. In **3. External RADIUS Client, MFA & RFC 5176 DAS**:
   - Enable **External RADIUS Client** and fill in Auth (`<radius-host>:1812`), Acct (`<radius-host>:1813`), and their shared secrets.
   - **Primary Push UX (`phone_wait`)**: Select **`phone_wait (Push Approve/Deny on Phone, No OTP/OK)`** and set **RADIUS Auth Decision Timeout** to **`65`** seconds (matches a 60s phone push + OpenVPN `hand-window 70`).
   - **Separate OTP Mode (`code`)**: Select **`code (Access-Challenge + Exact State + OpenVPN CRV1)`** if you want clients prompted for a one-time code with opaque RADIUS `State` preserved.
   - Enable **RFC 5176 Disconnect-Message Listener (DAS, UDP 3799)**, set the DAS shared secret, and enter **DAS Explicit Allowed Client IPs / CIDRs** (e.g., `127.0.0.1, <radius-server-ip>` — required because DAS is fail-closed).
4. Click **Complete Setup & Enter Portal**. All secrets are encrypted at rest in PostgreSQL using HKDF context-bound AES-256-GCM.

### 2. How to Issue PQC Certificates & Configure OpenVPN 2.x

1. Go to **PQC Certificates** → **Initialize PQC Root CA** (choose **`ML-DSA-65`** for OpenSSL 3.5+ PQC, or **`ED25519`** for legacy clients).
2. Click **+ Issue New PQC Server or Client Certificate** → select **OpenVPN Server Certificate** → set Common Name & SANs (e.g., `vpn.example.com, 10.10.10.123`).
3. Click **Export to OpenVPN Dir** (or run `ovpn-radius pki export /etc/openvpn/pki`) to write `ca.crt`, `server.crt`, `server.key`, `tls-crypt.key`, and `crl.pem`.
4. Go to **Logs & Server Conf**, click **Copy Config**, save it to `/etc/openvpn/server/server.conf`, and restart OpenVPN:
   ```bash
   sudo systemctl enable --now openvpn-server@server
   ```

### 3. How to Enable a User, Download `.ovpn`, and Connect on OpenVPN 2.x

1. Go to **VPN Users** → **+ Add New VPN User** (or import from **LDAP / AD Client** → **Search Directory** → **Import**).
2. Click the user's **username** or **Details** to open their **Client Detail** page:
   - Use **Enable VPN / Disable VPN / Archive / Make Active Again** in the top-right action bar.
   - Under **Client PQC Certificates & `.ovpn`**, click **+ Issue PQC Cert** and then **`.ovpn`** to download `<username>.ovpn` (preconfigured with `tls-version-min 1.3`, `X25519MLKEM768`, `hand-window 70`, and inline `ca`/`cert`/`key`/`tls-crypt`).
3. Import `<username>.ovpn` into an **OpenVPN 2.x (latest)** client (OpenVPN 2.6+/2.7+ CLI, OpenVPN GUI, Tunnelblick, or OpenVPN Connect v3+):
   ```bash
   openvpn --config alice.ovpn
   ```
   - **In `phone_wait` mode**: Enter username + password → the client waits silently (no OTP or OK prompt) → tap **Approve** or **Deny** on the enrolled phone.
   - **In `code` mode**: Enter username + password → the client prompts for the dynamic `CRV1` code → enter the code (never appended to the password).

### 4. How to Audit Sessions & Confirm RFC 5176 Disconnect

1. Open **Sessions & RFC 5176** (or the user's **Client Detail** page) to inspect live tunnels (`Acct-Session-Id`, VPN IP, real IP, start time, traffic counters, and safe audit logs).
2. Click **Disconnect (RFC 5176)** on a single session (or **Disable VPN** / **Archive** on a user) to send a signed `Disconnect-Request` to UDP `:3799`.
3. `ovpn-radius` kills **only** the matching live OpenVPN tunnel, confirms via Management `status 3` that the tunnel is gone, sends RADIUS `Accounting-Stop` (`Admin-Reset`), and displays **`Disconnect-ACK`** while all other connected users stay online.

---

## RFC 5176 Disconnect-Message (Strict Fail-Closed DAS)

The `ovpn-radius serve` daemon listens on **UDP `:3799`** as a fail-closed RFC 5176 Dynamic Authorization Server (DAS):

- Enforces explicit `AllowedClients` IP/CIDR allowlist (rejects all traffic when empty)
- Verifies Request-Authenticator & `Message-Authenticator` (RFC 3579)
- Enforces `Event-Timestamp` freshness window and bounded packet replay cache
- Explicitly rejects unsupported `CoA-Request` (`405 Unsupported-Service`)
- Validates `NAS-IP-Address` / `NAS-Identifier` (`Error-Cause 403` on mismatch)
- Matches sessions strictly by `Acct-Session-Id`, `User-Name`, and `Framed-IP-Address` (`402` if missing, `503` if unknown)
- Executes `client-kill <cid>` / `kill` on OpenVPN Management and **confirms the tunnel is gone via `status 3`** before returning `Disconnect-ACK` (returns `Disconnect-NAK` `504` if still active; other users stay connected)
- Updates PostgreSQL (`status = stopped`, `terminate_cause = Admin-Reset`) and sends `Accounting-Stop` to external RADIUS Accounting

### CLI Disconnect Example

```bash
ovpn-radius disconnect --target 127.0.0.1:3799 --user alice
ovpn-radius disconnect --target 10.10.10.123:3799 --session-id 6d2a49f1-... --framed-ip 10.8.0.50
```

Or trigger from FreeRADIUS (`radclient`):

```bash
echo "User-Name=alice,Acct-Session-Id=6d2a49f1-...,Framed-IP-Address=10.8.0.50" | \
  radclient -x 10.10.10.123:3799 disconnect s3cr3t
```

---

## CLI Reference

```text
ovpn-radius [command]

Commands:
  serve       Start HTMX Web Portal (:8080), RFC 5176 DAS listener (UDP :3799), and Interim Syncer
  auth        OpenVPN auth-user-pass-verify hook (RADIUS / LDAP / AD / Local PostgreSQL)
  acct        OpenVPN client-connect hook (dynamic static IP/routes + RADIUS Accounting-Start)
  stop        OpenVPN client-disconnect hook (RADIUS Accounting-Stop with octets & duration)
  disconnect  Send an RFC 5176 RADIUS Disconnect-Request packet to an OpenVPN NAS DAS listener
  pki         Manage Post-Quantum (ML-DSA / SLH-DSA) CA, Server/Client certs, CRL & .ovpn profiles
  migrate     Run PostgreSQL schema migrations
  preflight   Verify RLIMIT_NPROC, env file, database, OpenVPN tmp-dir, management socket, and PQC readiness
  env         Print sanitized OpenVPN hook environment variables
```

---

## Development & Testing

```bash
go vet ./...
go test -v -race ./...
```

GitHub Actions workflows are included in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (tests, race detector, cross-compilation, Docker PQC smoke test) and [`.github/workflows/release.yml`](.github/workflows/release.yml) (multi-arch binaries + GHCR container image on `v*.*.*` tags).

## License

See [LICENSE](LICENSE).

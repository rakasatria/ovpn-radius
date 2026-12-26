# Changelog

All notable changes to `ovpn-radius` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

[v0.2.0]: https://github.com/rakasatria/ovpn-radius/releases/tag/v0.2.0

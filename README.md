<div align="center">

# SENTINEL — Evidence-Driven Security Operations

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Pydantic-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-operator_dashboard-000000?logo=nextdotjs&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-local_first-003B57?logo=sqlite&logoColor=white)
![Status](https://img.shields.io/badge/status-pre--production_v0.1.0-orange)

[Architecture](#architecture) · [Quick start](#quick-start--linuxmacos-python-311-nodejs-22) · [Challenges](#engineering-challenges-and-how-we-solved-them) · [Roadmap](#roadmap) · [Limits](#security-and-operational-limits)

</div>

**Standalone · Local-first · Zero mandatory paid subscriptions · Pre-production v0.1.0**

> **Implementation status:** a functioning local security event ingestion and detection core, operator dashboard source, and automated backend tests. **Not yet a complete SOC, EDR, antivirus, firewall, commercial security replacement, attacker-tracing tool or offensive platform.** No claim of enterprise certification or live network protection is made.

SENTINEL explores how security telemetry, deterministic rules, traceable incident evidence and constrained AI-assisted investigation can evolve into a verifiable defense platform. This initial release deliberately has **no destructive, retaliatory or live network enforcement features**.

## What is actually implemented

| Module | Status | Evidence |
| --- | --- | --- |
| HMAC-authenticated sensor ingestion | Implemented | `backend/sentinel/app.py`, signed requests and tests |
| Replay resistance + size/schema limits | Implemented | `backend/tests/test_api.py` |
| Failed-login burst detection | Implemented | `backend/sentinel/detection.py` |
| Network-denied burst, malware indicator and denied elevation rules | Implemented | Deterministic rules and tests |
| Alert/evidence correlation | Implemented | `/api/v1/alerts/{id}/evidence` |
| HMAC-linked local audit and integrity checking | Implemented with documented limitations | `backend/sentinel/audit.py` |
| Authenticated read-only APIs | Implemented | `/api/v1/overview`, `/alerts`, `/events` |
| Premium operator dashboard | Source provided; frontend build **not locally verified** | `frontend/app` |
| Live Wazuh/Suricata/endpoint adapters | **Not implemented** | Planned |
| Automated blocking, network protection or honeypots | **Not implemented** | Planned with approval gates |
| AI-powered investigation and threat graph | **Not implemented** | Planned |

## Architecture

```mermaid
flowchart TD
    S[Lab sensor / event emitter<br/>future: approved endpoints] -->|timestamp + 32-hex nonce + body SHA-256<br/>HMAC-SHA256 signature| I[FastAPI signed ingestion<br/>schema validation · bounded payloads · replay check]
    I --> DB[(SQLite default<br/>PostgreSQL optional)]
    DB --> E[Security events]
    E --> D[Deterministic detection rules<br/>login bursts · network denials · malware IOC · denied elevation]
    D --> A[Alerts → evidence links]
    E & A --> AU[HMAC-chained local audit]
    DB --> R[Bearer-protected read-only APIs]
    R --> UI[Next.js operator dashboard]
    AU --> INT[/audit/integrity check/]
```

Full rationale: [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security policy](SECURITY.md)

## Quick start — Linux/macOS (Python 3.11+, Node.js 22+)

**1. Create credentials.** Copy the template into `.env`, then replace all three secrets with the generated output (keep the database/origin lines).

```bash
cp .env.example .env
python3 backend/scripts/generate_keys.py
# Edit .env: replace the three placeholder values with output above.
# Protect .env, do not commit it.
```

**2. Start the backend.** The provided local SQLite backend starts without Docker or a hosted database.

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
cd ..
set -a; source .env; set +a
cd backend
uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
```

Open a second terminal **with the project environment loaded**:

```bash
cd sentinel-security-platform
set -a; source .env; set +a
python3 backend/scripts/send_demo_events.py
```

Five signed, synthetic login failures from reserved example IP `198.51.100.42` will create **one real deterministic alert**. This script never sends exploit traffic or contacts that documentation IP; it sends JSON to your own localhost server.

**3. Launch the dashboard** (Node.js required; frontend dependencies must be installed from npm):

```bash
cd frontend
npm install
npm run dev
# Open http://localhost:3000, enter SENTINEL_OPERATOR_TOKEN from .env
```

The operator token stays in tab memory and must be re-entered after reload. The web app fetches observed data; it does not manufacture alerts or inflate metrics.

### Windows PowerShell alternative

Create the venv with `py -m venv .venv` and activate with `.venv\Scripts\Activate.ps1`. Set environment variables using `$env:SENTINEL_OPERATOR_TOKEN=...`, `$env:SENTINEL_AUDIT_KEY=...`, `$env:SENTINEL_SENSOR_KEYS='{"lab-sensor-1":"..."}'` in the backend terminal before running `uvicorn`. Repeat the sensor variable in the demo sender terminal. `.env` is not auto-loaded by Python.

## Backend test suite

```bash
cd backend
python -m pip install -e '.[test]'
python -m pytest -q
```

Tests use isolated temporary SQLite databases and random event nonces. They require no cloud credentials. CI runs backend tests and attempts frontend type checks and build separately.

## Operator API (localhost only)

- `GET /api/v1/health`: non-sensitive health status.
- `POST /api/v1/events`: HMAC-signed sensor ingestion, HTTP 202.
- `GET /api/v1/overview`, `/api/v1/events`, `/api/v1/alerts`: bearer-protected read-only telemetry.
- `GET /api/v1/alerts/{id}/evidence`: verified event references for a rule match.
- `GET /api/v1/audit/integrity`: local HMAC-chain integrity check.

Sensor signing algorithm: `HMAC_SHA256(sensor_secret, UTF8(sensor_id + "\\n" + unix_seconds + "\\n" + hex_32_nonce + "\\n" + SHA256_HEX(raw_body)))`, hex-encoded lowercase. Header names: `X-Sentinel-Sensor`, `X-Sentinel-Timestamp`, `X-Sentinel-Nonce`, `X-Sentinel-Signature`. Clock tolerance ±120 seconds. Payload limit 8 KiB. Sender identifiers are enrolled through private environment configuration in v0.1.

## Engineering challenges and how we solved them

| # | Challenge | How we solved it |
| --- | --- | --- |
| 1 | **Forged or replayed sensor events** | Each request is signed with HMAC-SHA256 over the sensor ID, timestamp, a unique nonce and the body hash. Nonces are retained (backup-gated and audited) to block replay, and sensors are **pinned to approved assets**. |
| 2 | **Tampered evidence being trusted silently** | Persisted event payloads are bound into the **signed audit chain**, and the API **fails closed at startup** when it detects compromised evidence. Tests cover alert tampering and broken evidence links. |
| 3 | **Ingestion flooding and scan abuse** | A rate bound on sensor ingest, plus scan concurrency limits and a rolling request budget for integrity scans. |
| 4 | **Not knowing when a sensor went quiet** | Signed heartbeats and gap-aware sensor coverage reporting. |
| 5 | **Exporting evidence without destroying it** | A non-destructive, **sealed** evidence export with integrity tests. |
| 6 | **Running safely as a Linux service** | A hardened systemd unit with a private signing-key file, qualified in CI with the **real systemd parser**, plus an offline host preflight and an isolated recovery drill. |
| 7 | **Supply-chain trust** | Pinned GitHub Actions, reviewed Python 3.12 constraints, a committed frontend lockfile with verified checksums, and online dependency audits as required jobs (including a patched PostCSS). |
| 8 | **A dashboard that only looked like it worked** | Real Chromium tests for roles, login, mobile layout and genuine keyboard activation against the real FastAPI contract. |

## Branches and development workflow

Work is versioned per increment (`…-v009` to `…-v034`):

| Prefix | Purpose |
| --- | --- |
| `feature/*` | Sensor enrolment, heartbeats, systemd service, evidence export, rate bounds |
| `security/*` | Integrity probes, scan admission, dependency audits |
| `test/*` | Browser contracts, Linux host qualification, release candidates |
| `fix/*`, `chore/*`, `ci/*` | Fail-closed fixes, supply-chain constraints, CI gates |
| `diag/*` | Temporary diagnostics (deleted after use) |

## Roadmap

**Done (on main or in versioned branches)**
- [x] Signed ingestion, replay resistance and deterministic detections
- [x] Alert-to-evidence correlation and an HMAC-chained audit
- [x] Sensor heartbeats, asset pinning, sealed export, hardened systemd service
- [x] Real-browser dashboard tests and supply-chain gates

**Next**
- [ ] Merge the v0.9 to v0.34 increments into `main` as one qualified release
- [ ] Wazuh and Suricata adapters with real agent enrolment
- [ ] OIDC and MFA operator access with tenant-aware isolation

**Later**
- [ ] Evidence graph and threat-intelligence enrichment
- [ ] Resource-bounded local AI analyst (advisory only)
- [ ] Approved defensive controls with audited rollback

## Technology choices

- **Next.js / React / TypeScript**, bespoke editorial-dark design system and Lucide icons.
- **Python / FastAPI / Pydantic**, typed strict HTTP contracts.
- **SQLAlchemy + SQLite for local operation**; PostgreSQL driver supported but production concurrency/migrations not yet qualified.
- **Pytest and GitHub Actions** for regression checks.
- No mandatory hosted AI service, payment API, commercial SOC vendor or paid account.

## Security and operational limits

**Do not connect unreviewed production devices or expose these endpoints publicly.** This proof of concept has no MFA, real endpoint agent, network packet capture, advanced rate limiting, key lifecycle, robust multitenant isolation, independent tamper-proof audit storage, background queue or high-availability architecture. The audit chain is not proof against full DB/key compromise. The open-core server currently assumes single-process local deployment. Review [the threat model](docs/THREAT_MODEL.md) for additional gaps.

## Planned, not implemented

Network sensor adapters and real agent enrollment; evidence graph and threat-intelligence enrichment; resource-bounded local AI analyst; tenant-aware OIDC/MFA access; approved defensive controls and audited rollback; robust storage and migration strategies; a consent-based offensive-security testing laboratory.

### Portfolio proof standard

Only claim features that pass reproducible tests and can be demonstrated from a clean environment. Track real-world metrics with methodology and dates. Avoid fake review scores, fabricated threat statistics and unverifiable performance claims.

## License

**No license has been selected yet.** The author retains rights until a license is chosen. Adding a permissive open-source license should be an explicit repository-owner decision.

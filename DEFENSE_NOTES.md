# Defense Notes — `bola-api-fuzzer`

## 1. Problem & Motivation
Traditional API fuzzers test single-user schema conformance and miss Broken Object Level Authorization (OWASP API1:2023), where User B accesses User A's resources.

## 2. Architecture & Design Choices
- **Stateful Cross-Tenant Replay (`fuzzer/bola_plugin.py`)**: Creates resources as User A (`POST /items`), captures the returned ID, and replays `GET`/`DELETE` requests with User B's JWT.
- **CVSS v3.1 Scoring (`fuzzer/cvss_report.py`)**: Assigns `HIGH (8.1)` to state-changing BOLA (`DELETE`/`PUT`/`PATCH`) and `MEDIUM (6.5)` to read-only BOLA (`GET`), embedding reproducible `curl` commands.
- **Bundled Demo Target (`demo_target/vulnerable_app.py`)**: Enables 10-second local verification with 2 vulnerable and 2 properly protected endpoints.

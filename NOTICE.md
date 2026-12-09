# Upstream Attribution & Notice

`bola-api-fuzzer` builds on top of:
- **schemathesis/schemathesis** (https://github.com/schemathesis/schemathesis), licensed under the MIT License, installed as a standard Python dependency (`schemathesis`).

## What Was Engineered on Top
- `fuzzer/jwt_swapper.py`: Multi-tenant JWT minting and `Authorization` header swapping.
- `fuzzer/bola_plugin.py`: Stateful cross-tenant replay engine detecting OWASP API1:2023 BOLA/IDOR.
- `fuzzer/cvss_report.py` & `templates/report.html`: CVSS v3.1 HTML report generator with reproducible `curl` commands.
- `demo_target/vulnerable_app.py`: Bundled FastAPI target with 2 intentional BOLA endpoints and 2 secure endpoints.

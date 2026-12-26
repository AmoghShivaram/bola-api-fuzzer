# BOLA API Fuzzer

Multi-tenant OWASP API1:2023 BOLA/IDOR fuzzer using `schemathesis` OpenAPI ASGI schema discovery, JWT tenant swapping, CVSS v3.1 HTML reporting, and a bundled FastAPI demo target.

## Modules
- `fuzzer/jwt_swapper.py`: Demo HS256 JWT minting and `Authorization` header swapping across tenants.
- `fuzzer/bola_plugin.py`: Direct cross-tenant HTTP replay scanner and CVSS v3.1 scoring helpers.
- `fuzzer/schemathesis_scanner.py`: Loads the ASGI OpenAPI specification via `schemathesis.openapi.from_asgi`, discovers parameterized operations, seeds owner resources, and replays swapped-tenant `Case` objects.
- `fuzzer/cvss_report.py` & `templates/report.html`: Renders a filterable single-file HTML report with OWASP API1:2023 severity badges and reproducible `curl` commands.
- `demo_target/vulnerable_app.py`: Bundled FastAPI target exposing two vulnerable `/items/{item_id}` routes and two tenant-checked `/secure/items/{item_id}` routes.

## Quickstart
```bash
pip install -r requirements.txt
pytest -v
```

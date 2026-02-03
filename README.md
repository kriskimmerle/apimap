# apimap

**API Endpoint Security Mapper** — extract routes from Flask/FastAPI/Django/Starlette code via static analysis and audit for security issues.

Zero dependencies. Single file. AST-based. No need to run your app.

## Why

Every web framework has a way to list routes *at runtime* (`flask routes`, FastAPI's `/docs`). But none let you map your API *statically* — without importing your code, starting a server, or installing dependencies.

apimap parses your Python source files, finds all route decorators, and shows you:
- **What endpoints exist** (path, method, handler function)
- **Which have authentication** (and which don't)
- **Which validate input** (and which don't)
- **Security issues** (unauthenticated admin endpoints, debug routes, missing validation)

## Installation

```bash
# Just grab the single file
curl -O https://raw.githubusercontent.com/kriskimmerle/apimap/main/apimap.py
chmod +x apimap.py
```

No dependencies — pure Python stdlib.

## Quick Start

```bash
# Map all endpoints in your project
python3 apimap.py src/

# Map endpoints with security audit
python3 apimap.py -v app.py

# Endpoint map only (no security audit)
python3 apimap.py --map-only src/

# CI mode — exit 1 if security score below 70
python3 apimap.py --check src/

# JSON output
python3 apimap.py --format json src/
```

## Example Output

```
apimap v1.0.0 — API Endpoint Security Mapper
========================================================================

📁 app.py (9 endpoints)

  Method   Path                                Auth   Valid  Function
  ──────── ─────────────────────────────────── ────── ────── ────────────────────
  🟢 GET    /admin/dashboard                    ❌      —      admin_dashboard
  🟢 GET    /api/settings                       ❌      —      update_settings
  🔵 PUT    /api/settings                       ❌      ❌      update_settings
  🟢 GET    /api/users                          ✅      —      list_users
  🟠 POST   /api/users                          ✅      ❌      create_user
  🟢 GET    /api/users/<int:user_id>            ✅      —      get_user
  🟢 GET    /api/v1/legacy                      ✅      —      legacy_endpoint ⚠️deprecated
  🟢 GET    /debug/info                         ❌      —      debug_info
  🟢 GET    /health                             ❌      —      health_check
  🟠 POST   /login                              ❌      ❌      login

────────────────────────────────────────────────────────────────────────
Total endpoints: 9
Authenticated:   4/9 (44%)
Validated:       0/9 (0%)
Frameworks:      flask

Security Findings
========================================================================
  🔴 [AM001] No authentication on GET /admin/dashboard
  🔴 [AM005] Admin/internal endpoint GET /admin/dashboard without auth
  🔴 [AM010] Debug/test endpoint GET /debug/info in codebase
  🟡 [AM002] No input validation on PUT /api/settings
  🟡 [AM002] No input validation on POST /api/users

────────────────────────────────────────────────────────────────────────
Security Grade: 🔴 F (0/100)
```

## Supported Frameworks

| Framework | Route Detection | Auth Detection | Validation Detection |
|-----------|:-:|:-:|:-:|
| **Flask** | ✅ `@app.route`, `@app.get/post/...` | ✅ decorators (`@login_required`, etc.) | ✅ form/schema usage |
| **FastAPI** | ✅ `@app.get/post/...`, `@router.get/...` | ✅ `Depends(get_current_user)`, decorators | ✅ Pydantic models, type hints |
| **Django** | ✅ `path()`, `re_path()`, `url()` in urls.py | ✅ decorators (`@login_required`, etc.) | ✅ serializer/form usage |
| **Starlette** | ✅ `@app.route`, `@router.route` | ✅ decorators | ✅ schema usage |

## Security Rules (10)

| Rule | Severity | What it catches |
|------|----------|-----------------|
| AM001 | 🔴 ERROR | Unauthenticated endpoint (not obviously public) |
| AM002 | 🟡 WARNING | Write endpoint (POST/PUT/PATCH/DELETE) without input validation |
| AM003 | 🟡 WARNING | Write endpoint without CSRF protection |
| AM004 | ℹ️ INFO | No rate limiting on endpoint |
| AM005 | 🔴 ERROR | Admin/internal path without authentication |
| AM006 | 🟡 WARNING | Wildcard CORS on write endpoint |
| AM007 | ℹ️ INFO | FastAPI endpoint without response_model |
| AM008 | 🟡 WARNING | File upload without validation |
| AM009 | ℹ️ INFO | Deprecated endpoint still active |
| AM010 | 🔴 ERROR | Debug/test endpoint in codebase |

## Smart Detection

apimap understands common patterns and avoids false positives:

- **Public endpoints** like `/health`, `/login`, `/docs`, `/webhook` are not flagged for missing auth
- **FastAPI Depends()** is inspected for auth function names
- **response_model** including generic types (`list[UserResponse]`) is detected
- **Deprecated** endpoints are detected via `deprecated=True` and docstring keywords
- **Path parameters** are extracted from both Flask (`<int:id>`) and FastAPI (`{id}`) syntax

## CLI Reference

```
usage: apimap [-h] [--format {text,json}] [--severity {error,warning,info}]
              [--ignore RULE_ID] [--check] [--min-score MIN_SCORE]
              [-v] [-r] [--no-recursive] [--map-only] [--list-rules]
              [--version] [paths ...]

options:
  --format {text,json}  Output format (default: text)
  --severity LEVEL      Minimum severity to show (default: info)
  --ignore RULE_ID      Ignore specific rules (repeatable)
  --check               CI mode: exit 1 if score below --min-score
  --min-score N         Minimum score for --check mode (default: 70)
  -v, --verbose         Show fix suggestions
  --map-only            Show endpoint map without security audit
  --list-rules          Show all rules and exit
```

## CI Integration

```yaml
- name: API Security Map
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/apimap/main/apimap.py
    python apimap.py --check --min-score 70 --severity warning src/
```

## Requirements

- Python 3.9+
- Zero external dependencies

## License

MIT

# PRECISION — Technology Inventory

Version 1.0 · 2026-12-11 · Evidence basis: commit `29d34c0` + working tree.
Versions marked *installed* were read from `backend/.venv` (`pip list`), `frontend/node_modules` / `package-lock.json`, or the running containers on the development host. *Pinned* is what the repository requests.

## 1. Backend runtime

| Technology | Pinned | Installed | Where used | Purpose |
|---|---|---|---|---|
| Python | `>=3.11` (pyproject); `python:3.12-slim` (Dockerfile); setup.sh accepts 3.11–3.13 | 3.13.15 (host venv) | all backend processes | language runtime |
| FastAPI | 0.115.6 | 0.115.6 (Starlette 0.41.3) | `app/main.py`, `app/api/routes/*`, `app/ans/service.py`, `app/agents/service.py` | HTTP APIs (IAM API, ANS, agents) |
| Uvicorn [standard] | 0.34.0 | 0.34.0 (+uvloop 0.22.1, httptools 0.8.0) | process entry points | ASGI server |
| Pydantic / pydantic-settings | 2.10.4 / 2.7.0 | same | schemas; `app/core/config.py` | validation; configuration with production validators |
| SQLAlchemy (async) | 2.0.36 | 2.0.36 | `app/db/*` | ORM, 51 tables |
| Alembic | 1.14.0 | 1.14.0 | `backend/alembic/versions/` (15 revisions, head `f13a2c7d9e41`) | migrations |
| psycopg [binary] | 3.2.3 | 3.2.3 | `app/db/database.py`; sync in `banking/store.py`, `scripts/verify_audit_chain.py` | PostgreSQL driver |
| greenlet | >=3.1.1 | 3.5.5 | SQLAlchemy async bridge | — |
| cryptography | 44.0.0 | 44.0.0 | `identity/keys.py`, `identity/signer.py`, `audit/integrity.py`, `kyc/validation.py` | Ed25519, AES-256-GCM, HKDF-SHA256, HMAC |
| PyJWT [crypto] | 2.10.1 | 2.10.1 | `humans/oidc.py`, `protocols/mcp/auth.py` | RS256 token validation |
| base58 | 2.1.1 | 2.1.1 | `identity/multibase.py` | multibase public keys |
| httpx | 0.28.1 | 0.28.1 | OPA client, Ollama, OIDC JWKS, ANS client, peers, sanctions download, console health | HTTP client |
| redis-py | 5.2.1 | 5.2.1 | `ratelimit/limiter.py`, `sessions/sss.py`, `sessions/subscriber.py` | rate limits; SSS push |
| structlog | 24.4.0 | 24.4.0 | `core/logging.py` | structured logs |
| python-dotenv | 1.0.1 | 1.0.1 | (via pydantic-settings) | `.env` loading |
| typer / rich | 0.27.1 / 13.9.4 | same | `app/cli.py` | operator CLI (direct DB/keystore access) |
| pytest / pytest-asyncio / anyio | 8.3.4 / 0.25.0 / 4.7.0 | same | `backend/tests/` (73 files; 1,718 tests collected 2026-12-11) | testing |
| websockets | (transitive) | 17.1 | `frontend/e2e/*.py`, `scripts/screenshot.py` | raw CDP browser automation for e2e |

## 2. Frontend

| Package | Spec | Installed | Purpose |
|---|---|---|---|
| react / react-dom | ^19.0.0 | 19.2.8 | Operations Console SPA |
| typescript | ^5.7.2 | 5.9.3 | strict build (`tsc -b && vite build`) |
| vite | ^6.0.7 | 6.4.3 | dev server / preview on :5173, proxy to :8000 |
| @vitejs/plugin-react | ^4.3.4 | 4.7.0 | — |
| tailwindcss / @tailwindcss/vite | ^4.0.0 | 4.3.3 | styling |
| motion | 14.7.1 (exact) | 14.7.1 | animation (uncommitted redesign) |
| @types/react / @types/react-dom | ^19.0.0 | 19.2.18 / 19.2.5 | typings |
| Node.js | ≥20 (setup.sh); `node:22-alpine` (Dockerfile) | v22 (host) | no `engines` field in package.json |

No frontend unit-test framework and no linter are configured.

## 3. Infrastructure services

| Service | Image (compose) | Running version | Host binding | Role |
|---|---|---|---|---|
| PostgreSQL | `postgres:16-alpine` | 16.15 | 5433 | all durable state |
| Redis | `redis:7-alpine` (`--appendonly yes`) | 7.4.11 | 6380 | rate-limit counters; SSS channel `agentic-iam:sss` |
| Open Policy Agent | `openpolicyagent/opa:latest` (**unpinned**) | 1.20.1 | 127.0.0.1:8181 | PDP engine; 21 Rego modules + 4 data docs pushed by the PAP |
| Keycloak | `quay.io/keycloak/keycloak:26.0` (`start-dev`) | 26.0.8 | 127.0.0.1:8080 | OIDC for humans; OAuth clients for MCP agents; realm `agentic-iam` |
| Ollama | host binary (not in compose) | model `llama3:latest` | 11434 | optional LLM (agent `/task`, coordinator capability resolution) |
| IAM API | build `./backend` | app version "0.1.0" | 8000 (0.0.0.0) | — |
| ANS | build `./backend` | "0.3.0" | 8100 (0.0.0.0) | — |
| Agents ×9 (compose: ×8, no docs-001) | build `./backend` | — | 9001–9009 (0.0.0.0) | — |
| Console | build `./frontend` | 0.2.0 | 5173 | — |

## 4. Cryptography, standards and protocols

| Item | Use | Conformance note |
|---|---|---|
| Ed25519 (RFC 8032) | agent, issuer, administrator, approval-authority, JIT-authority, audit-checkpoint signatures | standard primitive |
| AES-256-GCM + HKDF-SHA256 (RFC 5869) | encrypted file keystore under `KEYSTORE_MASTER_KEY` | no HSM/KMS |
| HMAC-SHA256 | audit write-time MAC; Aadhaar storage (13a) | keys derived from the master key |
| SHA-256 / SHA3-256 | hash chain, binding digests, document digests; model hash in Agent ID profile | — |
| JWT RS256 | Keycloak access tokens (audiences `agentic-iam-api`, `agentic-iam-mcp`) | alg allow-list |
| `private_key_jwt` EdDSA (RFC 7523) | MCP agent client authentication | — |
| OIDC Authorization Code + PKCE S256 (RFC 7636) | console login | refresh not used |
| W3C DID / VC data model | identities and credentials | method `did:poc` and proof `PocEd25519Signature2026` are project-defined; no external interop |
| MCP 2025-06-18 (subset) + RFC 9728 | tool gateway | scopes, RFC 8707, resources/prompts, SSE not implemented |
| Rego (OPA) | all authorization policy | deny-overrides, default deny |
| Server-Sent Events | audit stream, workflow stream, agent events | read via `fetch` (bearer) in the console |

## 5. Tooling used to produce the documentation

| Tool | Use |
|---|---|
| Archify | native diagrams (validated `finalize` delivery), Python and TypeScript code analysis |
| `code-analysis/depgraph.py` (custom, AST) | backend package import graph, cycles, layer violations (Archify Python adapter resolved 0 internal edges) |
| pytest | fresh backend run, 2026-12-11 |
| Google Chrome (headless) | HTML → PDF |
| poppler-utils (`pdfinfo`, `pdffonts`, `pdftotext`, `pdftoppm`) | PDF validation and TOC page mapping |

# Agent & Contributor Guidelines (`AGENTS.md`)

**`miru-demo`** hosts the standalone read-only live demo stack for [Miru](https://github.com/hononeko/miru): 5 simulated media servers (`mocks/`), multi-year SQLite seeder (`seed/`), static demo banner overlay (`overlay/` + `Dockerfile.demo`), fail-closed read-only edge proxy (`proxy/`), Docker Compose stack, and Kubernetes KEDA + Envoy Gateway manifests (`k8s/`). It keeps all demo-only logic out of Miru's production runtime.

All automated agents and human contributors must follow the rules in this document.

## 1. Quality Gates

Before committing or opening a PR, all of these must pass:

```bash
bun test proxy/server.test.mjs
node --check seed/seed-demo.mjs
node --check overlay/demo-overlay.js
bash -n dev-stack.sh
docker compose -f docker-compose.yml config --quiet
```

## 2. Rules

* **Zero Miru production code coupling:** `Dockerfile.demo` must remain a pure static overlay built directly `FROM ghcr.io/hononeko/miru:<tag>`. Never fork or patch `miru-all.jar`.
* **Fail-closed edge proxy:** `proxy/server.mjs` must reject every non-safe HTTP method (`POST`/`PUT`/`PATCH`/`DELETE`/custom) across all paths (allowing only local cookie-backed `PUT /api/v1/auth/me/preferences`), enforce bounded body size, canonicalize decoded path segments (`//`, `%XX`, `.`/`..`), strip caller credentials, and cap per-IP request rate and concurrent SSE connections.
* **No secrets in code or logs:** Use synthetic mock credentials only; real secrets must never be committed or logged.
* **Pinned dependencies:** Third-party GitHub Actions and Docker base images are pinned by commit SHA / OCI digest with a version comment.

## 3. Commits & Releases

[Conventional Commits](https://www.conventionalcommits.org/), enforced locally by the `commit-msg` hook (`git config core.hooksPath .githooks`).

## 4. Repository Structure

```
.
├── .github/workflows/   # CI validation, weekly golden DB seeding, and GHCR image publishing
├── .githooks/           # Conventional Commits hook
├── mocks/               # 5 simulated media servers (Plex, Jellyfin, Silo, Navidrome, Dispatcharr)
├── overlay/             # Build-time index.html patcher + palette-aware Demo Banner CSS/JS
├── proxy/               # Fail-closed read-only edge proxy (cookie prefs, rate limit, SSE caps) + tests
├── seed/                # Multi-year demo DB seeder + ephemeral runtime DB initializer
├── seed-data/           # CI-populated golden miru.db (gitignored) baked into miru-demo-mocks
├── k8s/                 # Single-pod Deployment, Service, KEDA HTTPScaledObject, Envoy HTTPRoute + rate limit
├── Dockerfile.demo      # Thin ~2s overlay image FROM ghcr.io/hononeko/miru
├── Dockerfile.mocks     # Bun runtime image for mocks, edge proxy, seeder, and baked golden seed DB
├── docker-compose.yml   # Local/VPS Docker Compose demo stack
└── dev-stack.sh         # Local runner script
```

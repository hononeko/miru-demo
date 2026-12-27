# Miru Live Demo Stack (`hononeko/miru-demo`)

Standalone live demo stack, 5-server mock homelab suite, static banner overlay image, and fail-closed read-only edge proxy for [Miru](https://github.com/hononeko/miru) — hosted at **`https://demo.miru.hononeko.app`** with **zero demo code inside Miru's production runtime**.

## Architecture

```
Internet (demo.miru.hononeko.app)
   │
   ▼
Envoy Gateway (edge/external-gateway + BackendTrafficPolicy per-IP rate limit)
   │
   ▼
KEDA HTTP Add-On Interceptor (scales miru-demo Deployment 0 -> 1 -> 3)
   │
   ▼
┌────────────────────────────── miru-demo Pod (restricted PSS, zero PVC) ──────────────────────────────┐
│  initContainer: init-demo-db   copies CI-baked /app/seed-data/miru.db -> emptyDir /data/miru.db      │
│  container:     proxy          0.0.0.0:8080  (ONLY open port; read-only + 8 KiB cap + SSE/IP limits) │
│  container:     miru           127.0.0.1:18080 (unmodified Miru JAR + static Demo Banner overlay)    │
│  container:     mocks          127.0.0.1:{32400,8096,8090,4533,9191,19000} (5 simulated servers)     │
└──────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### Key Components

- **5 Simulated Media Servers (`mocks/`):**
  - **Home Plex** (`:32400`) — Movies, TV Shows, Plex Music, real-time `/:/websockets/notifications`, 4K Dolby Vision Direct Play, 4K HDR -> 1080p HW transcode, Direct Stream remux, external TMDB/TVDB/IMDB GUIDs, and generated PNG artwork.
  - **Studio Jellyfin** (`:8096`) — Movies & TV Shows, real-time `/socket` WebSocket, SW transcode with ASS subtitle burn-in, paused session, Movies-only library RBAC for `sofia`/`guest_tv`, and native history.
  - **Cinema Silo** (`:8090`) — Movies & Series, ticketed `/api/v2/events/ws` (`silo.events.v2`), multi-profile support, signed profile avatars, and 180 full-telemetry history rows.
  - **Hi-Res Navidrome** (`:4533`) — 10 artists, 13 albums, 42 tracks with MusicBrainz IDs, native JWT + OpenSubsonic API, live `/api/events` SSE, FLAC Direct Play + Opus transcode live streams.
  - **Live TV Dispatcharr** (`:9191`) — 8 Live TV channels (1080p/4K, multi-client shared `ESPN HD`, periodic buffering pulse, channel zapping, and an EPG-less channel).
- **Thin Derived Demo Image (`Dockerfile.demo` + `overlay/`):**
  - Built directly `FROM ghcr.io/hononeko/miru:<pinned-release>` (~2s build, kept current via Renovate) — identical Distroless base, JRE, native Rust image library, and unmodified `miru-all.jar`.
  - Patches `/opt/miru/static/index.html` (+ `.gz`/`.br`) to inject `/demo-overlay.css` and `/demo-overlay.js` (using Miru's own palette CSS custom properties and preserving Miru's startup SHA-256 CSP hashes and Service Worker manifest).
- **Fail-Closed Read-Only Edge Proxy (`proxy/server.mjs`):**
  - Rejects every non-safe HTTP method (`POST`/`PUT`/`PATCH`/`DELETE`/custom) with RFC 7807 `403 Forbidden` and an 8 KiB engine body cap before any bytes ever touch Miru.
  - Canonicalizes decoded path segments (`//`, `%XX`, `.`/`..`) to block `/api/v1/admin/backups/*/download`, `/api/v1/auth/oidc/*`, `/api/v1/admin/plex/oauth/*`, `/api/v1/admin/jellyfin/quick-connect/*`, `/metrics`, and `/tautulli/*`.
  - Strips caller `Cookie`, `Authorization`, and `X-Api-Key` headers before forwarding safe reads.
  - Enforces per-IP fixed-window request rate limiting (`429` + `Retry-After`) and per-IP/global concurrent SSE connection limits on `/api/v1/streams/events` so visitors cannot pin KEDA from scaling back to zero.
  - Handles `GET`/`PUT /api/v1/auth/me/preferences` locally via a per-visitor `HttpOnly`/`SameSite=Lax` cookie (`miru_demo_prefs`) so visitors can try all 8 palettes, Light/Dark modes, and timezones across reloads.
- **Weekly Automated Re-Seeding (`.github/workflows/ci.yml`):**
  - Every push to `main` (including Renovate bumps of `ARG MIRU_IMAGE` in `Dockerfile.demo`) and every Sunday at `03:00 UTC`, CI seeds a fresh multi-year golden `miru.db` against the pinned Miru release, disables webhooks/guardrails/scheduled jobs (preserving audit & delivery history), compacts WAL-free, smoke-tests behind `proxy/server.mjs`, and publishes multi-arch (`amd64` + `arm64`) `ghcr.io/hononeko/miru-demo` and `ghcr.io/hononeko/miru-demo-mocks` (with baked `/app/seed-data/miru.db`).

---

## Quickstart

### Docker Compose (with prebuilt GHCR images)

```bash
docker compose up -d
# Open http://127.0.0.1:8080
```

### Kubernetes (KEDA `0 -> 3` + Envoy Gateway)

Reference Kustomize manifests live in `k8s/` (`deployment.yaml`, `service.yaml`, `httpscaledobject.yaml`, `httproute.yaml`, `backendtrafficpolicy.yaml`):

- Ensure a `ReferenceGrant` exists in namespace `networking` permitting `HTTPRoute`s from your target namespace (e.g. `media` or `miru-demo`) to reference `Service/keda-add-ons-http-interceptor-proxy`.
- Apply or import `k8s/` via ArgoCD / Kustomize.

### Local Development (against a sibling `../miru` checkout)

```bash
bun test proxy/server.test.mjs
./dev-stack.sh start --demo
```

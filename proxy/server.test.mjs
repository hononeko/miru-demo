import { afterAll, beforeAll, describe, expect, it } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { patchIndexHtml, patchStaticBundle } from '../overlay/patch-index.mjs';
import {
	buildDemoAnalyticsConfig,
	canonicalizePathSegments,
	classifyDemoRequest,
	createDemoProxyHandler,
	DEMO_BACKUP_DOWNLOAD_MESSAGE,
	DEMO_PREFS_COOKIE,
	DEMO_RATE_LIMIT_MESSAGE,
	DEMO_READ_ONLY_MESSAGE,
	DEMO_SSE_LIMIT_MESSAGE,
	DEMO_UPSTREAM_UNAVAILABLE_MESSAGE,
	extendWebContentSecurityPolicy,
	FixedWindowRateLimiter,
	MAX_PROXY_BODY_BYTES,
	parseCspOrigins,
	resolveClientIp,
	SseConnectionTracker
} from './server.mjs';

describe('demo read-only edge proxy', () => {
	let upstream;
	let proxy;
	const upstreamRequests = [];

	beforeAll(() => {
		upstream = Bun.serve({
			hostname: '127.0.0.1',
			port: 0,
			idleTimeout: 0,
			fetch(req) {
				const url = new URL(req.url);
				upstreamRequests.push({
					method: req.method,
					path: url.pathname,
					search: url.search,
					auth: req.headers.get('authorization'),
					apiKey: req.headers.get('x-api-key'),
					cookie: req.headers.get('cookie')
				});

				if (url.pathname === '/api/v1/streams/events') {
					const stream = new ReadableStream({
						start(controller) {
							controller.enqueue(new TextEncoder().encode('event: snapshot\ndata: {"streams":[]}\n\n'));
							controller.enqueue(new TextEncoder().encode('event: heartbeat\ndata: {}\n\n'));
							controller.close();
						}
					});
					return new Response(stream, {
						status: 200,
						headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' }
					});
				}

				if (url.pathname === '/api/v1/auth/me/preferences') {
					return Response.json({
						theme: 'dark',
						palette: 'hononeko',
						timeFormat: '24h',
						dateFormat: 'iso',
						defaultStatsRange: '30d',
						relativeTimestamps: true,
						analyticsMetric: 'plays',
						motionPreference: 'system',
						smoothLiveProgress: true,
						showDashboardHighlights: true,
						timeZone: null,
						updatedAtMs: 1000
					});
				}

				return Response.json({ ok: true, method: req.method, path: url.pathname });
			}
		});

		const handler = createDemoProxyHandler({
			upstreamUrl: `http://127.0.0.1:${upstream.port}`
		});
		proxy = Bun.serve({
			hostname: '127.0.0.1',
			port: 0,
			idleTimeout: 0,
			maxRequestBodySize: MAX_PROXY_BODY_BYTES,
			fetch: handler
		});
	});

	afterAll(() => {
		proxy?.stop(true);
		upstream?.stop(true);
	});

	it('canonicalizes double slashes, dot segments, and percent-encoded segments', () => {
		expect(canonicalizePathSegments('//api/v1/admin/backups/snap-1/%64ownload')).toEqual([
			'api',
			'v1',
			'admin',
			'backups',
			'snap-1',
			'download'
		]);
		expect(canonicalizePathSegments('/api/v1/admin/backups/x/../snap-1//download/')).toEqual([
			'api',
			'v1',
			'admin',
			'backups',
			'snap-1',
			'download'
		]);
		expect(canonicalizePathSegments('/%61pi/v1/auth/oidc/login')).toEqual([
			'api',
			'v1',
			'auth',
			'oidc',
			'login'
		]);
	});

	it('blocks all mutating and file upload endpoints including URL bypass variants without touching upstream', async () => {
		const beforeCount = upstreamRequests.length;
		const base = `http://127.0.0.1:${proxy.port}`;

		const attacks = [
			{ method: 'POST', path: '/api/v1/admin/imports/tautulli', body: 'SQLite format 3\0evil' },
			{ method: 'POST', path: '//api/v1/admin/imports/tautulli', body: 'SQLite format 3\0evil' },
			{ method: 'POST', path: '/%61pi/v1/admin/imports/tautulli', body: 'SQLite format 3\0evil' },
			{ method: 'POST', path: '/api/v1/admin/imports/tautulli/uploads', body: '{"fileName":"x.db"}' },
			{ method: 'PUT', path: '//api/v1/admin/imports/tautulli/uploads/u1/chunks/0', body: 'chunk' },
			{ method: 'POST', path: '/api/v1/admin/imports/tautulli/api/jobs', body: '{}' },
			{ method: 'POST', path: '/api/v1/admin/imports/tracearr/inspect', body: '{}' },
			{ method: 'PUT', path: '/api/v1/auth/me/avatar', body: 'PNG' },
			{ method: 'PUT', path: '//api/v1/auth/me/avatar', body: 'PNG' },
			{ method: 'PUT', path: '/api/v1/admin/accounts/acc-1/avatar', body: 'PNG' },
			{ method: 'POST', path: '/api/v1/streams/sess-1/terminate' },
			{ method: 'PATCH', path: '/api/v1/admin/jobs/user_sync', body: '{}' },
			{ method: 'DELETE', path: '/api/v1/admin/webhooks/wh-1' },
			{ method: 'POST', path: '/tautulli/plex/api/v2' },
			{ method: 'POST', path: '/non-api-path' },
			{ method: 'PUT', path: '/api//v1/auth/me/preferences', body: '{"theme":"light"}' },
			{ method: 'PUT', path: '/%61pi/v1/auth/me/preferences', body: '{"theme":"light"}' },
			{ method: 'PROPFIND', path: '/api/v1/streams' }
		];

		expect(classifyDemoRequest('PUT', '//api/v1/auth/me/preferences').action).toBe('block');
		expect(classifyDemoRequest('POST', '//api/v1/admin/imports/tautulli').action).toBe('block');

		for (const attack of attacks) {
			const res = await fetch(`${base}${attack.path}`, {
				method: attack.method,
				body: attack.body
			});
			expect(res.status).toBe(423);
			expect(res.headers.get('content-type')).toContain('application/problem+json');
			const payload = await res.json();
			expect(payload.detail).toBe(DEMO_READ_ONLY_MESSAGE);
		}

		expect(upstreamRequests.length).toBe(beforeCount);
	});

	it('blocks backup downloads and OIDC/OAuth/QuickConnect GET paths including bypass variants', async () => {
		const beforeCount = upstreamRequests.length;
		const base = `http://127.0.0.1:${proxy.port}`;

		const backupPaths = [
			'/api/v1/admin/backups/snap-1/download',
			'//api/v1/admin/backups/snap-1/download',
			'/api/v1/admin/backups/snap-1//download/',
			'/api/v1/admin/backups/snap-1/%64ownload',
			'/api/v1/admin/backups/a/../snap-1/download'
		];
		for (const p of backupPaths) {
			const res = await fetch(`${base}${p}`);
			expect(res.status).toBe(403);
			expect((await res.json()).detail).toBe(DEMO_BACKUP_DOWNLOAD_MESSAGE);
		}

		const blockedSafePaths = [
			'/api/v1/auth/oidc/login',
			'//api/v1/auth/oidc/callback',
			'/%61pi/v1/admin/plex/oauth/poll/123',
			'/api/v1/admin/jellyfin/quick-connect//abc',
			'/metrics',
			'//metrics',
			'/tautulli/plex/api/v2'
		];
		for (const p of blockedSafePaths) {
			const res = await fetch(`${base}${p}`);
			expect(res.status).toBe(403);
			expect((await res.json()).detail).toBe(DEMO_READ_ONLY_MESSAGE);
		}

		expect(upstreamRequests.length).toBe(beforeCount);
	});

	it('rejects oversized 64 KiB upload payloads before any bytes reach upstream', async () => {
		const beforeCount = upstreamRequests.length;
		const base = `http://127.0.0.1:${proxy.port}`;
		const largePayload = new Uint8Array(64 * 1024).fill(0x41);

		for (const [method, p] of [
			['POST', '/api/v1/admin/imports/tautulli'],
			['PUT', '/api/v1/admin/imports/tautulli/uploads/u1/chunks/0'],
			['PUT', '/api/v1/auth/me/avatar']
		]) {
			const res = await fetch(`${base}${p}`, {
				method,
				headers: { 'Content-Type': 'application/octet-stream' },
				body: largePayload
			});
			expect([423, 413]).toContain(res.status);
		}

		expect(upstreamRequests.length).toBe(beforeCount);
	});

	it('strips Cookie, Authorization, and X-Api-Key headers before forwarding GET requests upstream', async () => {
		const base = `http://127.0.0.1:${proxy.port}`;
		const res = await fetch(`${base}/api/v1/streams`, {
			headers: {
				Cookie: 'miru_session=fake; miru_demo_prefs=abc',
				Authorization: 'Bearer fake-token',
				'X-Api-Key': 'fake-key'
			}
		});
		expect(res.status).toBe(200);
		const last = upstreamRequests[upstreamRequests.length - 1];
		expect(last.auth).toBeNull();
		expect(last.apiKey).toBeNull();
		expect(last.cookie).toBeNull();
	});

	it('serves per-visitor cookie-backed preferences on PUT/GET without forwarding PUT upstream', async () => {
		const base = `http://127.0.0.1:${proxy.port}`;

		// Without cookie, GET proxies upstream seeded defaults
		const initialRes = await fetch(`${base}/api/v1/auth/me/preferences`);
		expect(initialRes.status).toBe(200);
		expect((await initialRes.json()).theme).toBe('dark');

		const countBeforePut = upstreamRequests.length;
		const putRes = await fetch(`${base}/api/v1/auth/me/preferences`, {
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				theme: 'light',
				palette: 'catppuccin',
				timeFormat: '12h',
				timeZone: 'Asia/Tokyo',
				motionPreference: 'reduced'
			})
		});
		expect(putRes.status).toBe(200);
		const saved = await putRes.json();
		expect(saved.theme).toBe('light');
		expect(saved.palette).toBe('catppuccin');
		expect(saved.timeFormat).toBe('12h');
		expect(saved.timeZone).toBe('Asia/Tokyo');
		expect(saved.motionPreference).toBe('reduced');

		const setCookie = putRes.headers.get('set-cookie');
		expect(setCookie).toContain(`${DEMO_PREFS_COOKIE}=`);
		const cookiePair = setCookie.split(';')[0];

		// Subsequent GET with the cookie returns visitor's overrides without hitting upstream
		const getWithCookie = await fetch(`${base}/api/v1/auth/me/preferences`, {
			headers: { Cookie: cookiePair }
		});
		expect(getWithCookie.status).toBe(200);
		const reloaded = await getWithCookie.json();
		expect(reloaded.palette).toBe('catppuccin');
		expect(reloaded.timeZone).toBe('Asia/Tokyo');

		// Oversized preferences payload rejected with 413
		const tooLarge = await fetch(`${base}/api/v1/auth/me/preferences`, {
			method: 'PUT',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({ theme: 'dark', pad: 'x'.repeat(5000) })
		});
		expect(tooLarge.status).toBe(413);

		// Upstream NEVER saw any PUT or cookie-backed GET
		expect(upstreamRequests.length).toBe(countBeforePut);
	});

	it('streams SSE events and proxies safe GET/HEAD reads + /proxy-healthz', async () => {
		const base = `http://127.0.0.1:${proxy.port}`;

		const health = await fetch(`${base}/proxy-healthz`);
		expect(health.status).toBe(200);

		const streams = await fetch(`${base}/api/v1/streams?foo=bar`);
		expect(streams.status).toBe(200);
		expect((await streams.json()).path).toBe('/api/v1/streams');

		const sse = await fetch(`${base}/api/v1/streams/events`);
		expect(sse.status).toBe(200);
		expect(sse.headers.get('content-type')).toContain('text/event-stream');
		const sseText = await sse.text();
		expect(sseText).toContain('event: snapshot');
		expect(sseText).toContain('event: heartbeat');
	});

	it('enforces per-IP fixed-window rate limits with 429 and Retry-After', async () => {
		let clock = 10_000;
		const limiter = new FixedWindowRateLimiter({ maxRequests: 2, windowMs: 30_000, now: () => clock });
		const limitedHandler = createDemoProxyHandler({
			upstreamUrl: `http://127.0.0.1:${upstream.port}`,
			rateLimiter: limiter
		});
		const limitedProxy = Bun.serve({
			hostname: '127.0.0.1',
			port: 0,
			fetch: limitedHandler
		});
		try {
			const base = `http://127.0.0.1:${limitedProxy.port}`;
			const ipHeaders = { 'CF-Connecting-IP': '203.0.113.10' };
			expect((await fetch(`${base}/api/v1/streams`, { headers: ipHeaders })).status).toBe(200);
			expect((await fetch(`${base}/api/v1/streams`, { headers: ipHeaders })).status).toBe(200);

			const throttled = await fetch(`${base}/api/v1/streams`, { headers: ipHeaders });
			expect(throttled.status).toBe(429);
			expect(Number(throttled.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
			expect((await throttled.json()).detail).toBe(DEMO_RATE_LIMIT_MESSAGE);

			// Another IP is unaffected
			expect((await fetch(`${base}/api/v1/streams`, { headers: { 'CF-Connecting-IP': '203.0.113.11' } })).status).toBe(200);

			// Health probes bypass rate limiting
			expect((await fetch(`${base}/readyz`, { headers: ipHeaders })).status).toBe(200);

			// Window resets cleanly
			clock += 30_001;
			expect((await fetch(`${base}/api/v1/streams`, { headers: ipHeaders })).status).toBe(200);
		} finally {
			limitedProxy.stop(true);
		}
	});

	it('caps concurrent SSE connections per IP and globally, releasing slots on close', async () => {
		const tracker = new SseConnectionTracker({ maxPerIp: 1, maxGlobal: 2 });
		const holdControllers = [];
		const holdingUpstream = Bun.serve({
			hostname: '127.0.0.1',
			port: 0,
			idleTimeout: 0,
			fetch() {
				const stream = new ReadableStream({
					start(controller) {
						holdControllers.push(controller);
						controller.enqueue(new TextEncoder().encode('event: snapshot\ndata: {}\n\n'));
					}
				});
				return new Response(stream, {
					status: 200,
					headers: { 'Content-Type': 'text/event-stream' }
				});
			}
		});
		const sseProxy = Bun.serve({
			hostname: '127.0.0.1',
			port: 0,
			idleTimeout: 0,
			fetch: createDemoProxyHandler({
				upstreamUrl: `http://127.0.0.1:${holdingUpstream.port}`,
				sseTracker: tracker
			})
		});
		try {
			const base = `http://127.0.0.1:${sseProxy.port}`;
			const res1 = await fetch(`${base}/api/v1/streams/events`, {
				headers: { 'CF-Connecting-IP': '198.51.100.1' }
			});
			expect(res1.status).toBe(200);
			const reader1 = res1.body.getReader();
			await reader1.read();

			// Second stream from same IP blocked with 429
			const dupIp = await fetch(`${base}/api/v1/streams/events`, {
				headers: { 'CF-Connecting-IP': '198.51.100.1' }
			});
			expect(dupIp.status).toBe(429);
			expect((await dupIp.json()).detail).toBe(DEMO_SSE_LIMIT_MESSAGE);

			// Second distinct IP allowed (hits global cap of 2)
			const res2 = await fetch(`${base}/api/v1/streams/events`, {
				headers: { 'CF-Connecting-IP': '198.51.100.2' }
			});
			expect(res2.status).toBe(200);
			const reader2 = res2.body.getReader();
			await reader2.read();

			// Third distinct IP hits global cap -> 503
			const globalFull = await fetch(`${base}/api/v1/streams/events`, {
				headers: { 'CF-Connecting-IP': '198.51.100.3' }
			});
			expect(globalFull.status).toBe(503);

			// Closing stream 1 releases its slot cleanly
			await reader1.cancel();
			holdControllers[0]?.close();
			await new Promise((r) => setTimeout(r, 30));
			expect(tracker.activeGlobal).toBe(1);

			await reader2.cancel();
			holdControllers[1]?.close();
			await new Promise((r) => setTimeout(r, 30));
			expect(tracker.activeGlobal).toBe(0);
		} finally {
			sseProxy.stop(true);
			holdingUpstream.stop(true);
		}
	});

	it('resolves client IP skipping trailing private KEDA/Envoy hops and sanitizes 502 error details', async () => {
		const reqWithCf = new Request('http://demo.local/api/v1/streams', {
			headers: {
				'CF-Connecting-IP': '198.51.100.77',
				'X-Forwarded-For': '198.51.100.77, 10.244.1.15'
			}
		});
		expect(resolveClientIp(reqWithCf, null, true)).toBe('198.51.100.77');

		const reqBehindKeda = new Request('http://demo.local/api/v1/streams', {
			headers: { 'X-Forwarded-For': '1.1.1.1, 203.0.113.42, 10.244.1.15' }
		});
		expect(resolveClientIp(reqBehindKeda, null, true)).toBe('203.0.113.42');

		const reqLocalOnly = new Request('http://demo.local/api/v1/streams', {
			headers: { 'X-Forwarded-For': '10.10.1.5, 10.244.1.15' }
		});
		expect(resolveClientIp(reqLocalOnly, null, true)).toBe('10.244.1.15');

		const failingHandler = createDemoProxyHandler({
			upstreamUrl: 'http://127.0.0.1:18080',
			fetchImpl: async () => {
				throw new Error('connect ECONNREFUSED 127.0.0.1:18080');
			}
		});
		const res = await failingHandler(new Request('http://demo.local/api/v1/streams'), null);
		expect(res.status).toBe(502);
		const body = await res.json();
		expect(body.detail).toBe(DEMO_UPSTREAM_UNAVAILABLE_MESSAGE);
		expect(body.detail).not.toContain('127.0.0.1');
		expect(body.detail).not.toContain('18080');
	});

	it('widens web CSP for configured analytics origins without altering API CSP or allowing unsafe tokens', async () => {
		expect(
			parseCspOrigins(
				"https://static.cloudflareinsights.com, http://insecure.example 'unsafe-inline' * https://static.cloudflareinsights.com https://example.com/path"
			)
		).toEqual(['https://static.cloudflareinsights.com']);

		const webCsp =
			"default-src 'self'; script-src 'self' 'sha256-abc='; connect-src 'self'; frame-ancestors 'none'";
		const apiCsp = "default-src 'none'; frame-ancestors 'none'";

		const widened = extendWebContentSecurityPolicy(webCsp, {
			extraScriptSrc: ['https://static.cloudflareinsights.com'],
			extraConnectSrc: ['https://cloudflareinsights.com']
		});
		expect(widened).toContain("script-src 'self' 'sha256-abc=' https://static.cloudflareinsights.com;");
		expect(widened).toContain("connect-src 'self' https://cloudflareinsights.com;");
		expect(
			extendWebContentSecurityPolicy(apiCsp, {
				extraScriptSrc: ['https://static.cloudflareinsights.com'],
				extraConnectSrc: ['https://cloudflareinsights.com']
			})
		).toBe(apiCsp);

		const analyticsHandler = createDemoProxyHandler({
			upstreamUrl: 'http://127.0.0.1:18080',
			cspExtraScriptSrc: ['https://static.cloudflareinsights.com'],
			cspExtraConnectSrc: ['https://cloudflareinsights.com'],
			analyticsConfig: buildDemoAnalyticsConfig({
				scriptSrc: '/_a/s.js',
				websiteId: '11111111-2222-3333-4444-555555555555',
				hostUrl: 'https://demo.miru.hononeko.app',
				domains: 'demo.miru.hononeko.app',
				fetchCredentials: 'same-origin'
			}),
			fetchImpl: async (targetUrl) => {
				const isApi = targetUrl.includes('/api/');
				return new Response(isApi ? '{}' : '<html></html>', {
					status: 200,
					headers: {
						'Content-Type': isApi ? 'application/json' : 'text/html',
						'Content-Security-Policy': isApi ? apiCsp : webCsp
					}
				});
			}
		});

		const htmlRes = await analyticsHandler(new Request('http://demo.local/'), null);
		expect(htmlRes.headers.get('content-security-policy')).toContain(
			'https://static.cloudflareinsights.com'
		);
		expect(htmlRes.headers.get('content-security-policy')).toContain(
			'https://cloudflareinsights.com'
		);

		const apiRes = await analyticsHandler(new Request('http://demo.local/api/v1/streams'), null);
		expect(apiRes.headers.get('content-security-policy')).toBe(apiCsp);

		const cfgRes = await analyticsHandler(
			new Request('http://demo.local/demo-analytics-config.json'),
			null
		);
		expect(cfgRes.status).toBe(200);
		expect(await cfgRes.json()).toEqual({
			scriptSrc: '/_a/s.js',
			attrs: {
				'data-website-id': '11111111-2222-3333-4444-555555555555',
				'data-host-url': 'https://demo.miru.hononeko.app',
				'data-domains': 'demo.miru.hononeko.app',
				'data-fetch-credentials': 'same-origin'
			}
		});

		expect(
			buildDemoAnalyticsConfig({
				scriptSrc: '/_a/s.js',
				websiteId: 'abc',
				fetchCredentials: 'invalid-mode'
			})
		).toEqual({
			scriptSrc: '/_a/s.js',
			attrs: { 'data-website-id': 'abc' }
		});

		expect(
			buildDemoAnalyticsConfig({ scriptSrc: '//evil.example/s.js', websiteId: 'abc' })
		).toBeNull();
		expect(
			buildDemoAnalyticsConfig({ scriptSrc: 'javascript:alert(1)', websiteId: 'abc' })
		).toBeNull();
		expect(buildDemoAnalyticsConfig({ scriptSrc: '/_a/s.js', websiteId: '' })).toBeNull();

		const defaultCfgRes = await fetch(`http://127.0.0.1:${proxy.port}/demo-analytics-config.json`);
		expect(defaultCfgRes.status).toBe(200);
		expect(await defaultCfgRes.json()).toEqual({});
	});
});

describe('demo static overlay patcher', () => {
	it('injects external css/js without altering inline script blocks and writes .gz and .br', () => {
		const inlineScript = '<script>window.__miruInline = "untouched";</script>';
		const sampleHtml = `<!doctype html><html><head>${inlineScript}</head><body><div id="app"></div></body></html>`;

		const patched = patchIndexHtml(sampleHtml);
		expect(patched).toContain(inlineScript);
		expect(patched).toContain('<link rel="stylesheet" href="/demo-overlay.css" />');
		expect(patched).toContain('<script src="/demo-overlay.js" defer></script>');
		// Idempotent on second pass
		expect(patchIndexHtml(patched)).toBe(patched);

		const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'miru-overlay-test-'));
		try {
			const inputHtml = path.join(tmpDir, 'index.html');
			const outDir = path.join(tmpDir, 'out');
			fs.writeFileSync(inputHtml, sampleHtml, 'utf8');

			const overlayDir = path.resolve(import.meta.dir, '../overlay');
			const result = patchStaticBundle({ inputHtmlPath: inputHtml, overlayDir, outputDir: outDir });
			expect(result.files).toHaveLength(9);

			const gzDecompressed = zlib.gunzipSync(fs.readFileSync(path.join(outDir, 'index.html.gz'))).toString('utf8');
			const brDecompressed = zlib
				.brotliDecompressSync(fs.readFileSync(path.join(outDir, 'index.html.br')))
				.toString('utf8');
			expect(gzDecompressed).toBe(patched);
			expect(brDecompressed).toBe(patched);
		} finally {
			fs.rmSync(tmpDir, { recursive: true, force: true });
		}
	});
});

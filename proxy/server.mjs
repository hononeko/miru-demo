#!/usr/bin/env bun
/**
 * Fail-closed read-only Demo Edge Proxy for Miru.
 *
 * Sits in front of an unmodified Miru process (bound strictly to 127.0.0.1 inside the pod or
 * internal compose network):
 *  - Allows only safe HTTP methods (`GET`, `HEAD`, `OPTIONS`) upstream to Miru.
 *  - Rejects every mutating/upload request (`POST`, `PUT`, `PATCH`, `DELETE`, or custom methods)
 *    with RFC 7807 `423 Locked` before any request body touches Miru (with an 8 KiB engine cap)
 *    so read-only demo clicks do not trip upstream WAF/CrowdSec 403-probing bans.
 *  - Canonicalizes decoded path segments (collapsing `//`, `%XX`, `.`/`..`) to block backup archive
 *    downloads, OIDC/OAuth/Quick Connect flows, `/metrics`, and `/tautulli/*` even on safe methods.
 *  - Enforces bounded per-IP request rate limiting (`429 Too Many Requests` + `Retry-After`) and
 *    per-IP / global concurrent SSE connection caps on `/api/v1/streams/events` so visitors cannot
 *    exhaust memory or pin KEDA from scaling back to zero.
 *  - Handles `GET`/`PUT /api/v1/auth/me/preferences` locally via a per-visitor `HttpOnly` cookie so
 *    demo visitors can test themes, palettes, timezones, and display settings with zero Miru code
 *    changes and zero upstream writes.
 *  - Streams SSE (`/api/v1/streams/events`) and precompressed static assets transparently.
 */

export const DEMO_READ_ONLY_MESSAGE =
	'Demo mode is read-only — changes are disabled on this public preview.';
export const DEMO_BACKUP_DOWNLOAD_MESSAGE =
	'Database backup downloads are disabled in demo mode.';
export const DEMO_RATE_LIMIT_MESSAGE =
	'Too many requests on this public demo — please slow down and retry shortly.';
export const DEMO_SSE_LIMIT_MESSAGE =
	'Too many concurrent live stream connections on this public demo — please close extra tabs and retry.';
export const DEMO_UPSTREAM_UNAVAILABLE_MESSAGE =
	'Demo upstream Miru service is temporarily unavailable.';

export const DEMO_PREFS_COOKIE = 'miru_demo_prefs';
export const MAX_PREFS_BODY_BYTES = 4096;
export const MAX_PROXY_BODY_BYTES = 8192;
const MAX_RATE_LIMIT_BUCKETS = 4096;

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const ALLOWED_THEMES = new Set(['system', 'dark', 'light']);
const ALLOWED_PALETTES = new Set([
	'hononeko',
	'monochrome',
	'oled-cobalt',
	'kintsugi',
	'catppuccin',
	'nord',
	'gruvbox',
	'rose-pine'
]);
const ALLOWED_TIME_FORMATS = new Set(['24h', '12h']);
const ALLOWED_DATE_FORMATS = new Set(['iso', 'mdy', 'dmy']);
const ALLOWED_STATS_RANGES = new Set(['7d', '30d', '90d', 'all']);
const ALLOWED_ANALYTICS_METRICS = new Set(['plays', 'duration']);
const ALLOWED_MOTION_PREFERENCES = new Set(['system', 'full', 'reduced']);

const BLOCKED_SAFE_PREFIXES = [
	['api', 'v1', 'auth', 'oidc'],
	['api', 'v1', 'admin', 'plex', 'oauth'],
	['api', 'v1', 'admin', 'jellyfin', 'quick-connect'],
	['tautulli'],
	['metrics']
];
const BACKUP_PREFIX = ['api', 'v1', 'admin', 'backups'];
const PREFS_SEGMENTS = ['api', 'v1', 'auth', 'me', 'preferences'];
const SSE_SEGMENTS = ['api', 'v1', 'streams', 'events'];
const ANALYTICS_CONFIG_SEGMENTS = ['demo-analytics-config.json'];
const HEALTH_SEGMENTS = new Set(['healthz', 'readyz', 'proxy-healthz']);

export function parseCspOrigins(raw) {
	if (!raw || typeof raw !== 'string') return [];
	const seen = new Set();
	const origins = [];
	for (const token of raw.split(/[\s,]+/)) {
		const trimmed = token.trim();
		if (!trimmed) continue;
		try {
			const parsed = new URL(trimmed);
			if (
				parsed.protocol !== 'https:' ||
				parsed.pathname !== '/' ||
				parsed.search ||
				parsed.hash ||
				parsed.username ||
				parsed.password
			) {
				continue;
			}
			const origin = parsed.origin;
			if (!seen.has(origin)) {
				seen.add(origin);
				origins.push(origin);
			}
		} catch {
			// Ignore malformed or non-HTTPS origin tokens (never allow unsafe-* or wildcards)
		}
	}
	return origins;
}

export function extendWebContentSecurityPolicy(
	csp,
	{ extraScriptSrc = [], extraConnectSrc = [] } = {}
) {
	if (!csp || typeof csp !== 'string') return csp;
	if (extraScriptSrc.length === 0 && extraConnectSrc.length === 0) return csp;

	return csp
		.split(';')
		.map((rawDirective) => {
			const directive = rawDirective.trim();
			if (!directive) return '';
			const tokens = directive.split(/\s+/);
			const name = tokens[0].toLowerCase();
			const additions =
				name === 'script-src'
					? extraScriptSrc
					: name === 'connect-src'
						? extraConnectSrc
						: null;
			if (!additions || additions.length === 0) return directive;
			const existing = new Set(tokens.slice(1));
			for (const origin of additions) {
				if (!existing.has(origin)) {
					tokens.push(origin);
					existing.add(origin);
				}
			}
			return tokens.join(' ');
		})
		.filter(Boolean)
		.join('; ');
}

function isSafeScriptOrHostUrl(value) {
	if (typeof value !== 'string') return false;
	const trimmed = value.trim();
	if (!trimmed || /[\s"'<>]/.test(trimmed)) return false;
	if (trimmed.startsWith('/')) {
		return !trimmed.startsWith('//');
	}
	try {
		const parsed = new URL(trimmed);
		return parsed.protocol === 'https:' && !parsed.username && !parsed.password;
	} catch {
		return false;
	}
}

const ALLOWED_ANALYTICS_FETCH_CREDENTIALS = new Set(['omit', 'same-origin', 'include']);

export function buildDemoAnalyticsConfig({
	scriptSrc = process.env.DEMO_ANALYTICS_SCRIPT_SRC ?? '',
	websiteId = process.env.DEMO_ANALYTICS_WEBSITE_ID ?? '',
	hostUrl = process.env.DEMO_ANALYTICS_HOST_URL ?? '',
	domains = process.env.DEMO_ANALYTICS_DOMAINS ?? '',
	fetchCredentials = process.env.DEMO_ANALYTICS_FETCH_CREDENTIALS ?? ''
} = {}) {
	const trimmedSrc = String(scriptSrc ?? '').trim();
	const trimmedId = String(websiteId ?? '').trim();
	if (!trimmedSrc || !trimmedId) return null;
	if (!isSafeScriptOrHostUrl(trimmedSrc)) return null;
	if (trimmedId.length > 128 || /[\s"'<>]/.test(trimmedId)) return null;

	const attrs = { 'data-website-id': trimmedId };
	const trimmedHost = String(hostUrl ?? '').trim();
	if (trimmedHost && isSafeScriptOrHostUrl(trimmedHost)) {
		attrs['data-host-url'] = trimmedHost;
	}
	const trimmedDomains = String(domains ?? '').trim();
	if (trimmedDomains && trimmedDomains.length <= 256 && !/["'<>]/.test(trimmedDomains)) {
		attrs['data-domains'] = trimmedDomains;
	}
	const trimmedCredentials = String(fetchCredentials ?? '').trim().toLowerCase();
	if (trimmedCredentials && ALLOWED_ANALYTICS_FETCH_CREDENTIALS.has(trimmedCredentials)) {
		attrs['data-fetch-credentials'] = trimmedCredentials;
	}
	return { scriptSrc: trimmedSrc, attrs };
}

const HOP_BY_HOP_HEADERS = new Set([
	'connection',
	'keep-alive',
	'proxy-authenticate',
	'proxy-authorization',
	'proxy-connection',
	'te',
	'trailer',
	'trailers',
	'transfer-encoding',
	'upgrade',
	'host'
]);

export const DEFAULT_DEMO_PREFERENCES = Object.freeze({
	theme: 'system',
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
	updatedAtMs: null
});

/**
 * Splits `rawPath` on `/`, drops empty segments, percent-decodes each segment, and collapses
 * `.` / `..` segments identically to Ktor routing + RFC 3986 path normalization.
 */
export function canonicalizePathSegments(rawPath) {
	const resolved = [];
	const pathname = String(rawPath ?? '').split('?')[0].trim();
	for (const rawSegment of pathname.split('/')) {
		if (!rawSegment) continue;
		let decoded = rawSegment;
		try {
			decoded = decodeURIComponent(rawSegment);
		} catch {
			decoded = rawSegment;
		}
		if (decoded === '' || decoded === '.') continue;
		if (decoded === '..') {
			if (resolved.length > 0) resolved.pop();
			continue;
		}
		resolved.push(decoded);
	}
	return resolved;
}

function segmentsEqual(a, b) {
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) {
		if (a[i] !== b[i]) return false;
	}
	return true;
}

function segmentsStartWith(segments, prefix) {
	if (segments.length < prefix.length) return false;
	for (let i = 0; i < prefix.length; i++) {
		if (segments[i] !== prefix[i]) return false;
	}
	return true;
}

function isBackupDownload(segments) {
	return (
		segments.length === 6 &&
		segmentsStartWith(segments, BACKUP_PREFIX) &&
		segments[5] === 'download'
	);
}

export function problemResponse(status, title, detail, extraHeaders = {}) {
	const body = JSON.stringify({
		type: 'about:blank',
		title,
		status,
		detail
	});
	return new Response(body, {
		status,
		headers: {
			'Content-Type': 'application/problem+json',
			'Cache-Control': 'no-store',
			'X-Content-Type-Options': 'nosniff',
			...extraHeaders
		}
	});
}

function isValidTimeZone(tz) {
	if (typeof tz !== 'string') return false;
	const trimmed = tz.trim();
	if (!trimmed || trimmed.length > 64) return false;
	try {
		Intl.DateTimeFormat(undefined, { timeZone: trimmed });
		return true;
	} catch {
		return false;
	}
}

export function normalizeDemoPreferences(raw, base = DEFAULT_DEMO_PREFERENCES) {
	const input = raw && typeof raw === 'object' ? raw : {};
	let timeZone = base.timeZone;
	if ('timeZone' in input) {
		if (input.timeZone === null || (typeof input.timeZone === 'string' && input.timeZone.trim() === '')) {
			timeZone = null;
		} else if (isValidTimeZone(input.timeZone)) {
			timeZone = input.timeZone.trim();
		}
	}
	return {
		theme: ALLOWED_THEMES.has(input.theme) ? input.theme : base.theme,
		palette: ALLOWED_PALETTES.has(input.palette) ? input.palette : base.palette,
		timeFormat: ALLOWED_TIME_FORMATS.has(input.timeFormat) ? input.timeFormat : base.timeFormat,
		dateFormat: ALLOWED_DATE_FORMATS.has(input.dateFormat) ? input.dateFormat : base.dateFormat,
		defaultStatsRange: ALLOWED_STATS_RANGES.has(input.defaultStatsRange)
			? input.defaultStatsRange
			: base.defaultStatsRange,
		relativeTimestamps:
			typeof input.relativeTimestamps === 'boolean'
				? input.relativeTimestamps
				: base.relativeTimestamps,
		analyticsMetric: ALLOWED_ANALYTICS_METRICS.has(input.analyticsMetric)
			? input.analyticsMetric
			: base.analyticsMetric,
		motionPreference: ALLOWED_MOTION_PREFERENCES.has(input.motionPreference)
			? input.motionPreference
			: base.motionPreference,
		smoothLiveProgress:
			typeof input.smoothLiveProgress === 'boolean'
				? input.smoothLiveProgress
				: base.smoothLiveProgress,
		showDashboardHighlights:
			typeof input.showDashboardHighlights === 'boolean'
				? input.showDashboardHighlights
				: base.showDashboardHighlights,
		timeZone,
		updatedAtMs: typeof input.updatedAtMs === 'number' ? input.updatedAtMs : base.updatedAtMs
	};
}

function readPreferencesCookie(cookieHeader) {
	if (!cookieHeader) return null;
	for (const part of cookieHeader.split(';')) {
		const idx = part.indexOf('=');
		if (idx <= 0) continue;
		const name = part.slice(0, idx).trim();
		if (name !== DEMO_PREFS_COOKIE) continue;
		const value = part.slice(idx + 1).trim();
		if (!value || value.length > MAX_PREFS_BODY_BYTES) return null;
		try {
			const json = Buffer.from(value, 'base64url').toString('utf8');
			const parsed = JSON.parse(json);
			return normalizeDemoPreferences(parsed);
		} catch {
			return null;
		}
	}
	return null;
}

function buildPreferencesCookieHeader(prefs, isSecure) {
	const encoded = Buffer.from(JSON.stringify(prefs), 'utf8').toString('base64url');
	const parts = [
		`${DEMO_PREFS_COOKIE}=${encoded}`,
		'Path=/',
		'SameSite=Lax',
		'HttpOnly',
		'Max-Age=2592000'
	];
	if (isSecure) parts.push('Secure');
	return parts.join('; ');
}

async function readBoundedText(req, maxBytes) {
	const declared = req.headers.get('content-length');
	if (declared !== null) {
		const parsed = Number(declared);
		if (Number.isFinite(parsed) && parsed > maxBytes) {
			return { tooLarge: true, text: '' };
		}
	}
	if (!req.body) return { tooLarge: false, text: '' };
	const reader = req.body.getReader();
	const chunks = [];
	let total = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel().catch(() => {});
				return { tooLarge: true, text: '' };
			}
			chunks.push(value);
		}
	} finally {
		reader.releaseLock();
	}
	return { tooLarge: false, text: Buffer.concat(chunks).toString('utf8') };
}

function isSecureRequest(req, url) {
	const xfProto = req.headers.get('x-forwarded-proto');
	if (xfProto) {
		const last = xfProto.split(',').pop()?.trim().toLowerCase();
		if (last === 'https') return true;
	}
	return url.protocol === 'https:';
}

function isPrivateOrLoopbackIp(rawIp) {
	const ip = rawIp.trim().toLowerCase().replace(/^::ffff:/, '');
	if (!ip) return true;
	if (ip === '::1' || ip === '::' || ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) {
		return true;
	}
	const parts = ip.split('.');
	if (parts.length === 4) {
		const [a, b] = parts.map(Number);
		if (a === 10 || a === 127 || a === 0) return true;
		if (a === 169 && b === 254) return true;
		if (a === 172 && b >= 16 && b <= 31) return true;
		if (a === 192 && b === 168) return true;
		if (a === 100 && b >= 64 && b <= 127) return true;
	}
	return false;
}

export function resolveClientIp(req, server, trustProxyHeaders) {
	if (trustProxyHeaders) {
		const cfIp = req.headers.get('cf-connecting-ip')?.trim();
		if (cfIp) return cfIp;
		const xff = req.headers.get('x-forwarded-for');
		if (xff) {
			const hops = xff
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean);
			// Walk right-to-left skipping trusted internal/cluster proxy hops (e.g. Envoy -> KEDA)
			// so a trailing cluster pod IP never collapses all visitors into one rate-limit bucket,
			// while still ignoring any attacker-prepended leftmost entries.
			for (let i = hops.length - 1; i >= 0; i--) {
				if (!isPrivateOrLoopbackIp(hops[i])) return hops[i];
			}
			if (hops.length > 0) return hops[hops.length - 1];
		}
	}
	return server?.requestIP?.(req)?.address ?? 'unknown';
}

export class FixedWindowRateLimiter {
	constructor({ maxRequests = 240, windowMs = 60_000, now = Date.now } = {}) {
		this.maxRequests = maxRequests;
		this.windowMs = windowMs;
		this.now = now;
		this.buckets = new Map();
	}

	check(key) {
		if (this.maxRequests <= 0) return { allowed: true, retryAfterSec: 0 };
		const currentMs = this.now();
		let bucket = this.buckets.get(key);
		if (!bucket || currentMs >= bucket.resetAtMs) {
			if (this.buckets.size >= MAX_RATE_LIMIT_BUCKETS) {
				this.sweepExpired(currentMs);
				if (this.buckets.size >= MAX_RATE_LIMIT_BUCKETS) {
					const oldestKey = this.buckets.keys().next().value;
					if (oldestKey !== undefined) this.buckets.delete(oldestKey);
				}
			}
			bucket = { count: 0, resetAtMs: currentMs + this.windowMs };
			this.buckets.set(key, bucket);
		}
		if (bucket.count >= this.maxRequests) {
			const retryAfterSec = Math.max(1, Math.ceil((bucket.resetAtMs - currentMs) / 1000));
			return { allowed: false, retryAfterSec };
		}
		bucket.count += 1;
		return { allowed: true, retryAfterSec: 0 };
	}

	sweepExpired(currentMs) {
		for (const [k, b] of this.buckets.entries()) {
			if (currentMs >= b.resetAtMs) this.buckets.delete(k);
		}
	}
}

export class SseConnectionTracker {
	constructor({ maxPerIp = 4, maxGlobal = 100 } = {}) {
		this.maxPerIp = maxPerIp;
		this.maxGlobal = maxGlobal;
		this.activeGlobal = 0;
		this.activeByIp = new Map();
	}

	tryAcquire(ip) {
		if (this.maxGlobal > 0 && this.activeGlobal >= this.maxGlobal) {
			return { allowed: false, status: 503 };
		}
		const currentForIp = this.activeByIp.get(ip) ?? 0;
		if (this.maxPerIp > 0 && currentForIp >= this.maxPerIp) {
			return { allowed: false, status: 429 };
		}
		this.activeGlobal += 1;
		this.activeByIp.set(ip, currentForIp + 1);
		let released = false;
		return {
			allowed: true,
			release: () => {
				if (released) return;
				released = true;
				this.activeGlobal = Math.max(0, this.activeGlobal - 1);
				const remaining = (this.activeByIp.get(ip) ?? 1) - 1;
				if (remaining <= 0) {
					this.activeByIp.delete(ip);
				} else {
					this.activeByIp.set(ip, remaining);
				}
			}
		};
	}
}

function wrapStreamWithRelease(body, release) {
	if (!body) {
		release();
		return null;
	}
	const reader = body.getReader();
	return new ReadableStream({
		async pull(controller) {
			try {
				const { done, value } = await reader.read();
				if (done) {
					release();
					controller.close();
					return;
				}
				if (value) controller.enqueue(value);
			} catch (err) {
				release();
				controller.error(err);
			}
		},
		cancel(reason) {
			release();
			return reader.cancel(reason).catch(() => {});
		}
	});
}

async function handleLocalPreferencesPut(req, url) {
	const { tooLarge, text } = await readBoundedText(req, MAX_PREFS_BODY_BYTES);
	if (tooLarge) {
		return problemResponse(
			413,
			'Payload Too Large',
			`Preferences payload exceeds ${MAX_PREFS_BODY_BYTES} bytes.`
		);
	}
	let body;
	try {
		body = text.trim() ? JSON.parse(text) : {};
	} catch {
		return problemResponse(400, 'Bad Request', 'Request body must be valid JSON.');
	}
	if (!body || typeof body !== 'object' || Array.isArray(body)) {
		return problemResponse(400, 'Bad Request', 'Preferences payload must be a JSON object.');
	}
	const existing = readPreferencesCookie(req.headers.get('cookie')) ?? DEFAULT_DEMO_PREFERENCES;
	const saved = normalizeDemoPreferences({ ...body, updatedAtMs: Date.now() }, existing);
	const setCookie = buildPreferencesCookieHeader(saved, isSecureRequest(req, url));
	return new Response(JSON.stringify(saved), {
		status: 200,
		headers: {
			'Content-Type': 'application/json',
			'Cache-Control': 'no-store',
			'X-Content-Type-Options': 'nosniff',
			'Set-Cookie': setCookie
		}
	});
}

function buildUpstreamHeaders(req, url) {
	const headers = new Headers();
	for (const [key, value] of req.headers.entries()) {
		const lower = key.toLowerCase();
		if (HOP_BY_HOP_HEADERS.has(lower)) continue;
		// Strip proxy-only demo preferences cookie and caller credentials so upstream never sees them
		if (lower === 'cookie' || lower === 'authorization' || lower === 'x-api-key') continue;
		headers.set(key, value);
	}
	const originalHost = req.headers.get('host');
	if (originalHost) headers.set('x-forwarded-host', originalHost);
	const existingProto = req.headers.get('x-forwarded-proto');
	headers.set('x-forwarded-proto', existingProto ?? url.protocol.replace(/:$/, ''));
	return headers;
}

function buildDownstreamHeaders(upstreamHeaders, cspOptions) {
	const headers = new Headers();
	for (const [key, value] of upstreamHeaders.entries()) {
		const lower = key.toLowerCase();
		if (HOP_BY_HOP_HEADERS.has(lower)) continue;
		if (lower === 'content-security-policy' && cspOptions) {
			headers.append(key, extendWebContentSecurityPolicy(value, cspOptions));
			continue;
		}
		headers.append(key, value);
	}
	return headers;
}

/**
 * Evaluates whether an incoming request is blocked by the read-only demo policy.
 */
export function classifyDemoRequest(method, rawPathname) {
	const upperMethod = String(method ?? 'GET').toUpperCase();
	const segments = canonicalizePathSegments(rawPathname);

	if (upperMethod === 'PUT' && rawPathname.trim() === '/api/v1/auth/me/preferences') {
		return { action: 'local-prefs-put', segments };
	}

	if (!SAFE_METHODS.has(upperMethod)) {
		return {
			action: 'block',
			status: 423,
			title: 'Locked',
			detail: DEMO_READ_ONLY_MESSAGE,
			segments
		};
	}

	if (isBackupDownload(segments)) {
		return {
			action: 'block',
			status: 403,
			title: 'Forbidden',
			detail: DEMO_BACKUP_DOWNLOAD_MESSAGE,
			segments
		};
	}

	if (BLOCKED_SAFE_PREFIXES.some((prefix) => segmentsStartWith(segments, prefix))) {
		return {
			action: 'block',
			status: 403,
			title: 'Forbidden',
			detail: DEMO_READ_ONLY_MESSAGE,
			segments
		};
	}

	if (upperMethod === 'GET' && segmentsEqual(segments, PREFS_SEGMENTS)) {
		return { action: 'local-prefs-get', segments };
	}

	if ((upperMethod === 'GET' || upperMethod === 'HEAD') && segmentsEqual(segments, ANALYTICS_CONFIG_SEGMENTS)) {
		return { action: 'local-analytics-config', segments };
	}

	return {
		action: 'allow',
		isSse: upperMethod === 'GET' && segmentsEqual(segments, SSE_SEGMENTS),
		isHealth: segments.length === 1 && HEALTH_SEGMENTS.has(segments[0]),
		segments
	};
}

export function createDemoProxyHandler({
	upstreamUrl,
	fetchImpl = fetch,
	trustProxyHeaders = true,
	cspExtraScriptSrc = parseCspOrigins(process.env.DEMO_CSP_EXTRA_SCRIPT_SRC ?? ''),
	cspExtraConnectSrc = parseCspOrigins(process.env.DEMO_CSP_EXTRA_CONNECT_SRC ?? ''),
	analyticsConfig = buildDemoAnalyticsConfig(),
	rateLimiter = new FixedWindowRateLimiter({
		maxRequests: Number(process.env.DEMO_RATE_LIMIT_MAX_REQUESTS ?? 240),
		windowMs: Number(process.env.DEMO_RATE_LIMIT_WINDOW_MS ?? 60_000)
	}),
	sseTracker = new SseConnectionTracker({
		maxPerIp: Number(process.env.DEMO_MAX_SSE_PER_IP ?? 4),
		maxGlobal: Number(process.env.DEMO_MAX_SSE_GLOBAL ?? 100)
	})
}) {
	const normalizedUpstream = upstreamUrl.replace(/\/+$/, '');
	const cspOptions =
		cspExtraScriptSrc.length > 0 || cspExtraConnectSrc.length > 0
			? { extraScriptSrc: cspExtraScriptSrc, extraConnectSrc: cspExtraConnectSrc }
			: null;
	const analyticsConfigJson = JSON.stringify(analyticsConfig ?? {});

	return async function handleRequest(req, server) {
		const url = new URL(req.url);
		if (url.pathname === '/proxy-healthz' && (req.method === 'GET' || req.method === 'HEAD')) {
			return new Response(JSON.stringify({ status: 'ok' }), {
				status: 200,
				headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
			});
		}

		const decision = classifyDemoRequest(req.method, url.pathname);
		if (decision.action === 'block') {
			return problemResponse(decision.status, decision.title, decision.detail);
		}

		const clientIp = resolveClientIp(req, server, trustProxyHeaders);
		if (!decision.isHealth) {
			const rateCheck = rateLimiter.check(clientIp);
			if (!rateCheck.allowed) {
				return problemResponse(429, 'Too Many Requests', DEMO_RATE_LIMIT_MESSAGE, {
					'Retry-After': String(rateCheck.retryAfterSec)
				});
			}
		}

		if (decision.action === 'local-analytics-config') {
			return new Response(req.method === 'HEAD' ? null : analyticsConfigJson, {
				status: 200,
				headers: {
					'Content-Type': 'application/json; charset=utf-8',
					'Cache-Control': 'public, max-age=300',
					'X-Content-Type-Options': 'nosniff',
					'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"
				}
			});
		}
		if (decision.action === 'local-prefs-put') {
			return handleLocalPreferencesPut(req, url);
		}
		if (decision.action === 'local-prefs-get') {
			const cookiePrefs = readPreferencesCookie(req.headers.get('cookie'));
			if (cookiePrefs) {
				return new Response(JSON.stringify(cookiePrefs), {
					status: 200,
					headers: {
						'Content-Type': 'application/json',
						'Cache-Control': 'no-store',
						'X-Content-Type-Options': 'nosniff'
					}
				});
			}
		}

		let sseLease = null;
		if (decision.isSse) {
			sseLease = sseTracker.tryAcquire(clientIp);
			if (!sseLease.allowed) {
				const title = sseLease.status === 503 ? 'Service Unavailable' : 'Too Many Requests';
				return problemResponse(sseLease.status, title, DEMO_SSE_LIMIT_MESSAGE, {
					'Retry-After': '15'
				});
			}
		}

		// Forward canonical path so double-slash / dot-segment quirks never reach upstream
		const canonicalPath =
			decision.segments.length === 0
				? '/'
				: '/' + decision.segments.map((s) => encodeURIComponent(s)).join('/');
		const targetUrl = `${normalizedUpstream}${canonicalPath}${url.search}`;

		try {
			const upstreamRes = await fetchImpl(targetUrl, {
				method: req.method,
				headers: buildUpstreamHeaders(req, url),
				redirect: 'manual',
				decompress: false,
				signal: req.signal
			});

			const headers = buildDownstreamHeaders(upstreamRes.headers, cspOptions);
			const body =
				req.method === 'HEAD'
					? (sseLease?.release(), null)
					: sseLease
						? wrapStreamWithRelease(upstreamRes.body, sseLease.release)
						: upstreamRes.body;

			if (sseLease && req.signal) {
				req.signal.addEventListener('abort', sseLease.release, { once: true });
			}

			return new Response(body, {
				status: upstreamRes.status,
				statusText: upstreamRes.statusText,
				headers
			});
		} catch (err) {
			sseLease?.release();
			if (req.signal?.aborted) {
				return new Response(null, { status: 499 });
			}
			console.error(`[demo-proxy] Upstream request failed: ${err?.message ?? 'connection failed'}`);
			return problemResponse(502, 'Bad Gateway', DEMO_UPSTREAM_UNAVAILABLE_MESSAGE);
		}
	};
}

export function startDemoProxy({
	host = process.env.DEMO_PROXY_BIND_HOST ?? '0.0.0.0',
	port = Number(process.env.DEMO_PROXY_PORT ?? 8080),
	upstreamUrl = process.env.DEMO_UPSTREAM_URL ?? 'http://127.0.0.1:18080',
	trustProxyHeaders = (process.env.DEMO_TRUST_PROXY_HEADERS ?? 'true').toLowerCase() !== 'false'
} = {}) {
	const handler = createDemoProxyHandler({ upstreamUrl, trustProxyHeaders });
	const server = Bun.serve({
		hostname: host,
		port,
		idleTimeout: 0,
		maxRequestBodySize: MAX_PROXY_BODY_BYTES,
		fetch: handler
	});
	console.log(
		`[demo-proxy] Read-only demo proxy listening on http://${host}:${server.port} -> ${upstreamUrl}`
	);
	return server;
}

if (import.meta.main) {
	const server = startDemoProxy();
	const shutdown = () => {
		server.stop(true);
		process.exit(0);
	};
	process.on('SIGINT', shutdown);
	process.on('SIGTERM', shutdown);
}

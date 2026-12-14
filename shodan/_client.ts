import { z } from "npm:zod@4.3.6";

/**
 * Shared client, schema, and context types for the `@dougschaefer/shodan`
 * model.
 *
 * Shodan is an internet-wide scan database (https://www.shodan.io). This model
 * talks to its REST API at `https://api.shodan.io` plus the keyless InternetDB
 * service at `https://internetdb.shodan.io`. Authentication is a single API key
 * passed as the `key` query parameter on every REST call; InternetDB needs no
 * key at all.
 *
 * Every method here is passive OSINT: it reads Shodan's existing index. The one
 * exception is `requestScan`, which asks Shodan to (re)scan IP addresses you
 * own and spends scan credits. Nothing in this model connects to, logs into, or
 * exploits a third-party device.
 *
 * The API key lives in `globalArguments` and resolves from vault, e.g.:
 *   apiKey: ${{ vault.get(my-vault, shodan-api-key) }}
 *
 * Plain `fetch` (HTTPS + JSON) is used, so the bundle has no native deps.
 */

/** Connection + credentials for one Shodan account. */
export const ShodanGlobalArgsSchema = z.object({
  apiKey: z.string().meta({ sensitive: true }).describe(
    "Shodan API key. Use: ${{ vault.get(<vault>, shodan-api-key) }}",
  ),
  baseUrl: z.string().regex(/^https:\/\//i, "baseUrl must use https")
    .default("https://api.shodan.io").describe(
      "Base URL of the Shodan REST API (https only: the API key rides in the query string)",
    ),
  internetDbUrl: z.string().regex(
    /^https:\/\//i,
    "internetDbUrl must use https",
  ).default("https://internetdb.shodan.io").describe(
    "Base URL of the keyless Shodan InternetDB service (https only)",
  ),
  timeoutMs: z.number().int().positive().default(30000).describe(
    "Per-request timeout in milliseconds",
  ),
});

/** Resolved connection + credentials for one Shodan account. */
export type ShodanGlobalArgs = z.infer<typeof ShodanGlobalArgsSchema>;

/** Trim any trailing slashes from a configured base URL. */
function trimSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

/**
 * An HTTP error from Shodan or InternetDB. `status` carries the HTTP status so
 * callers can treat an expected code (e.g. a DELETE that answers 404 because
 * the target is already gone) as success without parsing the message.
 */
export class ShodanHttpError extends Error {
  /** HTTP status code of the failed response. */
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ShodanHttpError";
    this.status = status;
  }
}

/**
 * Retry policy for rate-limited or briefly unavailable responses. Shodan
 * enforces roughly one request per second and answers HTTP 429 above it.
 * `sleep` is a seam so tests can run the backoff without waiting.
 */
export const retryPolicy = {
  /** Retries after the first attempt (so at most maxRetries + 1 requests). */
  maxRetries: 3,
  /** First backoff when the server sends no Retry-After; doubles per retry. */
  baseDelayMs: 1000,
  /** Upper bound on any single wait, including a server-sent Retry-After. */
  maxDelayMs: 30000,
  /** Wait for `ms` milliseconds. */
  sleep: (ms: number): Promise<void> =>
    new Promise((resolve) => setTimeout(resolve, ms)),
};

/** Statuses worth retrying: rate limit and transient gateway/availability. */
const RETRYABLE_STATUS = new Set([429, 502, 503, 504]);

/**
 * Methods safe to resend. A POST (scan request, alert create/edit) is never
 * retried, so a request that may have been applied is never sent twice.
 */
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "PUT", "DELETE"]);

/**
 * Milliseconds to wait before retry number `attempt` (0-based). Honours a
 * Retry-After header in seconds or as an HTTP date; otherwise backs off
 * exponentially from `retryPolicy.baseDelayMs`. Always capped at
 * `retryPolicy.maxDelayMs`.
 */
export function retryDelayMs(
  retryAfter: string | null,
  attempt: number,
  now: number = Date.now(),
): number {
  const cap = retryPolicy.maxDelayMs;
  if (retryAfter) {
    const secs = Number(retryAfter.trim());
    if (Number.isFinite(secs) && secs >= 0) return Math.min(secs * 1000, cap);
    const at = Date.parse(retryAfter);
    if (!Number.isNaN(at)) return Math.min(Math.max(0, at - now), cap);
  }
  return Math.min(retryPolicy.baseDelayMs * 2 ** attempt, cap);
}

/**
 * Send one request with a per-attempt timeout, retrying 429/502/503/504 for
 * idempotent methods only. Returns the final response and its body text.
 * `label` names the request in errors; it must not contain the API key.
 */
async function sendWithRetry(
  label: string,
  method: string,
  url: string | URL,
  init: { headers: Record<string, string>; body?: string },
  timeoutMs: number,
): Promise<{ res: Response; text: string }> {
  const retryable = IDEMPOTENT_METHODS.has(method.toUpperCase());
  for (let attempt = 0;; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let res: Response;
    let text: string;
    try {
      // The timer stays armed until the body is read, so a server that
      // stalls mid-body still times out.
      res = await fetch(url, { method, ...init, signal: ctrl.signal });
      text = await res.text();
    } catch (err) {
      // The API key rides in the query string, and fetch's network errors
      // quote the full URL, so rethrow without the original message.
      const name = err instanceof Error ? err.name : "Error";
      throw new Error(
        name === "AbortError"
          ? `${label} timed out after ${timeoutMs}ms`
          : `${label} -> network error (${name})`,
      );
    } finally {
      clearTimeout(timer);
    }
    if (
      retryable && RETRYABLE_STATUS.has(res.status) &&
      attempt < retryPolicy.maxRetries
    ) {
      await retryPolicy.sleep(
        retryDelayMs(res.headers.get("retry-after"), attempt),
      );
      continue;
    }
    return { res, text };
  }
}

/**
 * Low-level Shodan REST request. Resolves the JSON (or text) body and throws a
 * {@link ShodanHttpError} on a non-2xx status, surfacing Shodan's
 * `{ "error": ... }` message. The API key is appended to the query string here
 * so callers never handle it. `form`, when present, is sent as an
 * `application/x-www-form-urlencoded` body (used by the scan-request
 * endpoint); `json`, when present, is sent as an `application/json` body (used
 * by the network-alert endpoints). Idempotent requests that hit HTTP 429 or a
 * transient 502/503/504 are retried per {@link retryPolicy}.
 */
export async function shodanRequest(
  g: ShodanGlobalArgs,
  method: string,
  path: string,
  opts: {
    query?: Record<string, string>;
    form?: Record<string, string>;
    json?: unknown;
  } = {},
): Promise<{ status: number; data: unknown }> {
  const url = new URL(trimSlash(g.baseUrl) + path);
  url.searchParams.set("key", g.apiKey);
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    }
  }
  const headers: Record<string, string> = { accept: "application/json" };
  let body: string | undefined;
  if (opts.form) {
    headers["content-type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(opts.form).toString();
  } else if (opts.json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  const sent = await sendWithRetry(
    `Shodan ${method} ${path}`,
    method,
    url,
    { headers, body },
    g.timeoutMs,
  );
  const res = sent.res;
  // A proxy or block page can echo the requested URL, which carries the key;
  // strip it before any part of the body reaches an error message.
  const text = redactSecret(sent.text, g.apiKey);
  let data: unknown = null;
  let jsonOk = true;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
      jsonOk = false;
    }
  }
  if (res.ok && !text.trim()) {
    // Every Shodan endpoint this model calls answers with JSON; an empty 2xx
    // is not a real answer and must not be recorded as an empty result.
    throw new Error(
      `Shodan ${method} ${path} -> HTTP ${res.status} with an empty body`,
    );
  }
  if (res.ok && !jsonOk) {
    // A captive portal or proxy page must not be read as an empty result
    // (total 0, a "valid" query, no alerts): fail loudly instead.
    throw new Error(
      `Shodan ${method} ${path} -> HTTP ${res.status} with a non-JSON body (${
        res.headers.get("content-type") ?? "no content-type"
      }): ${text.slice(0, 200)}`,
    );
  }
  if (!res.ok) {
    const msg = errorMessage(data) ?? text.slice(0, 300);
    throw new ShodanHttpError(
      `Shodan ${method} ${path} -> HTTP ${res.status}: ${msg}`,
      res.status,
    );
  }
  return { status: res.status, data };
}

/**
 * Keyless InternetDB lookup for one IP. Returns the parsed body, or `null` when
 * Shodan has no information for the address (a 404 whose JSON body has a
 * string `detail`, which is a normal "nothing here" answer, not an error; any
 * other 404 throws). Rate-limited or
 * briefly unavailable responses are retried per {@link retryPolicy}.
 */
export async function internetDbLookup(
  g: ShodanGlobalArgs,
  ip: string,
): Promise<unknown | null> {
  const url = `${trimSlash(g.internetDbUrl)}/${encodeURIComponent(ip)}`;
  const { res, text } = await sendWithRetry(
    `InternetDB ${ip}`,
    "GET",
    url,
    { headers: { accept: "application/json" } },
    g.timeoutMs,
  );
  if (res.status === 404) {
    // InternetDB's "no information" answer is a JSON 404 with a string
    // `detail`. Any other 404 (an HTML page from a wrong internetDbUrl or a
    // proxy) is an error, not a negative result.
    let body: unknown = null;
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
    if (
      body && typeof body === "object" && !Array.isArray(body) &&
      typeof (body as Record<string, unknown>).detail === "string"
    ) {
      return null;
    }
    throw new ShodanHttpError(
      `InternetDB ${ip} -> HTTP 404 without InternetDB's JSON detail: ${
        text.slice(0, 200)
      }`,
      404,
    );
  }
  if (!res.ok) {
    throw new ShodanHttpError(
      `InternetDB ${ip} -> HTTP ${res.status}: ${text.slice(0, 200)}`,
      res.status,
    );
  }
  if (!text.trim()) {
    throw new Error(
      `InternetDB ${ip} -> HTTP ${res.status} with an empty body`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(
      `InternetDB ${ip} -> HTTP ${res.status} with a non-JSON body: ${
        text.slice(0, 200)
      }`,
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `InternetDB ${ip} -> HTTP ${res.status} with a non-object JSON body`,
    );
  }
  return parsed;
}

/**
 * Replace every occurrence of `secret` in `text` (raw, percent-encoded and
 * form-encoded) with `***`, so a response body that echoes the request URL
 * never carries the API key into an error message or log.
 */
export function redactSecret(text: string, secret: string): string {
  if (!secret) return text;
  const forms = new Set([
    secret,
    encodeURIComponent(secret),
    new URLSearchParams({ k: secret }).toString().slice(2),
  ]);
  let out = text;
  for (const f of forms) if (f) out = out.split(f).join("***");
  return out;
}

/** Pull Shodan's `{ "error": "..." }` message out of a response body, if present. */
function errorMessage(data: unknown): string | undefined {
  if (data && typeof data === "object") {
    const e = (data as Record<string, unknown>).error;
    if (typeof e === "string") return e;
    const d = (data as Record<string, unknown>).detail;
    if (typeof d === "string") return d;
  }
  return undefined;
}

/** A Shodan search/host banner trimmed to the fields worth showing on a screen. */
export interface ShodanDevice {
  ip: string;
  port: number;
  transport: string;
  org: string;
  isp: string;
  asn: string;
  product: string;
  version: string;
  os: string;
  hostnames: string[];
  domains: string[];
  city: string;
  country: string;
  countryCode: string;
  httpTitle: string;
  httpServer: string;
  vulns: string[];
  tags: string[];
  hasScreenshot: boolean;
  timestamp: string;
}

/** Map one raw Shodan match/banner object to the trimmed {@link ShodanDevice} shape. */
export function mapDevice(raw: unknown): ShodanDevice {
  const m = (raw ?? {}) as Record<string, unknown>;
  const loc = (m.location ?? {}) as Record<string, unknown>;
  const http = (m.http ?? {}) as Record<string, unknown>;
  const opts = (m.opts ?? {}) as Record<string, unknown>;
  const str = (
    v: unknown,
  ): string => (v === undefined || v === null ? "" : String(v));
  const arr = (v: unknown): string[] =>
    Array.isArray(v) ? v.map((x) => String(x)) : [];
  return {
    ip: str(m.ip_str),
    port: Number(m.port ?? 0),
    transport: str(m.transport),
    org: str(m.org),
    isp: str(m.isp),
    asn: str(m.asn),
    product: str(m.product),
    version: str(m.version),
    os: str(m.os),
    hostnames: arr(m.hostnames),
    domains: arr(m.domains),
    city: str(loc.city),
    country: str(loc.country_name),
    countryCode: str(loc.country_code),
    httpTitle: str(http.title),
    httpServer: str(http.server),
    vulns: m.vulns && typeof m.vulns === "object" && !Array.isArray(m.vulns)
      ? Object.keys(m.vulns as Record<string, unknown>)
      : arr(m.vulns),
    tags: arr(m.tags),
    hasScreenshot: Boolean(opts.screenshot) ||
      Boolean((m as Record<string, unknown>).screenshot),
    timestamp: str(m.timestamp),
  };
}

/**
 * Flatten Shodan's facet structure (`{ facet: [{ count, value }, ...] }`) into a
 * plain record so it is easy to read off a workflow output.
 */
export function mapFacets(
  raw: unknown,
): Record<string, Array<{ value: string; count: number }>> {
  const out: Record<string, Array<{ value: string; count: number }>> = {};
  if (raw && typeof raw === "object") {
    for (
      const [facet, rows] of Object.entries(raw as Record<string, unknown>)
    ) {
      if (Array.isArray(rows)) {
        out[facet] = rows.map((r) => {
          const o = (r ?? {}) as Record<string, unknown>;
          return { value: String(o.value ?? ""), count: Number(o.count ?? 0) };
        });
      }
    }
  }
  return out;
}

/**
 * Compose a Shodan search query from a base query plus optional `city` and
 * `country` convenience filters, so a recon run can be scoped to a place
 * without the caller hand-writing Shodan filter syntax.
 */
export function composeQuery(
  query: string,
  city?: string,
  country?: string,
): string {
  const parts = [query.trim()];
  if (city && city.trim()) parts.push(`city:${JSON.stringify(city.trim())}`);
  if (country && country.trim()) {
    parts.push(`country:${JSON.stringify(country.trim())}`);
  }
  return parts.filter((p) => p.length > 0).join(" ");
}

/**
 * Turn a Shodan query into a short, name-safe slug used to name the data
 * instance a method writes. Callers prefix it per method (e.g. `search-`,
 * `count-`) so different methods never collide on one data name.
 */
export function slugify(query: string, fallback = "all"): string {
  return query.replace(/[^a-zA-Z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(
    0,
    40,
  ) || fallback;
}

/**
 * Short, stable hex hash (32-bit FNV-1a) of a string. Used to keep instance
 * names distinct when the readable slug is truncated or loses characters.
 */
export function shortHash(value: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < value.length; i++) {
    h ^= value.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

/**
 * The one naming helper for query-keyed instances (search, count, tokens, DNS
 * lists). The readable slug is followed by a hash of the FULL input, so two
 * queries that share a 40-character prefix (e.g. the same query scoped to
 * different cities) never share a name; `page`, when given, keeps each page of
 * a paged result in its own instance.
 */
export function queryInstanceName(
  prefix: string,
  query: string,
  page?: number,
): string {
  const base = `${prefix}-${slugify(query)}-${shortHash(query)}`;
  return page === undefined ? base : `${base}-p${page}`;
}

/**
 * Validate one IPv4 or IPv6 address (no CIDR prefix) before it is placed in a
 * URL path or an instance name. Returns the trimmed address.
 */
export function assertIp(ip: string): string {
  const v = ip.trim();
  const ok = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(v)
    ? v.split(".").every((o) => Number(o) <= 255)
    : /^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$/.test(v) && v.length <= 45;
  if (!ok) throw new Error(`not a single IP address: '${ip}'`);
  return v;
}

/**
 * Name-safe form of a validated IP for instance names: IPv4 is kept as is
 * (dots are name-safe), IPv6 colons become `-` and letters are lowercased.
 */
export function ipSlug(ip: string): string {
  return ip.toLowerCase().replace(/[^a-z0-9.]/g, "-");
}

/**
 * Find `name:value` pairs left in the free-text part of a tokenized Shodan
 * query. Shodan's tokens endpoint escapes the colon of a filter it does not
 * recognise (`bogus\:x`) and leaves it in the search string, so these are the
 * filter names it ignored. Returns the distinct names in order of appearance.
 */
export function unrecognizedFilterNames(freeText: string): string[] {
  const out: string[] = [];
  for (const m of freeText.matchAll(/(?:^|\s)-?([A-Za-z_][\w.]*)\\?:/g)) {
    if (!out.includes(m[1])) out.push(m[1]);
  }
  return out;
}

/** Split a comma/whitespace-separated list, trimming and dropping empties. */
export function splitList(value: string): string[] {
  return value.split(/[\s,]+/).map((v) => v.trim()).filter((v) => v.length);
}

/**
 * Parse the IP / CIDR list a network alert monitors. Accepts IPv4 or IPv6
 * addresses with an optional `/prefix`, separated by commas or whitespace.
 * Throws on an empty list or a token that is not address-shaped, so a typo
 * never reaches Shodan as a silently ignored filter.
 */
export function parseIpList(value: string): string[] {
  const ips = splitList(value);
  if (ips.length === 0) {
    throw new Error("ips is empty; pass at least one IP or CIDR range");
  }
  const bad = ips.filter((ip) => !isIpOrCidr(ip));
  if (bad.length) {
    throw new Error(`not an IP or CIDR range: ${bad.join(", ")}`);
  }
  return ips;
}

/**
 * True when `value` is an IPv4 address (octets 0-255) or an IPv6 address,
 * optionally followed by a `/prefix` within the family's range (0-32 for IPv4,
 * 0-128 for IPv6).
 */
export function isIpOrCidr(value: string): boolean {
  const m = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(value);
  if (!m) return false;
  const [, addr, prefix] = m;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(addr)) {
    if (!addr.split(".").every((o) => Number(o) <= 255)) return false;
    return prefix === undefined || Number(prefix) <= 32;
  }
  if (/^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$/.test(addr) && addr.length <= 45) {
    return prefix === undefined || Number(prefix) <= 128;
  }
  return false;
}

/**
 * Validate a Shodan network-alert id before it is placed in a URL path.
 * Alert ids are short alphanumeric strings (e.g. `ALERTID0000TEST1`).
 */
export function assertAlertId(id: string): string {
  const v = id.trim();
  if (!/^[A-Za-z0-9]{1,64}$/.test(v)) {
    throw new Error(`invalid alert id '${id}'; expected an alphanumeric id`);
  }
  return v;
}

/**
 * Validate a notifier id (`default` or an alphanumeric id from
 * `listNotifiers`) before it is placed in a URL path.
 */
export function assertNotifierId(id: string): string {
  const v = id.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(v)) {
    throw new Error(`invalid notifier id '${id}'`);
  }
  return v;
}

/**
 * Parse a comma-separated list of alert trigger names (as listed by
 * `listAlertTriggers`, e.g. `new_service,vulnerable`) into the single path
 * segment Shodan expects. Names are lowercase letters, digits and `_`.
 */
export function parseTriggerList(value: string): string {
  const names = splitList(value);
  if (names.length === 0) throw new Error("triggers is empty");
  const bad = names.filter((n) => !/^[a-z0-9_]{1,64}$/.test(n));
  if (bad.length) {
    throw new Error(`invalid trigger name(s): ${bad.join(", ")}`);
  }
  return names.join(",");
}

/** A Shodan network alert trimmed to the fields worth acting on. */
export interface ShodanAlert {
  alertId: string;
  name: string;
  ips: string[];
  size: number;
  created: string;
  expires: number;
  expiration: string;
  hasTriggers: boolean;
  triggers: string[];
  notifiers: string[];
}

/**
 * Map one raw alert object (from `/shodan/alert/info` or
 * `/shodan/alert/{id}/info`) onto {@link ShodanAlert}. Notifiers are reduced
 * to their ids: a notifier's arguments can hold an email address or a webhook
 * URL, which do not belong in stored data.
 */
export function mapAlert(raw: unknown): ShodanAlert {
  const a = (raw ?? {}) as Record<string, unknown>;
  const filters = (a.filters ?? {}) as Record<string, unknown>;
  const ip = filters.ip;
  const ips = Array.isArray(ip)
    ? ip.map((x) => String(x))
    : typeof ip === "string"
    ? [ip]
    : [];
  const triggers = a.triggers && typeof a.triggers === "object"
    ? Object.keys(a.triggers as Record<string, unknown>)
    : [];
  const notifiers = Array.isArray(a.notifiers)
    ? a.notifiers.map((n) =>
      n && typeof n === "object"
        ? String((n as Record<string, unknown>).id ?? "")
        : String(n)
    ).filter((n) => n.length)
    : [];
  const num = (v: unknown): number => {
    const n = Number(v ?? 0);
    return Number.isFinite(n) ? n : 0;
  };
  return {
    alertId: String(a.id ?? ""),
    name: String(a.name ?? ""),
    ips,
    size: num(a.size),
    created: String(a.created ?? ""),
    expires: num(a.expires),
    expiration: a.expiration == null ? "" : String(a.expiration),
    hasTriggers: Boolean(a.has_triggers ?? triggers.length > 0),
    triggers,
    notifiers,
  };
}

/**
 * Reduce a network-alert write response to what is safe to store. Create and
 * edit answer with the alert object, whose notifiers can carry an email
 * address or webhook URL in their arguments, so it goes through
 * {@link mapAlert}; trigger and notifier calls answer `{ "success": true }`.
 * Anything else is dropped rather than stored verbatim.
 */
export function sanitizeAlertResponse(raw: unknown): unknown {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const o = raw as Record<string, unknown>;
  if ("id" in o || "filters" in o || "notifiers" in o) return mapAlert(o);
  if ("success" in o) return { success: Boolean(o.success) };
  return null;
}

/** Minimal shape of the swamp method context this model uses. */
export interface MethodContext {
  globalArgs: ShodanGlobalArgs;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    spec: string,
    instance: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
}

/** Reference returned by `writeResource`, returned from a method's execute. */
export interface DataHandle {
  name: string;
  specName: string;
}

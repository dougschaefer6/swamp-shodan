import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import {
  composeQuery,
  type DataHandle,
  internetDbLookup,
  mapAlert,
  mapDevice,
  mapFacets,
  type MethodContext,
  parseIpList,
  parseTriggerList,
  queryInstanceName,
  redactSecret,
  retryDelayMs,
  retryPolicy,
  sanitizeAlertResponse,
  type ShodanGlobalArgs,
  slugify,
  unrecognizedFilterNames,
} from "./_client.ts";
import { model } from "./shodan.ts";

const g: ShodanGlobalArgs = {
  apiKey: "test-key",
  baseUrl: "https://api.shodan.io",
  internetDbUrl: "https://internetdb.shodan.io",
  timeoutMs: 5000,
};

/** Swap `globalThis.fetch` for a stub; returns a restore function. */
function mockFetch(
  handler: (
    url: string,
    init?: RequestInit,
  ) => { status: number; body: string },
): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const { status, body } = handler(url, init);
    return Promise.resolve(new Response(body, { status }));
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

/** A fake method context that records every `writeResource` call. */
function fakeContext(): {
  ctx: MethodContext;
  writes: Array<{ spec: string; name: string; data: Record<string, unknown> }>;
} {
  const writes: Array<
    { spec: string; name: string; data: Record<string, unknown> }
  > = [];
  const ctx: MethodContext = {
    globalArgs: g,
    logger: { info: () => {}, warning: () => {} },
    writeResource: (spec, name, data): Promise<DataHandle> => {
      writes.push({ spec, name, data });
      return Promise.resolve({ name, specName: spec });
    },
  };
  return { ctx, writes };
}

// deno-lint-ignore no-explicit-any
const methods = model.methods as Record<string, any>;

Deno.test("model exposes the expected methods and type", () => {
  assertEquals(model.type, "@dougschaefer/shodan");
  for (
    const m of [
      "accountInfo",
      "search",
      "count",
      "host",
      "internetdb",
      "requestScan",
      "scanStatus",
      "searchTokens",
      "searchFacets",
      "searchFilters",
      "dnsDomain",
      "dnsResolve",
      "dnsReverse",
      "listAlerts",
      "getAlert",
      "listAlertTriggers",
      "listNotifiers",
      "createAlert",
      "editAlert",
      "deleteAlert",
      "enableAlertTrigger",
      "disableAlertTrigger",
      "addAlertNotifier",
      "removeAlertNotifier",
    ]
  ) {
    assert(m in methods, `missing method ${m}`);
  }
});

Deno.test("model version ends its upgrades chain", () => {
  const last = model.upgrades[model.upgrades.length - 1];
  assertEquals(last.toVersion, model.version);
  const old = { apiKey: "test-key" };
  assertEquals(last.upgradeAttributes(old), old);
});

Deno.test("scanStatus with an id GETs that scan and writes one resource", async () => {
  const calls: Array<{ url: string; method?: string }> = [];
  const restore = mockFetch((url, init) => {
    calls.push({ url, method: init?.method });
    return {
      status: 200,
      body: JSON.stringify({
        id: "ABC123",
        status: "DONE",
        count: 2,
        created: "2026-10-07T10:00:00.000000",
      }),
    };
  });
  const { ctx, writes } = fakeContext();
  let result: { dataHandles: DataHandle[] };
  try {
    result = await methods.scanStatus.execute({ id: "ABC123" }, ctx);
  } finally {
    restore();
  }
  assertEquals(calls.length, 1);
  assertEquals(calls[0].method, "GET");
  assertEquals(new URL(calls[0].url).pathname, "/shodan/scan/ABC123");
  assertEquals(result.dataHandles.length, 1);
  assertEquals(writes[0].spec, "scanStatus");
  assertEquals(writes[0].name, "scan-ABC123");
  assertEquals(writes[0].data.scanId, "ABC123");
  assertEquals(writes[0].data.status, "DONE");
  assertEquals(writes[0].data.count, 2);
  assertEquals(writes[0].data.created, "2026-10-07T10:00:00.000000");
});

Deno.test("scanStatus without an id lists every scan", async () => {
  let path = "";
  let page: string | null = null;
  const restore = mockFetch((url) => {
    path = new URL(url).pathname;
    page = new URL(url).searchParams.get("page");
    return {
      status: 200,
      body: JSON.stringify({
        total: 2,
        matches: [
          {
            id: "SCAN1",
            status: "DONE",
            size: 4,
            created: "2026-10-06T09:00:00",
          },
          {
            id: "SCAN2",
            status: "PROCESSING",
            size: 1,
            created: "2026-10-07T09:00:00",
          },
        ],
      }),
    };
  });
  const { ctx, writes } = fakeContext();
  try {
    await methods.scanStatus.execute({}, ctx);
  } finally {
    restore();
  }
  assertEquals(path, "/shodan/scans");
  assertEquals(page, "1");
  assertEquals(writes.map((w) => w.name), [
    "scan-SCAN1",
    "scan-SCAN2",
    "scan-list",
  ]);
  assertEquals(writes[0].data.count, 4);
  assertEquals(writes[1].data.status, "PROCESSING");
  assertEquals(writes[2].spec, "scanList");
  assertEquals(writes[2].data.total, 2);
  assertEquals(writes[2].data.truncated, false);
  assertEquals(writes[2].data.scanIds, ["SCAN1", "SCAN2"]);
});

Deno.test("scanStatus surfaces an unknown scan id as an error", async () => {
  const restore = mockFetch(() => ({
    status: 404,
    body: JSON.stringify({ error: "Scan not found" }),
  }));
  const { ctx, writes } = fakeContext();
  try {
    await assertRejects(
      () => methods.scanStatus.execute({ id: "NOPE" }, ctx),
      Error,
      "Scan not found",
    );
  } finally {
    restore();
  }
  assertEquals(writes.length, 0);
});

Deno.test("accountInfo maps Shodan credit fields", async () => {
  const restore = mockFetch(() => ({
    status: 200,
    body: JSON.stringify({
      plan: "dev",
      query_credits: 100,
      scan_credits: 100,
      unlocked: true,
    }),
  }));
  const { ctx, writes } = fakeContext();
  try {
    await methods.accountInfo.execute({}, ctx);
  } finally {
    restore();
  }
  assertEquals(writes.length, 1);
  assertEquals(writes[0].spec, "account");
  assertEquals(writes[0].data.queryCredits, 100);
  assertEquals(writes[0].data.unlocked, true);
});

Deno.test("search maps devices, flags truncation, and names the instance per method", async () => {
  const restore = mockFetch((url) => {
    assert(url.includes("/shodan/host/search"));
    return {
      status: 200,
      body: JSON.stringify({
        total: 260,
        matches: [
          {
            ip_str: "192.0.2.10",
            port: 8081,
            product: "Crestron TSW-750",
            location: { city: "Example City" },
          },
        ],
        facets: { org: [{ value: "Example ISP", count: 47 }] },
      }),
    };
  });
  const { ctx, writes } = fakeContext();
  try {
    await methods.search.execute(
      { query: 'product:"Crestron"', country: "US", page: 1, limit: 25 },
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(writes[0].spec, "searchResult");
  assert(writes[0].name.startsWith("search-"));
  assertEquals(writes[0].data.total, 260);
  assertEquals(writes[0].data.returned, 1);
  assertEquals(writes[0].data.truncated, true);
});

Deno.test("count names its instance distinctly from search", async () => {
  const restore = mockFetch(() => ({
    status: 200,
    body: JSON.stringify({ total: 260, facets: {} }),
  }));
  const { ctx, writes } = fakeContext();
  try {
    await methods.count.execute(
      { query: 'product:"Crestron"', country: "US" },
      ctx,
    );
  } finally {
    restore();
  }
  assertEquals(writes[0].spec, "countResult");
  assert(writes[0].name.startsWith("count-"));
});

Deno.test("a failing API call throws before any data is written", async () => {
  const restore = mockFetch(() => ({
    status: 401,
    body: JSON.stringify({ error: "Invalid API key" }),
  }));
  const { ctx, writes } = fakeContext();
  try {
    await assertRejects(
      () => methods.accountInfo.execute({}, ctx),
      Error,
      "401",
    );
  } finally {
    restore();
  }
  assertEquals(writes.length, 0);
});

Deno.test("composeQuery appends city and country filters with quoting", () => {
  assertEquals(composeQuery('product:"Crestron"'), 'product:"Crestron"');
  assertEquals(
    composeQuery("webex", "Indianapolis", "US"),
    'webex city:"Indianapolis" country:"US"',
  );
  assertEquals(composeQuery("webex", "", ""), "webex");
});

Deno.test("slugify normalizes, truncates, and falls back", () => {
  assertEquals(
    slugify('product:"Crestron" country:"US"'),
    "product-Crestron-country-US",
  );
  assertEquals(slugify("   "), "all");
  assert(slugify("x".repeat(80)).length <= 40);
});

Deno.test("mapDevice extracts fields and tolerates missing data", () => {
  const dev = mapDevice({
    ip_str: "192.0.2.10",
    port: 8081,
    location: { country_code: "US" },
    vulns: { "CVE-2019-3929": {} },
  });
  assertEquals(dev.ip, "192.0.2.10");
  assertEquals(dev.countryCode, "US");
  assertEquals(dev.vulns, ["CVE-2019-3929"]);
  const empty = mapDevice({});
  assertEquals(empty.ip, "");
  assertEquals(empty.vulns, []);
});

Deno.test("mapFacets flattens facet rows and tolerates non-objects", () => {
  const f = mapFacets({ org: [{ value: "Acme", count: 5 }] });
  assertEquals(f.org, [{ value: "Acme", count: 5 }]);
  assertEquals(mapFacets(null), {});
});

Deno.test("internetDbLookup returns null on 404 and parses on 200", async () => {
  let restore = mockFetch(() => ({
    status: 404,
    body: '{"detail":"No information"}',
  }));
  try {
    assertEquals(await internetDbLookup(g, "192.0.2.1"), null);
  } finally {
    restore();
  }
  restore = mockFetch(() => ({
    status: 200,
    body: JSON.stringify({ ip: "192.0.2.2", ports: [22, 80] }),
  }));
  try {
    const r = await internetDbLookup(g, "192.0.2.2") as {
      ip: string;
      ports: number[];
    };
    assertEquals(r.ports, [22, 80]);
  } finally {
    restore();
  }
});

Deno.test("scanStatus refuses a blank id instead of listing every scan", async () => {
  const calls: Array<{ url: string }> = [];
  const restore = mockFetch((url) => {
    calls.push({ url });
    return { status: 200, body: "{}" };
  });
  const { ctx } = fakeContext();
  try {
    await assertRejects(
      () => methods.scanStatus.execute({ id: "   " }, ctx),
      Error,
      "id is blank",
    );
  } finally {
    restore();
  }
  assertEquals(calls.length, 0);
});

Deno.test("scanStatus surfaces an HTML 404 without crashing", async () => {
  const restore = mockFetch(() => ({
    status: 404,
    body: "<html><body>404 Not Found</body></html>",
  }));
  const { ctx } = fakeContext();
  try {
    await assertRejects(
      () => methods.scanStatus.execute({ id: "NOPE" }, ctx),
      Error,
      "HTTP 404",
    );
  } finally {
    restore();
  }
});

Deno.test("scanStatus skips id-less entries and tolerates a bad count", async () => {
  const restore = mockFetch(() => ({
    status: 200,
    body: JSON.stringify({
      total: 3,
      matches: [{ status: "DONE" }, { id: "S1", status: "DONE", size: "x" }],
    }),
  }));
  const { ctx, writes } = fakeContext();
  try {
    await methods.scanStatus.execute({}, ctx);
  } finally {
    restore();
  }
  const scans = writes.filter((w) => w.spec === "scanStatus");
  assertEquals(scans.length, 1);
  assertEquals(scans[0].data.scanId, "S1");
  assertEquals(scans[0].data.count, 0);
});

Deno.test("a network error never exposes the API key", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (() =>
    Promise.reject(
      new TypeError(
        "error sending request for url (https://api.shodan.io/shodan/scans?key=SECRETKEY123)",
      ),
    )) as typeof fetch;
  const { ctx } = fakeContext();
  try {
    const err = await assertRejects(
      () => methods.scanStatus.execute({}, ctx),
      Error,
    );
    assertEquals(String(err).includes("SECRETKEY123"), false);
  } finally {
    globalThis.fetch = original;
  }
});

/** Run one method against a single stubbed JSON response; returns the calls and writes. */
async function runStub(
  method: string,
  args: Record<string, unknown>,
  body: unknown,
  status = 200,
) {
  const calls: Array<{ url: URL; method?: string; body?: string }> = [];
  const restore = mockFetch((url, init) => {
    calls.push({
      url: new URL(url),
      method: init?.method,
      body: init?.body as string | undefined,
    });
    return { status, body: JSON.stringify(body) };
  });
  const { ctx, writes } = fakeContext();
  try {
    const result = await methods[method].execute(args, ctx);
    return { calls, writes, result };
  } finally {
    restore();
  }
}

Deno.test("searchTokens flags filters Shodan folded into free text", async () => {
  const { calls, writes } = await runStub(
    "searchTokens",
    { query: 'product:"Crestron" bogus:x' },
    {
      attributes: { ports: [] },
      errors: [],
      string: "bogus\\:x",
      filters: ["product"],
    },
  );
  assertEquals(calls[0].url.pathname, "/shodan/host/search/tokens");
  assertEquals(
    calls[0].url.searchParams.get("query"),
    'product:"Crestron" bogus:x',
  );
  assertEquals(writes[0].spec, "searchTokens");
  assertEquals(writes[0].data.filters, ["product"]);
  assertEquals(writes[0].data.unrecognizedFilters, ["bogus"]);
  assertEquals(writes[0].data.valid, false);
});

Deno.test("unrecognizedFilterNames ignores plain words and dedupes", () => {
  assertEquals(unrecognizedFilterNames("apache"), []);
  assertEquals(
    unrecognizedFilterNames("foo\\:1 -bar.baz\\:2 foo\\:3 word"),
    ["foo", "bar.baz"],
  );
});

Deno.test("searchFacets and searchFilters write the name lists", async () => {
  const f = await runStub("searchFacets", {}, ["asn", "city"]);
  assertEquals(f.calls[0].url.pathname, "/shodan/host/search/facets");
  assertEquals(f.writes[0].name, "facets");
  assertEquals(f.writes[0].data.count, 2);
  const g2 = await runStub("searchFilters", {}, ["all", "port", "product"]);
  assertEquals(g2.calls[0].url.pathname, "/shodan/host/search/filters");
  assertEquals(g2.writes[0].name, "filters");
  assertEquals(g2.writes[0].data.names, ["all", "port", "product"]);
});

Deno.test("dnsResolve maps hostnames and lists the unresolved", async () => {
  const { calls, writes } = await runStub(
    "dnsResolve",
    { hostnames: "a.example.com, b.example.com" },
    { "a.example.com": "192.0.2.1", "b.example.com": null },
  );
  assertEquals(calls[0].url.pathname, "/dns/resolve");
  assertEquals(
    calls[0].url.searchParams.get("hostnames"),
    "a.example.com,b.example.com",
  );
  assertEquals(writes[0].data.hostnames, {
    "a.example.com": "192.0.2.1",
    "b.example.com": null,
  });
  assertEquals(writes[0].data.unresolved, ["b.example.com"]);
});

Deno.test("dnsReverse maps IPs and refuses CIDR ranges", async () => {
  const { calls, writes } = await runStub(
    "dnsReverse",
    { ips: "192.0.2.1,192.0.2.2" },
    { "192.0.2.1": ["host.example.com"], "192.0.2.2": null },
  );
  assertEquals(calls[0].url.pathname, "/dns/reverse");
  assertEquals(writes[0].data.ips, {
    "192.0.2.1": ["host.example.com"],
    "192.0.2.2": [],
  });
  assertEquals(writes[0].data.unresolved, ["192.0.2.2"]);
  await assertRejects(
    () => runStub("dnsReverse", { ips: "192.0.2.0/24" }, {}),
    Error,
    "CIDR",
  );
});

Deno.test("dnsDomain passes history, type and page and maps records", async () => {
  const { calls, writes } = await runStub(
    "dnsDomain",
    { domain: "Example.com", history: true, type: "MX", page: 2 },
    {
      domain: "example.com",
      tags: ["ipv6"],
      subdomains: ["www"],
      data: [{
        subdomain: "",
        type: "MX",
        value: "mx.example.com",
        last_seen: "2026-12-01",
      }],
      more: true,
    },
  );
  assertEquals(calls[0].url.pathname, "/dns/domain/example.com");
  assertEquals(calls[0].url.searchParams.get("history"), "true");
  assertEquals(calls[0].url.searchParams.get("type"), "MX");
  assertEquals(calls[0].url.searchParams.get("page"), "2");
  assert(writes[0].name.startsWith("domain-example-com-"));
  assert(writes[0].name.endsWith("-p2"));
  const other = await runStub(
    "dnsDomain",
    { domain: "example.com", history: true, type: "A", page: 2 },
    { data: [] },
  );
  assert(
    other.writes[0].name !== writes[0].name,
    "a different record type must not share the instance name",
  );
  assertEquals(writes[0].data.records, [{
    subdomain: "",
    type: "MX",
    value: "mx.example.com",
    lastSeen: "2026-12-01",
  }]);
  assertEquals(writes[0].data.more, true);
  await assertRejects(
    () => runStub("dnsDomain", { domain: "a/b", history: false, page: 1 }, {}),
    Error,
    "not a domain",
  );
});

const ALERT = {
  id: "ALERTID0000TEST1",
  name: "Office ranges",
  filters: { ip: ["192.0.2.0/24"] },
  size: 256,
  created: "2026-12-01T00:00:00",
  expires: 0,
  expiration: null,
  has_triggers: true,
  triggers: { new_service: {}, vulnerable: {} },
  notifiers: [{
    id: "default",
    provider: "email",
    args: { to: "x@example.com" },
  }],
};

Deno.test("mapAlert keeps notifier ids and drops their arguments", () => {
  const a = mapAlert(ALERT);
  assertEquals(a.alertId, "ALERTID0000TEST1");
  assertEquals(a.ips, ["192.0.2.0/24"]);
  assertEquals(a.triggers, ["new_service", "vulnerable"]);
  assertEquals(a.notifiers, ["default"]);
  assert(!JSON.stringify(a).includes("example.com"));
});

Deno.test("listAlerts writes one alert resource per alert", async () => {
  const { calls, writes } = await runStub("listAlerts", {}, [ALERT]);
  assertEquals(calls[0].url.pathname, "/shodan/alert/info");
  assertEquals(writes.length, 1);
  assertEquals(writes[0].name, "alert-ALERTID0000TEST1");
});

Deno.test("getAlert validates the id before building the path", async () => {
  const { calls } = await runStub(
    "getAlert",
    { id: "ALERTID0000TEST1" },
    ALERT,
  );
  assertEquals(calls[0].url.pathname, "/shodan/alert/ALERTID0000TEST1/info");
  await assertRejects(
    () => runStub("getAlert", { id: "../../api-info" }, {}),
    Error,
    "invalid alert id",
  );
});

Deno.test("listNotifiers stores argument names, never values", async () => {
  const { writes } = await runStub("listNotifiers", {}, {
    matches: [{
      id: "default",
      provider: "slack",
      description: null,
      args: { webhook_url: "https://hooks.example.com/secret" },
    }],
    total: 1,
  });
  assertEquals(writes[0].data.notifiers, [{
    id: "default",
    provider: "slack",
    description: "",
    argNames: ["webhook_url"],
  }]);
  assert(!JSON.stringify(writes[0].data).includes("secret"));
});

Deno.test("alert write methods default to dry-run", () => {
  for (
    const [m, input] of [
      ["createAlert", { name: "n", ips: "192.0.2.1" }],
      ["editAlert", { id: "ABC", ips: "192.0.2.1" }],
      ["deleteAlert", { id: "ABC" }],
      ["enableAlertTrigger", { id: "ABC", triggers: "any" }],
      ["disableAlertTrigger", { id: "ABC", triggers: "any" }],
      ["addAlertNotifier", { id: "ABC", notifierId: "default" }],
      ["removeAlertNotifier", { id: "ABC", notifierId: "default" }],
    ] as const
  ) {
    assertEquals(methods[m].arguments.parse(input).dryRun, true, m);
  }
});

Deno.test("createAlert dry-run sends nothing and records the request", async () => {
  const { calls, writes } = await runStub(
    "createAlert",
    { name: "Office", ips: "192.0.2.0/24, 198.51.100.7", dryRun: true },
    {},
  );
  assertEquals(calls.length, 0);
  assertEquals(writes[0].spec, "alertChange");
  assertEquals(writes[0].data.executed, false);
  assertEquals(writes[0].data.request, {
    method: "POST",
    path: "/shodan/alert",
    body: { name: "Office", filters: { ip: ["192.0.2.0/24", "198.51.100.7"] } },
  });
});

/** Answer the alert listing with `existing` and any other call with `created`. */
async function runCreate(
  args: Record<string, unknown>,
  existing: unknown[],
  created: unknown,
) {
  const calls: Array<{ url: URL; method?: string; body?: string }> = [];
  const restore = mockFetch((url, init) => {
    const u = new URL(url);
    calls.push({ url: u, method: init?.method, body: init?.body as string });
    return {
      status: 200,
      body: JSON.stringify(
        u.pathname === "/shodan/alert/info" ? existing : created,
      ),
    };
  });
  const { ctx, writes } = fakeContext();
  try {
    await methods.createAlert.execute(args, ctx);
    return { calls, writes };
  } finally {
    restore();
  }
}

Deno.test("createAlert applied refuses a duplicate name", async () => {
  await assertRejects(
    () =>
      runCreate(
        { name: "Office ranges", ips: "192.0.2.0/24", dryRun: false },
        [ALERT],
        ALERT,
      ),
    Error,
    "already exists",
  );
});

Deno.test("createAlert applied posts JSON and writes the new alert", async () => {
  const { calls, writes } = await runCreate(
    { name: "Office", ips: "192.0.2.0/24", expires: 3600, dryRun: false },
    [],
    ALERT,
  );
  assertEquals(calls[0].url.pathname, "/shodan/alert/info");
  assertEquals(calls[1].method, "POST");
  assertEquals(calls[1].url.pathname, "/shodan/alert");
  assertEquals(JSON.parse(calls[1].body ?? "{}"), {
    name: "Office",
    filters: { ip: ["192.0.2.0/24"] },
    expires: 3600,
  });
  assertEquals(writes.map((w) => w.spec), ["alertChange", "alert"]);
});

Deno.test("trigger and notifier writes build the documented paths", async () => {
  const en = await runStub(
    "enableAlertTrigger",
    { id: "ABC", triggers: "new_service, vulnerable", dryRun: false },
    { success: true },
  );
  assertEquals(en.calls[0].method, "PUT");
  assertEquals(
    en.calls[0].url.pathname,
    "/shodan/alert/ABC/trigger/new_service,vulnerable",
  );
  const rm = await runStub(
    "removeAlertNotifier",
    { id: "ABC", notifierId: "default", dryRun: false },
    { success: true },
  );
  assertEquals(rm.calls[0].method, "DELETE");
  assertEquals(rm.calls[0].url.pathname, "/shodan/alert/ABC/notifier/default");
  const del = await runStub("deleteAlert", { id: "ABC", dryRun: true }, {});
  assertEquals(del.calls.length, 0);
  assertEquals(del.writes[0].data.request, {
    method: "DELETE",
    path: "/shodan/alert/ABC",
    body: null,
  });
});

Deno.test("parseIpList and parseTriggerList reject malformed input", () => {
  assertEquals(parseIpList("192.0.2.1 2001:db8::/32"), [
    "192.0.2.1",
    "2001:db8::/32",
  ]);
  let threw = false;
  try {
    parseIpList("example.com");
  } catch {
    threw = true;
  }
  assert(threw);
  assertEquals(parseTriggerList("any, iot"), "any,iot");
  threw = false;
  try {
    parseTriggerList("any/../x");
  } catch {
    threw = true;
  }
  assert(threw);
});

/** Fetch stub that serves a scripted list of responses (with headers). */
function scriptedFetch(
  responses: Array<
    { status: number; body: unknown; headers?: Record<string, string> }
  >,
) {
  const calls: Array<{ url: URL; method?: string; body?: string }> = [];
  let i = 0;
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    calls.push({
      url: new URL(url),
      method: init?.method,
      body: init?.body as string | undefined,
    });
    const r = responses[Math.min(i++, responses.length - 1)];
    return Promise.resolve(
      new Response(JSON.stringify(r.body), {
        status: r.status,
        headers: r.headers,
      }),
    );
  }) as typeof fetch;
  return {
    calls,
    restore: () => {
      globalThis.fetch = original;
    },
  };
}

Deno.test("a GET that hits HTTP 429 waits for Retry-After and retries", async () => {
  const waits: number[] = [];
  const sleep = stub(retryPolicy, "sleep", (ms: number) => {
    waits.push(ms);
    return Promise.resolve();
  });
  const f = scriptedFetch([
    { status: 429, body: { error: "rate limited" }, headers: { "retry-after": "2" } },
    { status: 200, body: { plan: "dev", query_credits: 5, scan_credits: 1 } },
  ]);
  const { ctx, writes } = fakeContext();
  try {
    await methods.accountInfo.execute({}, ctx);
  } finally {
    f.restore();
    sleep.restore();
  }
  assertEquals(f.calls.length, 2);
  assertEquals(waits, [2000]);
  assertEquals(writes[0].data.queryCredits, 5);
});

Deno.test("a GET that keeps answering 503 gives up after maxRetries", async () => {
  const sleep = stub(retryPolicy, "sleep", () => Promise.resolve());
  const f = scriptedFetch([{ status: 503, body: { error: "busy" } }]);
  const { ctx, writes } = fakeContext();
  try {
    await assertRejects(
      () => methods.accountInfo.execute({}, ctx),
      Error,
      "HTTP 503",
    );
  } finally {
    f.restore();
    sleep.restore();
  }
  assertEquals(f.calls.length, retryPolicy.maxRetries + 1);
  assertEquals(writes.length, 0);
});

Deno.test("a POST that hits HTTP 429 is never retried", async () => {
  const sleep = stub(retryPolicy, "sleep", () => Promise.resolve());
  const f = scriptedFetch([{ status: 429, body: { error: "rate limited" } }]);
  const { ctx } = fakeContext();
  try {
    await assertRejects(
      () =>
        methods.requestScan.execute(
          { ips: "192.0.2.1", dryRun: false },
          ctx,
        ),
      Error,
      "HTTP 429",
    );
  } finally {
    f.restore();
    sleep.restore();
  }
  assertEquals(f.calls.length, 1);
  assertEquals(sleep.calls.length, 0);
});

Deno.test("retryDelayMs honours seconds and dates, backs off, and caps", () => {
  assertEquals(retryDelayMs("3", 0), 3000);
  assertEquals(
    retryDelayMs("Thu, 01 Jan 2026 00:00:05 GMT", 0, Date.UTC(2026, 0, 1)),
    5000,
  );
  assertEquals(retryDelayMs(null, 0), retryPolicy.baseDelayMs);
  assertEquals(retryDelayMs(null, 2), retryPolicy.baseDelayMs * 4);
  assertEquals(retryDelayMs("99999", 0), retryPolicy.maxDelayMs);
});

Deno.test("requestScan defaults to dry-run and sends nothing", async () => {
  assertEquals(
    methods.requestScan.arguments.parse({ ips: "192.0.2.1" }).dryRun,
    true,
  );
  const { calls, writes } = await runStub(
    "requestScan",
    { ips: "192.0.2.1, 198.51.100.0/24", dryRun: true },
    {},
  );
  assertEquals(calls.length, 0);
  assertEquals(writes[0].spec, "scanRequest");
  assert(writes[0].name.startsWith("scan-request-plan-"));
  assertEquals(writes[0].data.ips, "192.0.2.1,198.51.100.0/24");
  assertEquals(writes[0].data.dryRun, true);
  assertEquals(writes[0].data.executed, false);
});

Deno.test("requestScan rejects a malformed address before any request", async () => {
  // Without an explicit dryRun=false nothing is sent, even if the default
  // was not applied by argument parsing.
  const { calls } = await runStub("requestScan", { ips: "192.0.2.1" }, {});
  assertEquals(calls.length, 0);
  await assertRejects(
    () =>
      runStub("requestScan", { ips: "example.com", dryRun: false }, {
        id: "X",
      }),
    Error,
    "not an IP",
  );
});

Deno.test("requestScan applied posts the validated list and records the scan", async () => {
  const { calls, writes } = await runStub(
    "requestScan",
    { ips: "192.0.2.1 198.51.100.7", dryRun: false },
    { id: "SCANTEST01", count: 2, credits_left: 98 },
  );
  assertEquals(calls.length, 1);
  assertEquals(calls[0].method, "POST");
  assertEquals(calls[0].url.pathname, "/shodan/scan");
  assertEquals(
    new URLSearchParams(calls[0].body ?? "").get("ips"),
    "192.0.2.1,198.51.100.7",
  );
  assertEquals(writes[0].name, "scan-request-SCANTEST01");
  assertEquals(writes[0].data.executed, true);
  assertEquals(writes[0].data.creditsLeft, 98);
  await assertRejects(
    () => runStub("requestScan", { ips: "192.0.2.1", dryRun: false }, {}),
    Error,
    "no scan id",
  );
});

Deno.test("scanStatus pages the scan list and flags a capped listing", async () => {
  const page = (ids: string[]) => ({
    status: 200,
    body: { total: 5, matches: ids.map((id) => ({ id, status: "DONE" })) },
  });
  const f = scriptedFetch([page(["A", "B"]), page(["C", "D"]), page(["E"])]);
  const { ctx, writes } = fakeContext();
  try {
    await methods.scanStatus.execute({ maxPages: 2 }, ctx);
  } finally {
    f.restore();
  }
  assertEquals(
    f.calls.map((c) => c.url.searchParams.get("page")),
    ["1", "2"],
  );
  const list = writes.find((w) => w.spec === "scanList");
  assertEquals(list?.data.returned, 4);
  assertEquals(list?.data.total, 5);
  assertEquals(list?.data.truncated, true);

  const f2 = scriptedFetch([page(["A", "B"]), page(["C", "D"]), page(["E"])]);
  const c2 = fakeContext();
  try {
    await methods.scanStatus.execute({ maxPages: 10 }, c2.ctx);
  } finally {
    f2.restore();
  }
  assertEquals(f2.calls.length, 3);
  const full = c2.writes.find((w) => w.spec === "scanList");
  assertEquals(full?.data.truncated, false);
  assertEquals(full?.data.scanIds, ["A", "B", "C", "D", "E"]);
});

Deno.test("deleteAlert answered 404 is recorded as already absent", async () => {
  const { calls, writes } = await runStub(
    "deleteAlert",
    { id: "ABC", dryRun: false },
    { error: "No alert found" },
    404,
  );
  assertEquals(calls.length, 1);
  assertEquals(calls[0].method, "DELETE");
  assertEquals(writes[0].spec, "alertChange");
  assertEquals(writes[0].data.executed, true);
  assertEquals(writes[0].data.alreadyAbsent, true);
});

Deno.test("a sub-resource DELETE 404 is already-absent only when the alert exists", async () => {
  for (
    const [method, args] of [
      ["disableAlertTrigger", { id: "ABC", triggers: "any", dryRun: false }],
      ["removeAlertNotifier", { id: "ABC", notifierId: "N1", dryRun: false }],
    ] as const
  ) {
    // Alert exists: the DELETE 404s, the alert lookup succeeds.
    const ok = scriptedFetch([
      { status: 404, body: { error: "not enabled" } },
      { status: 200, body: { id: "ABC", name: "n" } },
    ]);
    const c1 = fakeContext();
    try {
      await methods[method].execute(args, c1.ctx);
    } finally {
      ok.restore();
    }
    assertEquals(ok.calls.map((c) => c.method), ["DELETE", "GET"]);
    assertEquals(ok.calls[1].url.pathname, "/shodan/alert/ABC/info");
    assertEquals(c1.writes[0].data.alreadyAbsent, true);

    // Alert missing: both 404; the caller's bad id must surface as an error.
    const missing = scriptedFetch([
      { status: 404, body: { error: "not found" } },
      { status: 404, body: { error: "No alert found" } },
    ]);
    const c2 = fakeContext();
    try {
      await assertRejects(
        () => methods[method].execute(args, c2.ctx),
        Error,
        "alert ABC not found",
      );
    } finally {
      missing.restore();
    }
    assertEquals(c2.writes.length, 0);
  }
});

Deno.test("alertChange names keep distinct targets apart", async () => {
  const names: string[] = [];
  for (const name of ["Office ranges", "Office/ranges", "office-ranges"]) {
    const { writes } = await runStub(
      "createAlert",
      { name, ips: "192.0.2.0/24", dryRun: true },
      {},
    );
    names.push(writes[0].name);
  }
  assertEquals(new Set(names).size, 3);
  const long = "new_service,vulnerable,open_database,iot,malware";
  const a = await runStub(
    "enableAlertTrigger",
    { id: "ABC", triggers: long, dryRun: true },
    {},
  );
  const b = await runStub(
    "enableAlertTrigger",
    { id: "ABC", triggers: long + ",ssl_expired", dryRun: true },
    {},
  );
  assert(a.writes[0].name !== b.writes[0].name);
});

Deno.test("base URLs must be https and search page must be positive", () => {
  const base = { apiKey: "k" };
  assertEquals(
    model.globalArguments.safeParse({ ...base, baseUrl: "http://x.example" })
      .success,
    false,
  );
  assertEquals(
    model.globalArguments.safeParse({
      ...base,
      internetDbUrl: "http://y.example",
    }).success,
    false,
  );
  assertEquals(model.globalArguments.safeParse(base).success, true);
  assertEquals(
    methods.search.arguments.safeParse({ query: "q", page: 0 }).success,
    false,
  );
});

Deno.test("internetDbLookup turns a non-JSON 200 into a descriptive error", async () => {
  const restore = mockFetch(() => ({ status: 200, body: "<html>oops" }));
  try {
    await assertRejects(
      () => internetDbLookup(g, "192.0.2.1"),
      Error,
      "non-JSON body",
    );
  } finally {
    restore();
  }
});

Deno.test("a 404 on a non-DELETE alert write still fails", async () => {
  await assertRejects(
    () =>
      runStub(
        "editAlert",
        { id: "ABC", ips: "192.0.2.0/24", dryRun: false },
        { error: "No alert found" },
        404,
      ),
    Error,
    "HTTP 404",
  );
});

Deno.test("alertChange never stores notifier arguments from the response", async () => {
  const { writes } = await runCreate(
    { name: "Office", ips: "192.0.2.0/24", dryRun: false },
    [],
    ALERT,
  );
  const change = writes.find((w) => w.spec === "alertChange");
  assert(change);
  assertEquals(change.data.alreadyAbsent, false);
  assertEquals(
    (change.data.response as Record<string, unknown>).notifiers,
    ["default"],
  );
  assert(!JSON.stringify(change.data).includes("x@example.com"));
  assertEquals(sanitizeAlertResponse({ success: true }), { success: true });
  assertEquals(sanitizeAlertResponse("unexpected"), null);
});

Deno.test("search names each page and each full query distinctly", async () => {
  const body = { total: 0, matches: [] };
  const longQuery = 'product:"Crestron" port:41794 has_screenshot:true os:x';
  const a = await runStub(
    "search",
    { query: longQuery, city: "Springfield", page: 1, limit: 10 },
    body,
  );
  const b = await runStub(
    "search",
    { query: longQuery, city: "Riverside", page: 1, limit: 10 },
    body,
  );
  const c = await runStub(
    "search",
    { query: longQuery, city: "Springfield", page: 2, limit: 10 },
    body,
  );
  assert(a.writes[0].name !== b.writes[0].name);
  assert(a.writes[0].name !== c.writes[0].name);
  assert(a.writes[0].name.endsWith("-p1"));
  assert(c.writes[0].name.endsWith("-p2"));
  assertEquals(
    queryInstanceName("count", "x"),
    queryInstanceName("count", "x"),
  );
});

Deno.test("host and internetdb validate the IP and sanitise IPv6 names", async () => {
  const h = await runStub(
    "host",
    { ip: "2001:DB8::1", history: false },
    { ip_str: "2001:db8::1", ports: [443], data: [{ ip_str: "2001:db8::1", port: 443 }] },
  );
  assertEquals(h.calls[0].url.pathname, "/shodan/host/2001%3ADB8%3A%3A1");
  assertEquals(h.writes[0].name, "host-2001-db8--1");
  assertEquals(
    model.resources.host.schema.safeParse(h.writes[0].data).success,
    true,
  );
  const hist = await runStub(
    "host",
    { ip: "192.0.2.4", history: true },
    { ip_str: "192.0.2.4" },
  );
  assertEquals(hist.writes[0].name, "host-192.0.2.4-history");
  const idb = await runStub("internetdb", { ip: "2001:db8::2" }, {
    ip: "2001:db8::2",
    ports: [],
  });
  assertEquals(idb.writes[0].name, "idb-2001-db8--2");
  for (const method of ["host", "internetdb"]) {
    await assertRejects(
      () => runStub(method, { ip: "../api-info", history: false }, {}),
      Error,
      "not a single IP",
    );
  }
  await assertRejects(
    () => runStub("host", { ip: "192.0.2.0/24", history: false }, {}),
    Error,
    "not a single IP",
  );
});

Deno.test("searchResult devices validate against the device schema", () => {
  const device = mapDevice({ ip_str: "192.0.2.10", port: 80 });
  const ok = model.resources.searchResult.schema.safeParse({
    query: "q",
    total: 1,
    page: 1,
    returned: 1,
    truncated: false,
    devices: [device],
    facets: {},
    capturedAt: new Date().toISOString(),
  });
  assertEquals(ok.success, true);
  const bad = model.resources.searchResult.schema.safeParse({
    query: "q",
    total: 1,
    page: 1,
    returned: 1,
    truncated: false,
    devices: [{ ip: 1 }],
    facets: {},
    capturedAt: new Date().toISOString(),
  });
  assertEquals(bad.success, false);
});

Deno.test("a non-JSON 2xx fails every caller instead of reading as empty", async () => {
  for (
    const [method, args] of [
      ["search", { query: "product:x", page: 1, limit: 10 }],
      ["count", { query: "product:x" }],
      ["accountInfo", {}],
      ["searchTokens", { query: "product:x" }],
      ["listAlerts", {}],
    ] as const
  ) {
    const original = globalThis.fetch;
    globalThis.fetch = (() =>
      Promise.resolve(
        new Response("<html>captive portal</html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        }),
      )) as typeof fetch;
    const { ctx, writes } = fakeContext();
    try {
      await assertRejects(
        () => methods[method].execute(args, ctx),
        Error,
        "non-JSON body",
      );
    } finally {
      globalThis.fetch = original;
    }
    assertEquals(writes.length, 0, `${method} must write nothing`);
  }
});

Deno.test("createAlert duplicate guard fails closed on a non-JSON alert list", async () => {
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = ((_input: string | URL | Request, init?: RequestInit) => {
    calls.push(init?.method ?? "GET");
    return Promise.resolve(new Response("<html>proxy</html>", { status: 200 }));
  }) as typeof fetch;
  const { ctx } = fakeContext();
  try {
    await assertRejects(
      () =>
        methods.createAlert.execute(
          { name: "Office", ips: "192.0.2.0/24", dryRun: false },
          ctx,
        ),
      Error,
      "non-JSON body",
    );
  } finally {
    globalThis.fetch = original;
  }
  assertEquals(calls, ["GET"], "no POST after a failed duplicate check");
});

Deno.test("search and count refuse a JSON body without a numeric total", async () => {
  await assertRejects(
    () => runStub("search", { query: "q", page: 1, limit: 5 }, { matches: [] }),
    Error,
    "no numeric total",
  );
  await assertRejects(
    () => runStub("count", { query: "q" }, { total: "many" }),
    Error,
    "no numeric total",
  );
  const ok = await runStub("count", { query: "q" }, { total: 0, facets: {} });
  assertEquals(ok.writes[0].data.total, 0);
});

Deno.test("timeoutMs must be positive", () => {
  assertEquals(
    model.globalArguments.safeParse({ apiKey: "k", timeoutMs: 0 }).success,
    false,
  );
  assertEquals(
    model.globalArguments.safeParse({ apiKey: "k", timeoutMs: -5 }).success,
    false,
  );
});

Deno.test("parseIpList validates octets and prefix lengths", async () => {
  for (const bad of ["999.1.1.1/99", "192.0.2.1/33", "256.0.0.1", "2001:db8::/129"]) {
    let threw = false;
    try {
      parseIpList(bad);
    } catch {
      threw = true;
    }
    assert(threw, `${bad} must be rejected`);
  }
  assertEquals(parseIpList("192.0.2.0/24, 2001:db8::/32, 198.51.100.7"), [
    "192.0.2.0/24",
    "2001:db8::/32",
    "198.51.100.7",
  ]);
  await assertRejects(
    () => runStub("requestScan", { ips: "999.1.1.1/99", dryRun: true }, {}),
    Error,
    "not an IP",
  );
});

Deno.test("empty, {}, null and [] 200 bodies never become recorded results", async () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ["accountInfo", {}],
    ["searchTokens", { query: "product:x" }],
    ["listAlerts", {}],
    ["scanStatus", {}],
    ["scanStatus", { id: "ABC" }],
    ["host", { ip: "192.0.2.4", history: false }],
    ["internetdb", { ip: "192.0.2.4" }],
    ["dnsResolve", { hostnames: "a.example.com" }],
    ["dnsDomain", { domain: "example.com", history: false, page: 1 }],
    ["searchFilters", {}],
    ["listAlertTriggers", {}],
    ["listNotifiers", {}],
    ["getAlert", { id: "ABC" }],
    ["search", { query: "q", page: 1, limit: 5 }],
    ["count", { query: "q" }],
    ["requestScan", { ips: "192.0.2.4", dryRun: false }],
  ];
  for (const body of ["", "{}", "null", "[]"]) {
    for (const [method, args] of cases) {
      // An empty array is a real answer for the list/vocabulary methods.
      const listMethods = ["listAlerts", "searchFilters", "listAlertTriggers"];
      if (body === "[]" && listMethods.includes(method)) continue;
      const original = globalThis.fetch;
      globalThis.fetch = (() =>
        Promise.resolve(
          new Response(body, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        )) as typeof fetch;
      const { ctx, writes } = fakeContext();
      try {
        await assertRejects(
          () => methods[method].execute(args, ctx),
          Error,
          undefined,
          `${method} must reject a ${JSON.stringify(body)} body`,
        );
      } finally {
        globalThis.fetch = original;
      }
      assertEquals(writes.length, 0, `${method} wrote data for ${body}`);
    }
  }
});

Deno.test("createAlert live refuses a response without an alert id", async () => {
  for (const created of [{}, { name: "n" }]) {
    await assertRejects(
      () =>
        runCreate(
          { name: "n", ips: "192.0.2.0/24", dryRun: false },
          [],
          created,
        ),
      Error,
      "no alert id",
    );
  }
});

Deno.test("dnsDomain rejects empty labels and dot-dot", async () => {
  for (const domain of ["example..com", ".example.com", "example.com.", "a/../b"]) {
    await assertRejects(
      () => runStub("dnsDomain", { domain, history: false, page: 1 }, { data: [] }),
      Error,
      "not a domain",
    );
  }
});

Deno.test("list and vocabulary methods accept an empty array but not an object", async () => {
  for (const method of ["listAlerts", "searchFilters", "listAlertTriggers"]) {
    const ok = await runStub(method, {}, []);
    assert(ok.writes.length <= 1);
    await assertRejects(
      () => runStub(method, {}, { matches: [] }),
      Error,
      "JSON array",
    );
  }
});

Deno.test("an error body that echoes the request URL never carries the API key", async () => {
  const key = "KEY SENTINEL/123";
  const gk = { ...g, apiKey: key };
  for (const status of [200, 403]) {
    const original = globalThis.fetch;
    globalThis.fetch = ((input: string | URL | Request) =>
      Promise.resolve(
        new Response(`<html>Blocked: ${String(input)} (${key})</html>`, {
          status,
          headers: { "content-type": "text/html" },
        }),
      )) as typeof fetch;
    const { ctx } = fakeContext();
    ctx.globalArgs = gk;
    try {
      const err = await assertRejects(
        () => methods.accountInfo.execute({}, ctx),
        Error,
      );
      const msg = (err as Error).message;
      assert(msg.includes("Blocked"), msg);
      for (
        const form of [
          key,
          encodeURIComponent(key),
          new URLSearchParams({ k: key }).toString().slice(2),
        ]
      ) {
        assertEquals(msg.includes(form), false, `${status}: ${form} leaked`);
      }
    } finally {
      globalThis.fetch = original;
    }
  }
  assertEquals(redactSecret("a=SECRET&b", "SECRET"), "a=***&b");
});

Deno.test("dnsResolve and dnsReverse require an entry for every requested name", async () => {
  await assertRejects(
    () => runStub("dnsResolve", { hostnames: "a.example.com,b.example.com" }, {
      "a.example.com": "192.0.2.1",
    }),
    Error,
    "missing b.example.com",
  );
  await assertRejects(
    () => runStub("dnsReverse", { ips: "192.0.2.1" }, {}),
    Error,
    "missing 192.0.2.1",
  );
  const ok = await runStub("dnsResolve", { hostnames: "A.example.com" }, {
    "a.example.com": null,
  });
  assertEquals(ok.writes[0].data.unresolved, ["A.example.com"]);
  const rev = await runStub("dnsReverse", { ips: "192.0.2.1" }, {
    "192.0.2.1": ["host.example.com"],
  });
  assertEquals(rev.writes[0].data.unresolved, []);
});

Deno.test("search requires a matches array", async () => {
  await assertRejects(
    () => runStub("search", { query: "q", page: 1, limit: 5 }, { total: 5 }),
    Error,
    "matches array",
  );
});

Deno.test("internetdb treats only a JSON detail 404 as no information", async () => {
  const notFound = await runStub(
    "internetdb",
    { ip: "192.0.2.4" },
    { detail: "No information available" },
    404,
  );
  assertEquals(notFound.writes[0].data.found, false);
  const original = globalThis.fetch;
  globalThis.fetch = (() =>
    Promise.resolve(
      new Response("<html>Not Found</html>", { status: 404 }),
    )) as typeof fetch;
  try {
    await assertRejects(
      () => internetDbLookup(g, "192.0.2.4"),
      Error,
      "without InternetDB's JSON detail",
    );
  } finally {
    globalThis.fetch = original;
  }
  await assertRejects(
    () => runStub("internetdb", { ip: "192.0.2.4" }, { error: "x" }, 404),
    Error,
    "HTTP 404",
  );
});

Deno.test("scanStatus listing requires a numeric total", async () => {
  await assertRejects(
    () => runStub("scanStatus", {}, { matches: [] }),
    Error,
    "numeric total",
  );
});

Deno.test("listAlertTriggers requires objects with a string name", async () => {
  for (const body of [["new_service"], [{ rule: "x" }], [null]]) {
    await assertRejects(
      () => runStub("listAlertTriggers", {}, body),
      Error,
      "string name",
    );
  }
});

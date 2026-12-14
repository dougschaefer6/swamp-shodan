import { z } from "npm:zod@4.3.6";
import {
  assertAlertId,
  assertIp,
  assertNotifierId,
  composeQuery,
  type DataHandle,
  internetDbLookup,
  ipSlug,
  mapAlert,
  mapDevice,
  mapFacets,
  type MethodContext,
  parseIpList,
  parseTriggerList,
  queryInstanceName,
  sanitizeAlertResponse,
  ShodanGlobalArgsSchema,
  ShodanHttpError,
  shodanRequest,
  shortHash,
  slugify,
  splitList,
  unrecognizedFilterNames,
} from "./_client.ts";

/** Schema of the trimmed network-alert shape written by the alert methods. */
const AlertSchema = z.object({
  alertId: z.string(),
  name: z.string(),
  ips: z.array(z.string()),
  size: z.number(),
  created: z.string(),
  expires: z.number(),
  expiration: z.string(),
  hasTriggers: z.boolean(),
  triggers: z.array(z.string()),
  notifiers: z.array(z.string()),
  capturedAt: z.iso.datetime(),
});

/**
 * Schema of one trimmed Shodan banner (see `ShodanDevice` / `mapDevice` in
 * `_client.ts`), used for `searchResult.devices` and `host.services`.
 */
const DeviceSchema = z.object({
  ip: z.string(),
  port: z.number(),
  transport: z.string(),
  org: z.string(),
  isp: z.string(),
  asn: z.string(),
  product: z.string(),
  version: z.string(),
  os: z.string(),
  hostnames: z.array(z.string()),
  domains: z.array(z.string()),
  city: z.string(),
  country: z.string(),
  countryCode: z.string(),
  httpTitle: z.string(),
  httpServer: z.string(),
  vulns: z.array(z.string()),
  tags: z.array(z.string()),
  hasScreenshot: z.boolean(),
  timestamp: z.string(),
});

/** Shared `dryRun` argument for the network-alert write methods. */
const dryRunArg = z.boolean().default(true).describe(
  "Default true: record the request that would be sent and change nothing. Set false to apply it.",
);

/**
 * Record a network-alert write (planned or applied) as an `alertChange`
 * resource. In dry-run mode nothing is sent to Shodan; the planned method,
 * path and body are stored so a reviewer can see exactly what would change.
 */
async function alertWrite(
  context: MethodContext,
  opts: {
    action: string;
    target: string;
    dryRun: boolean;
    method: string;
    path: string;
    json?: unknown;
    /**
     * For a DELETE of a sub-resource (a trigger or notifier on an alert): the
     * owning alert id. A 404 then counts as already-absent only when the alert
     * itself still exists; a missing alert is a caller error and throws.
     */
    parentAlertId?: string;
  },
): Promise<{ handle: DataHandle; response: unknown }> {
  let response: unknown = null;
  let alreadyAbsent = false;
  if (opts.dryRun) {
    context.logger.info(
      "DRY RUN {action} {target}: would send {method} {path}; set dryRun=false to apply",
      {
        action: opts.action,
        target: opts.target,
        method: opts.method,
        path: opts.path,
      },
    );
  } else {
    context.logger.info("Applying {action} on {target}", {
      action: opts.action,
      target: opts.target,
    });
    try {
      const res = await shodanRequest(
        context.globalArgs,
        opts.method,
        opts.path,
        opts.json === undefined ? {} : { json: opts.json },
      );
      response = res.data;
    } catch (err) {
      // A DELETE whose target is already gone has reached its goal; treat the
      // 404 as success so a rerun after a partial workflow does not fail.
      if (
        opts.method === "DELETE" && err instanceof ShodanHttpError &&
        err.status === 404
      ) {
        if (opts.parentAlertId) {
          await assertAlertExists(context, opts.parentAlertId);
        }
        alreadyAbsent = true;
        context.logger.info(
          "{action} on {target}: already absent (HTTP 404); nothing to remove",
          { action: opts.action, target: opts.target },
        );
      } else {
        throw err;
      }
    }
  }
  const handle = await context.writeResource(
    "alertChange",
    queryInstanceName(opts.action, opts.target),
    {
      action: opts.action,
      target: opts.target,
      dryRun: opts.dryRun,
      executed: !opts.dryRun,
      alreadyAbsent,
      request: {
        method: opts.method,
        path: opts.path,
        body: opts.json ?? null,
      },
      // Never store the raw body: an alert's notifiers can carry an email
      // address or webhook URL in their arguments.
      response: sanitizeAlertResponse(response),
      capturedAt: new Date().toISOString(),
    },
  );
  return { handle, response };
}

/** An error for a 2xx response whose JSON is not the shape a method needs. */
function shapeError(label: string, expected: string): Error {
  return new Error(
    `${label}: unexpected Shodan response shape (expected ${expected}); refusing to record it`,
  );
}

/** Require a JSON object (not null, not an array) from a Shodan response. */
function asObject(data: unknown, label: string): Record<string, unknown> {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw shapeError(label, "a JSON object");
  }
  return data as Record<string, unknown>;
}

/**
 * Require every requested name to appear as a key of a DNS response (case
 * ignored). Shodan answers each requested hostname or IP, with null or an
 * empty list when it has nothing, so a missing key means the body is not a
 * real answer and must not be recorded as "unresolved".
 */
function requireKeys(
  d: Record<string, unknown>,
  requested: string[],
  label: string,
): void {
  const keys = new Set(Object.keys(d).map((k) => k.toLowerCase()));
  const missing = requested.filter((r) => !keys.has(r.toLowerCase()));
  if (missing.length) {
    throw shapeError(
      label,
      `an entry for every requested name (missing ${missing.join(", ")})`,
    );
  }
}

/** Require a JSON array from a Shodan response. */
function asArray(data: unknown, label: string): unknown[] {
  if (!Array.isArray(data)) throw shapeError(label, "a JSON array");
  return data;
}

/**
 * Read the numeric `total` from a search or count response. A body without
 * one is not a real answer (e.g. an error page or a changed API), so it throws
 * rather than recording zero exposed devices.
 */
function requireTotal(d: Record<string, unknown>, label: string): number {
  if (typeof d.total !== "number" || !Number.isFinite(d.total)) {
    throw new Error(
      `${label}: Shodan response has no numeric total; refusing to record it`,
    );
  }
  return d.total;
}

/**
 * Confirm a network alert exists, so a 404 from one of its sub-resources is
 * not mistaken for "already removed" when the alert id itself is wrong.
 */
async function assertAlertExists(
  context: MethodContext,
  id: string,
): Promise<void> {
  try {
    await shodanRequest(context.globalArgs, "GET", `/shodan/alert/${id}/info`);
  } catch (err) {
    if (err instanceof ShodanHttpError && err.status === 404) {
      throw new Error(`alert ${id} not found; check the id with listAlerts`);
    }
    throw err;
  }
}

/** Fetch the facet or filter name list and write it as a searchVocabulary resource. */
async function writeVocabulary(
  context: MethodContext,
  kind: "facets" | "filters",
): Promise<DataHandle> {
  context.logger.info("Listing Shodan search {kind}", { kind });
  const { data } = await shodanRequest(
    context.globalArgs,
    "GET",
    `/shodan/host/search/${kind}`,
  );
  const names = asArray(data, `search ${kind}`).map((n) => String(n));
  context.logger.info("Shodan accepts {n} search {kind}", {
    n: names.length,
    kind,
  });
  return await context.writeResource("searchVocabulary", kind, {
    kind,
    names,
    count: names.length,
    capturedAt: new Date().toISOString(),
  });
}

/**
 * `@dougschaefer/shodan` model — queries the Shodan internet-wide scan database
 * (https://www.shodan.io) to find and profile internet-exposed devices.
 *
 * It authenticates with a single API key (resolved from vault) and reads
 * Shodan's existing index: `accountInfo` reports the plan and remaining query
 * and scan credits; `search` runs a Shodan search and returns trimmed device
 * records (IP, org, product, location, open port, CVEs) plus optional facet
 * rollups; `count` returns totals and facets without spending query credits;
 * `host` pulls the full banner history for one IP; and `internetdb` does a
 * keyless lookup of open ports, CPEs, tags, and known CVEs for one IP.
 *
 * Every one of those is passive OSINT. `requestScan` is the one active method:
 * it asks Shodan to (re)scan IP addresses you own and spends scan credits, so
 * it validates the address list and defaults to dry-run.
 * `scanStatus` polls those scans (free, read-only) so a caller knows when the
 * fresh banners are ready for `host` lookups. The model never connects to,
 * logs into, or exploits a third-party device.
 *
 * Query helpers are free: `searchTokens` shows how Shodan parses a query
 * (and which `name:` filters it silently ignored), while `searchFacets` and
 * `searchFilters` list the names Shodan accepts. DNS helpers map a footprint:
 * `dnsResolve` and `dnsReverse` are free, `dnsDomain` spends a query credit per
 * page. Shodan Monitor methods read network alerts (`listAlerts`, `getAlert`,
 * `listAlertTriggers`, `listNotifiers`) and change them (`createAlert`,
 * `editAlert`, `deleteAlert`, `enableAlertTrigger`, `disableAlertTrigger`,
 * `addAlertNotifier`, `removeAlertNotifier`). Every alert write defaults to
 * dry-run and records the exact request in an `alertChange` resource until the
 * caller passes `dryRun=false`.
 *
 * Connection facts and the API key live in `globalArguments` so one model
 * definition is one Shodan account and the secret resolves from vault.
 */
export const model = {
  type: "@dougschaefer/shodan",
  version: "2026.12.14.2",
  globalArguments: ShodanGlobalArgsSchema,
  resources: {
    account: {
      description: "Shodan plan and remaining query/scan credits",
      schema: z.object({
        plan: z.string(),
        queryCredits: z.number(),
        scanCredits: z.number(),
        monitoredIps: z.number(),
        unlocked: z.boolean(),
        https: z.boolean(),
        telnet: z.boolean(),
        raw: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "1d",
      garbageCollection: 5,
    },
    searchResult: {
      description: "Trimmed Shodan search results with optional facet rollups",
      schema: z.object({
        query: z.string(),
        total: z.number(),
        page: z.number(),
        returned: z.number(),
        truncated: z.boolean(),
        devices: z.array(DeviceSchema),
        facets: z.record(z.string(), z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    countResult: {
      description:
        "Shodan result count + facets (does not spend query credits)",
      schema: z.object({
        query: z.string(),
        total: z.number(),
        facets: z.record(z.string(), z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    host: {
      description: "Full Shodan profile for a single IP address",
      schema: z.object({
        ip: z.string(),
        ports: z.array(z.number()),
        hostnames: z.array(z.string()),
        org: z.string(),
        isp: z.string(),
        country: z.string(),
        city: z.string(),
        os: z.string(),
        vulns: z.array(z.string()),
        lastUpdate: z.string(),
        services: z.array(DeviceSchema),
        raw: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    internetdb: {
      description:
        "Keyless InternetDB summary for a single IP (ports, CPEs, CVEs, tags)",
      schema: z.object({
        ip: z.string(),
        found: z.boolean(),
        ports: z.array(z.number()),
        cpes: z.array(z.string()),
        hostnames: z.array(z.string()),
        tags: z.array(z.string()),
        vulns: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    scanRequest: {
      description:
        "Result of requesting an on-demand Shodan scan (spends scan credits)",
      schema: z.object({
        scanId: z.string(),
        ips: z.string(),
        dryRun: z.boolean(),
        executed: z.boolean(),
        count: z.number(),
        creditsLeft: z.number(),
        requestedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
    scanStatus: {
      description: "Status of one on-demand Shodan scan (free, read-only)",
      schema: z.object({
        scanId: z.string(),
        status: z.string(),
        count: z.number(),
        created: z.string(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    scanList: {
      description:
        "Summary of a scanStatus listing: how many scans Shodan reports, how many were read, and whether the listing was capped",
      schema: z.object({
        total: z.number(),
        returned: z.number(),
        pages: z.number(),
        truncated: z.boolean(),
        scanIds: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    searchTokens: {
      description:
        "How Shodan parses a search query: recognised filters, their values, and parse errors (free)",
      schema: z.object({
        query: z.string(),
        valid: z.boolean(),
        freeText: z.string(),
        unrecognizedFilters: z.array(z.string()),
        filters: z.array(z.string()),
        attributes: z.record(z.string(), z.unknown()),
        errors: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    searchVocabulary: {
      description:
        "The facet or filter names Shodan accepts in search and count (free)",
      schema: z.object({
        kind: z.enum(["facets", "filters"]),
        names: z.array(z.string()),
        count: z.number(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 5,
    },
    dnsDomain: {
      description:
        "Subdomains and DNS records Shodan holds for one domain (1 query credit per page)",
      schema: z.object({
        domain: z.string(),
        page: z.number(),
        history: z.boolean(),
        type: z.string(),
        tags: z.array(z.string()),
        subdomains: z.array(z.string()),
        records: z.array(z.object({
          subdomain: z.string(),
          type: z.string(),
          value: z.string(),
          lastSeen: z.string(),
        })),
        more: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    dnsResolve: {
      description: "Hostname-to-IP map from Shodan's DNS resolver (free)",
      schema: z.object({
        hostnames: z.record(z.string(), z.string().nullable()),
        unresolved: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    dnsReverse: {
      description: "IP-to-hostnames map from Shodan's reverse DNS (free)",
      schema: z.object({
        ips: z.record(z.string(), z.array(z.string())),
        unresolved: z.array(z.string()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    alert: {
      description:
        "One Shodan Monitor network alert: monitored ranges, enabled triggers, notifier ids",
      schema: AlertSchema,
      lifetime: "7d",
      garbageCollection: 10,
    },
    alertTriggers: {
      description:
        "The trigger names that can be enabled on a network alert (free)",
      schema: z.object({
        triggers: z.array(z.object({
          name: z.string(),
          rule: z.string(),
          description: z.string(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 5,
    },
    notifiers: {
      description:
        "Notifiers on the account (id, provider, description, argument names only; values are not stored)",
      schema: z.object({
        notifiers: z.array(z.object({
          id: z.string(),
          provider: z.string(),
          description: z.string(),
          argNames: z.array(z.string()),
        })),
        total: z.number(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    alertChange: {
      description:
        "A planned (dry-run) or applied network-alert write: the request sent and Shodan's response",
      schema: z.object({
        action: z.string(),
        target: z.string(),
        dryRun: z.boolean(),
        executed: z.boolean(),
        alreadyAbsent: z.boolean(),
        request: z.object({
          method: z.string(),
          path: z.string(),
          body: z.unknown(),
        }),
        response: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
  },
  upgrades: [
    {
      toVersion: "2026.10.07.1",
      description:
        "Add scanStatus method and resource; globalArguments unchanged",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.1",
      description:
        "Add query-validation (searchTokens, searchFacets, searchFilters), DNS (dnsResolve, dnsReverse, dnsDomain) and Shodan Monitor alert methods; alert writes default to dry-run. " +
        "Behaviour changes: requestScan now validates ips and defaults to dryRun=true (pass dryRun=false to spend scan credits); " +
        "instance names for search/count/tokens/DNS carry a hash of the full query (search also the page), host/idb names sanitise IPv6 and host adds -history for history pulls, scanRequest is named scan-request-<id>; " +
        "scanStatus pages the scan list and writes a scanList summary; idempotent requests retry HTTP 429/502/503/504; " +
        "alertChange names carry a hash of the full target; trigger/notifier deletes that 404 throw when the alert itself is missing. " +
        "An empty or non-JSON 2xx now throws, each method checks the response shape it needs, and search/count require a numeric total; ips are checked for octet and prefix ranges. " +
        "DNS answers must cover every requested name, search needs a matches array, scan listings a numeric total, alert triggers string names, and only a JSON-detail InternetDB 404 means no information; the API key is redacted from quoted response text. " +
        "globalArguments: baseUrl and internetDbUrl must now be https and timeoutMs positive (existing valid values pass unchanged)",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  methods: {
    accountInfo: {
      description:
        "Report the Shodan plan and remaining query/scan credits. Read-only; validates the API key.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("Reading Shodan account info", {});
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/api-info",
        );
        const d = asObject(data, "accountInfo");
        if (
          typeof d.plan !== "string" || typeof d.query_credits !== "number" ||
          typeof d.scan_credits !== "number"
        ) {
          throw shapeError(
            "accountInfo",
            "a string plan and numeric query_credits and scan_credits",
          );
        }
        const handle = await context.writeResource("account", "account", {
          plan: String(d.plan ?? ""),
          queryCredits: Number(d.query_credits ?? 0),
          scanCredits: Number(d.scan_credits ?? 0),
          monitoredIps: Number(d.monitored_ips ?? 0),
          unlocked: Boolean(d.unlocked ?? false),
          https: Boolean(d.https ?? false),
          telnet: Boolean(d.telnet ?? false),
          raw: d,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "Shodan plan '{plan}': {q} query credits, {s} scan credits left",
          {
            plan: String(d.plan ?? "?"),
            q: Number(d.query_credits ?? 0),
            s: Number(d.scan_credits ?? 0),
          },
        );
        return { dataHandles: [handle] };
      },
    },
    search: {
      description:
        "Run a Shodan search and return trimmed device records plus optional facet rollups. Spends one query credit per page of 100 results.",
      arguments: z.object({
        query: z.string().describe(
          'Shodan search query, e.g. product:"Crestron" or "AMX NetLinx"',
        ),
        city: z.string().optional().describe("Optional city filter to append"),
        country: z.string().optional().describe(
          "Optional 2-letter country code filter to append",
        ),
        facets: z.string().optional().describe(
          "Comma-separated facets for rollups, e.g. country,org,product",
        ),
        page: z.number().int().min(1).default(1).describe(
          "Result page (100 per page)",
        ),
        limit: z.number().int().default(100).describe(
          "Cap the number of device records returned (1-100)",
        ),
      }),
      execute: async (
        args: {
          query: string;
          city?: string;
          country?: string;
          facets?: string;
          page: number;
          limit: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const q = composeQuery(args.query, args.city, args.country);
        context.logger.info("Shodan search: {q} (page {page})", {
          q,
          page: args.page,
        });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/shodan/host/search",
          {
            query: {
              query: q,
              facets: args.facets ?? "",
              page: String(args.page),
              minify: "false",
            },
          },
        );
        const d = asObject(data, "search");
        if (!Array.isArray(d.matches)) {
          throw shapeError("search", "a matches array");
        }
        const total = requireTotal(d, "search");
        const matches = Array.isArray(d.matches) ? d.matches : [];
        const cap = Math.max(1, Math.min(100, args.limit));
        const devices = matches.slice(0, cap).map(mapDevice);
        const handle = await context.writeResource(
          "searchResult",
          queryInstanceName("search", q, args.page),
          {
            query: q,
            total,
            page: args.page,
            returned: devices.length,
            truncated: total > devices.length,
            devices,
            facets: mapFacets(d.facets),
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{n} device(s) returned of {total} total", {
          n: devices.length,
          total,
        });
        return { dataHandles: [handle] };
      },
    },
    count: {
      description:
        "Return the total number of results for a Shodan query plus facet rollups, WITHOUT spending query credits. Ideal for 'how many exposed worldwide' stats.",
      arguments: z.object({
        query: z.string().describe("Shodan search query"),
        city: z.string().optional().describe("Optional city filter to append"),
        country: z.string().optional().describe(
          "Optional 2-letter country code filter to append",
        ),
        facets: z.string().optional().describe(
          "Comma-separated facets for rollups, e.g. country,org,product,port",
        ),
      }),
      execute: async (
        args: {
          query: string;
          city?: string;
          country?: string;
          facets?: string;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const q = composeQuery(args.query, args.city, args.country);
        context.logger.info("Shodan count: {q}", { q });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/shodan/host/count",
          {
            query: { query: q, facets: args.facets ?? "" },
          },
        );
        const d = asObject(data, "count");
        const total = requireTotal(d, "count");
        const handle = await context.writeResource(
          "countResult",
          queryInstanceName("count", q),
          {
            query: q,
            total,
            facets: mapFacets(d.facets),
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("{total} results for {q}", {
          total,
          q,
        });
        return { dataHandles: [handle] };
      },
    },
    host: {
      description:
        "Pull the full Shodan profile for one IP address: open ports, services/banners, hostnames, and known CVEs. Read-only.",
      arguments: z.object({
        ip: z.string().describe("IP address to look up"),
        history: z.boolean().default(false).describe(
          "Include historical banners",
        ),
      }),
      execute: async (
        args: { ip: string; history: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const ip = assertIp(args.ip);
        context.logger.info("Shodan host lookup: {ip} (history={history})", {
          ip,
          history: args.history,
        });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          `/shodan/host/${encodeURIComponent(ip)}`,
          { query: { history: String(args.history), minify: "false" } },
        );
        const d = asObject(data, "host");
        if (typeof d.ip_str !== "string" && !Array.isArray(d.data)) {
          throw shapeError("host", "ip_str or a data array");
        }
        const services = Array.isArray(d.data) ? d.data.map(mapDevice) : [];
        const vulns = Array.isArray(d.vulns)
          ? d.vulns.map((v) => String(v))
          : d.vulns && typeof d.vulns === "object"
          ? Object.keys(d.vulns as Record<string, unknown>)
          : [];
        // A history pull is a different record set, so it gets its own name.
        const name = `host-${ipSlug(ip)}${args.history ? "-history" : ""}`;
        const handle = await context.writeResource("host", name, {
          ip: String(d.ip_str ?? ip),
          ports: Array.isArray(d.ports) ? d.ports.map((p) => Number(p)) : [],
          hostnames: Array.isArray(d.hostnames)
            ? d.hostnames.map((h) => String(h))
            : [],
          org: String(d.org ?? ""),
          isp: String(d.isp ?? ""),
          country: String(d.country_name ?? ""),
          city: String(d.city ?? ""),
          os: String(d.os ?? ""),
          vulns,
          lastUpdate: String(d.last_update ?? ""),
          services,
          raw: d,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info(
          "{ip}: {ports} open port(s), {vulns} known CVE(s)",
          {
            ip: String(d.ip_str ?? ip),
            ports: Array.isArray(d.ports) ? d.ports.length : 0,
            vulns: vulns.length,
          },
        );
        return { dataHandles: [handle] };
      },
    },
    internetdb: {
      description:
        "Keyless InternetDB lookup for one IP: open ports, CPEs, hostnames, tags, and known CVEs. No API key or query credits used.",
      arguments: z.object({
        ip: z.string().describe("IP address to look up"),
      }),
      execute: async (
        args: { ip: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const ip = assertIp(args.ip);
        context.logger.info("InternetDB lookup: {ip}", { ip });
        const data = await internetDbLookup(context.globalArgs, ip);
        // null is InternetDB's "no information" answer (a 404).
        const d = data === null ? {} : asObject(data, "internetdb");
        if (data !== null && !Array.isArray(d.ports)) {
          throw shapeError("internetdb", "a ports array");
        }
        const found = data !== null;
        const arr = (v: unknown): string[] =>
          Array.isArray(v) ? v.map((x) => String(x)) : [];
        const handle = await context.writeResource(
          "internetdb",
          `idb-${ipSlug(ip)}`,
          {
            ip: String(d.ip ?? ip),
            found,
            ports: Array.isArray(d.ports) ? d.ports.map((p) => Number(p)) : [],
            cpes: arr(d.cpes),
            hostnames: arr(d.hostnames),
            tags: arr(d.tags),
            vulns: arr(d.vulns),
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("InternetDB {ip}: found={found}", { ip, found });
        return { dataHandles: [handle] };
      },
    },
    requestScan: {
      description:
        "Ask Shodan to scan IP addresses ON DEMAND. ACTIVE: spends scan credits and only use against IPs you are authorized to scan. Pass a comma-separated list of IPs or CIDR ranges. Defaults to dry-run (validates and records the request, sends nothing); set dryRun=false to spend the credits. Poll progress with scanStatus.",
      arguments: z.object({
        ips: z.string().min(1).describe(
          "Comma-separated IPs or CIDR ranges to scan (must be yours)",
        ),
        dryRun: z.boolean().default(true).describe(
          "Default true: validate and record the planned scan without spending credits. Set false to request it.",
        ),
      }),
      execute: async (
        args: { ips: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        // Validate before anything is sent: a typo must never reach Shodan as
        // a scan of the wrong address space or a silently ignored token.
        const ips = parseIpList(args.ips);
        const list = ips.join(",");
        // Only an explicit dryRun=false spends scan credits.
        const dryRun = args.dryRun !== false;
        context.logger.info(
          "requestScan: {n} target(s) {ips} (dryRun={dryRun})",
          { n: ips.length, ips: list, dryRun },
        );
        if (dryRun) {
          const handle = await context.writeResource(
            "scanRequest",
            `scan-request-plan-${shortHash(list)}`,
            {
              scanId: "",
              ips: list,
              dryRun: true,
              executed: false,
              count: 0,
              creditsLeft: 0,
              requestedAt: new Date().toISOString(),
            },
          );
          context.logger.info(
            "DRY RUN requestScan: would POST /shodan/scan for {ips}; set dryRun=false to spend scan credits",
            { ips: list },
          );
          return { dataHandles: [handle] };
        }
        const { data } = await shodanRequest(
          context.globalArgs,
          "POST",
          "/shodan/scan",
          {
            form: { ips: list },
          },
        );
        const d = asObject(data, "requestScan");
        const scanId = String(d.id ?? "");
        if (!scanId) {
          throw new Error(
            "requestScan: Shodan accepted the request but returned no scan id; check scanStatus before retrying",
          );
        }
        const handle = await context.writeResource(
          "scanRequest",
          `scan-request-${slugify(scanId, "unknown")}`,
          {
            scanId,
            ips: list,
            dryRun: false,
            executed: true,
            count: Number(d.count ?? 0),
            creditsLeft: Number(d.credits_left ?? 0),
            requestedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Scan {id} requested: {count} IP(s), {left} scan credits left",
          {
            id: scanId,
            count: Number(d.count ?? 0),
            left: Number(d.credits_left ?? 0),
          },
        );
        return { dataHandles: [handle] };
      },
    },
    scanStatus: {
      description:
        "Check on-demand scan progress. With `id`, reports that one scan; without it, lists every scan on the account (paging up to maxPages and recording a scanList summary with a truncated flag). Free and read-only.",
      arguments: z.object({
        id: z.string().optional().describe(
          "Scan id returned by requestScan; omit to list all scans",
        ),
        maxPages: z.number().int().min(1).max(100).default(10).describe(
          "When listing, the most pages of /shodan/scans to read",
        ),
      }),
      execute: async (
        args: { id?: string; maxPages?: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = args.id?.trim();
        if (args.id !== undefined && !id) {
          throw new Error(
            "scanStatus: id is blank; omit it to list every scan on the account",
          );
        }
        if (id && !/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
          throw new Error(`scanStatus: invalid scan id '${args.id}'`);
        }
        const maxPages = args.maxPages ?? 10;
        context.logger.info("scanStatus: {target}", {
          target: id ?? "all scans",
        });
        const scans: unknown[] = [];
        let total = 0;
        let pages = 0;
        const seen = new Set<string>();
        if (id) {
          // The single-scan route is singular (/shodan/scan/{id}), as the
          // official client uses; the OpenAPI spec's /shodan/scans/{id}
          // returns 404.
          const { data } = await shodanRequest(
            context.globalArgs,
            "GET",
            `/shodan/scan/${encodeURIComponent(id)}`,
          );
          const one = asObject(data, "scanStatus");
          if (typeof one.status !== "string") {
            throw shapeError("scanStatus", "a string status");
          }
          scans.push(one);
        } else {
          // The list endpoint wraps scans in `matches`, reports `total`, and
          // pages with `page` (as the official client does).
          for (let page = 1; page <= maxPages; page++) {
            const { data } = await shodanRequest(
              context.globalArgs,
              "GET",
              "/shodan/scans",
              { query: { page: String(page) } },
            );
            pages = page;
            const d = asObject(data, "scanStatus");
            if (!Array.isArray(d.matches)) {
              throw shapeError("scanStatus", "a matches array");
            }
            if (typeof d.total !== "number" || !Number.isFinite(d.total)) {
              throw shapeError("scanStatus", "a numeric total");
            }
            const rows = d.matches;
            // Drop rows already seen on an earlier page, so a server that
            // ignores `page` cannot make the loop write duplicates.
            const fresh = rows.filter((r) => {
              const rid = String(
                ((r ?? {}) as Record<string, unknown>).id ?? "",
              );
              if (!rid) return true;
              if (seen.has(rid)) return false;
              seen.add(rid);
              return true;
            });
            scans.push(...fresh);
            total = d.total;
            if (fresh.length === 0 || scans.length >= total) break;
          }
        }
        const capturedAt = new Date().toISOString();
        const handles: DataHandle[] = [];
        const scanIds: string[] = [];
        for (const raw of scans) {
          const s = (raw ?? {}) as Record<string, unknown>;
          const scanId = String(s.id ?? id ?? "");
          if (!scanId) {
            context.logger.info("Skipping a scan entry with no id", {});
            continue;
          }
          scanIds.push(scanId);
          const rawCount = Number(s.count ?? s.size ?? 0);
          handles.push(
            await context.writeResource(
              "scanStatus",
              `scan-${slugify(scanId, "unknown")}`,
              {
                scanId,
                status: String(s.status ?? ""),
                count: Number.isFinite(rawCount) ? rawCount : 0,
                created: String(s.created ?? ""),
                capturedAt,
              },
            ),
          );
          context.logger.info("Scan {id}: {status}", {
            id: scanId,
            status: String(s.status ?? "?"),
          });
        }
        if (!id) {
          const truncated = total > scans.length;
          handles.push(
            await context.writeResource("scanList", "scan-list", {
              total,
              returned: scanIds.length,
              pages,
              truncated,
              scanIds,
              capturedAt,
            }),
          );
          if (truncated) {
            context.logger.info(
              "WARNING: read {n} of {total} scans in {pages} page(s); raise maxPages to read the rest",
              { n: scans.length, total, pages },
            );
          }
          context.logger.info("{n} scan(s) on the account", {
            n: scanIds.length,
          });
        }
        return { dataHandles: handles };
      },
    },
    searchTokens: {
      description:
        "Show how Shodan parses a search query: which filters it recognised, their values, the free-text part, and any parse errors. Free; run it before search or count to catch a mistyped filter.",
      arguments: z.object({
        query: z.string().min(1).describe(
          'Shodan search query to check, e.g. product:"Crestron" port:41794',
        ),
      }),
      execute: async (
        args: { query: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("searchTokens: {query}", { query: args.query });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/shodan/host/search/tokens",
          { query: { query: args.query } },
        );
        const d = asObject(data, "searchTokens");
        const hasAttributes = !!d.attributes &&
          typeof d.attributes === "object" &&
          !Array.isArray(d.attributes);
        if (!hasAttributes && !Array.isArray(d.filters)) {
          throw shapeError(
            "searchTokens",
            "an attributes object or filters array",
          );
        }
        const errors = Array.isArray(d.errors)
          ? d.errors.map((e) => String(e))
          : [];
        const filters = Array.isArray(d.filters)
          ? d.filters.map((f) => String(f))
          : [];
        const attributes = d.attributes && typeof d.attributes === "object"
          ? d.attributes as Record<string, unknown>
          : {};
        const freeText = String(d.string ?? "");
        // Shodan does not report an unknown filter as an error: it folds the
        // `name:value` pair into the free-text part (colon escaped as `\:`).
        const unrecognizedFilters = unrecognizedFilterNames(freeText);
        const handle = await context.writeResource(
          "searchTokens",
          queryInstanceName("tokens", args.query),
          {
            query: args.query,
            valid: errors.length === 0 && unrecognizedFilters.length === 0,
            freeText,
            unrecognizedFilters,
            filters,
            attributes,
            errors,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Query parses to {n} filter(s) {filters} with {e} error(s); unrecognized filters: {u}",
          {
            n: filters.length,
            filters,
            e: errors.length,
            u: unrecognizedFilters,
          },
        );
        return { dataHandles: [handle] };
      },
    },
    searchFacets: {
      description:
        "List every facet name Shodan accepts in the `facets` argument of search and count. Free.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        return { dataHandles: [await writeVocabulary(context, "facets")] };
      },
    },
    searchFilters: {
      description:
        "List every filter name Shodan accepts in a search query (the `name:` in `name:value`). Free.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        return { dataHandles: [await writeVocabulary(context, "filters")] };
      },
    },
    dnsDomain: {
      description:
        "List the subdomains and DNS records Shodan holds for one domain. SPENDS 1 query credit per page of 100 records.",
      arguments: z.object({
        domain: z.string().min(1).describe(
          "Domain to look up, e.g. example.com",
        ),
        history: z.boolean().default(false).describe(
          "Include historical DNS data",
        ),
        type: z.enum(["A", "AAAA", "CNAME", "NS", "SOA", "MX", "TXT"])
          .optional().describe("Only return records of this DNS type"),
        page: z.number().int().min(1).default(1).describe(
          "Results page (100 records per page; each page costs a credit)",
        ),
      }),
      execute: async (
        args: {
          domain: string;
          history: boolean;
          type?: string;
          page: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const domain = args.domain.trim().toLowerCase();
        if (
          !/^[a-z0-9.-]+$/.test(domain) ||
          !domain.split(".").every((l) => l.length > 0 && l.length <= 63)
        ) {
          throw new Error(`dnsDomain: '${args.domain}' is not a domain name`);
        }
        context.logger.info(
          "dnsDomain: {domain} page {page} (history={history}, type={type})",
          {
            domain,
            page: args.page,
            history: args.history,
            type: args.type ?? "any",
          },
        );
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          `/dns/domain/${encodeURIComponent(domain)}`,
          {
            query: {
              history: String(args.history),
              type: args.type ?? "",
              page: String(args.page),
            },
          },
        );
        const d = asObject(data, "dnsDomain");
        if (!Array.isArray(d.data)) {
          throw shapeError("dnsDomain", "a data array");
        }
        const str = (v: unknown) => (v == null ? "" : String(v));
        const records = Array.isArray(d.data)
          ? d.data.map((r) => {
            const o = (r ?? {}) as Record<string, unknown>;
            return {
              subdomain: str(o.subdomain),
              type: str(o.type),
              value: str(o.value),
              lastSeen: str(o.last_seen),
            };
          })
          : [];
        const handle = await context.writeResource(
          "dnsDomain",
          queryInstanceName(
            "domain",
            `${domain}|${args.history}|${args.type ?? ""}`,
            args.page,
          ),
          {
            domain,
            page: args.page,
            history: args.history,
            type: args.type ?? "",
            tags: Array.isArray(d.tags) ? d.tags.map(str) : [],
            subdomains: Array.isArray(d.subdomains)
              ? d.subdomains.map(str)
              : [],
            records,
            more: Boolean(d.more),
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "{domain}: {r} record(s) on page {page}; more pages: {more}",
          {
            domain,
            r: records.length,
            page: args.page,
            more: Boolean(d.more),
          },
        );
        return { dataHandles: [handle] };
      },
    },
    dnsResolve: {
      description:
        "Resolve hostnames to IP addresses through Shodan's DNS resolver. Free. Feed the IPs to host or internetdb.",
      arguments: z.object({
        hostnames: z.string().min(1).describe(
          "Comma-separated hostnames, e.g. www.example.com,mail.example.com",
        ),
      }),
      execute: async (
        args: { hostnames: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const names = splitList(args.hostnames);
        if (names.length === 0) throw new Error("dnsResolve: no hostnames");
        context.logger.info("dnsResolve: {n} hostname(s)", {
          n: names.length,
        });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/dns/resolve",
          { query: { hostnames: names.join(",") } },
        );
        const d = asObject(data, "dnsResolve");
        requireKeys(d, names, "dnsResolve");
        const map: Record<string, string | null> = {};
        for (const [k, v] of Object.entries(d)) {
          map[k] = v == null || v === "" ? null : String(v);
        }
        const byLower = new Map(
          Object.entries(map).map(([k, v]) => [k.toLowerCase(), v]),
        );
        const unresolved = names.filter((n) =>
          byLower.get(n.toLowerCase()) == null
        );
        const handle = await context.writeResource(
          "dnsResolve",
          queryInstanceName("resolve", names.join(",")),
          { hostnames: map, unresolved, capturedAt: new Date().toISOString() },
        );
        context.logger.info("Resolved {ok} of {n} hostname(s)", {
          ok: names.length - unresolved.length,
          n: names.length,
        });
        return { dataHandles: [handle] };
      },
    },
    dnsReverse: {
      description:
        "Look up the hostnames defined for IP addresses (reverse DNS) through Shodan. Free.",
      arguments: z.object({
        ips: z.string().min(1).describe(
          "Comma-separated IP addresses, e.g. 192.0.2.4,198.51.100.7",
        ),
      }),
      execute: async (
        args: { ips: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const ips = parseIpList(args.ips);
        if (ips.some((ip) => ip.includes("/"))) {
          throw new Error("dnsReverse: pass single IPs, not CIDR ranges");
        }
        context.logger.info("dnsReverse: {n} IP(s)", { n: ips.length });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/dns/reverse",
          { query: { ips: ips.join(",") } },
        );
        const d = asObject(data, "dnsReverse");
        requireKeys(d, ips, "dnsReverse");
        const map: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(d)) {
          map[k] = Array.isArray(v) ? v.map((x) => String(x)) : [];
        }
        const byLower = new Map(
          Object.entries(map).map(([k, v]) => [k.toLowerCase(), v]),
        );
        const unresolved = ips.filter((ip) =>
          !(byLower.get(ip.toLowerCase())?.length)
        );
        const handle = await context.writeResource(
          "dnsReverse",
          queryInstanceName("reverse", ips.join(",")),
          { ips: map, unresolved, capturedAt: new Date().toISOString() },
        );
        context.logger.info("{ok} of {n} IP(s) have hostnames", {
          ok: ips.length - unresolved.length,
          n: ips.length,
        });
        return { dataHandles: [handle] };
      },
    },
    listAlerts: {
      description:
        "List every Shodan Monitor network alert on the account, one alert resource each. Free and read-only.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("Listing Shodan network alerts", {});
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/shodan/alert/info",
        );
        const rows = asArray(data, "listAlerts");
        const capturedAt = new Date().toISOString();
        const handles: DataHandle[] = [];
        for (const raw of rows) {
          const a = mapAlert(raw);
          if (!a.alertId) continue;
          handles.push(
            await context.writeResource(
              "alert",
              `alert-${slugify(a.alertId, "unknown")}`,
              { ...a, capturedAt },
            ),
          );
        }
        context.logger.info("{n} network alert(s) on the account", {
          n: handles.length,
        });
        return { dataHandles: handles };
      },
    },
    getAlert: {
      description:
        "Fetch one Shodan Monitor network alert by id. Free and read-only.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id from listAlerts"),
      }),
      execute: async (
        args: { id: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        context.logger.info("Fetching network alert {id}", { id });
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          `/shodan/alert/${id}/info`,
        );
        const raw = asObject(data, "getAlert");
        if (raw.id == null || raw.id === "") {
          throw shapeError("getAlert", "an id");
        }
        const a = mapAlert(raw);
        const handle = await context.writeResource(
          "alert",
          `alert-${slugify(a.alertId || id, "unknown")}`,
          {
            ...a,
            alertId: a.alertId || id,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Alert {id} '{name}': {n} range(s), triggers [{t}]",
          { id, name: a.name, n: a.ips.length, t: a.triggers.join(", ") },
        );
        return { dataHandles: [handle] };
      },
    },
    listAlertTriggers: {
      description:
        "List the trigger names that can be enabled on a network alert (e.g. new_service, vulnerable). Free.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("Listing network alert triggers", {});
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/shodan/alert/triggers",
        );
        const triggers = asArray(data, "listAlertTriggers").map((t) => {
          if (
            !t || typeof t !== "object" || Array.isArray(t) ||
            typeof (t as Record<string, unknown>).name !== "string"
          ) {
            throw shapeError(
              "listAlertTriggers",
              "objects with a string name",
            );
          }
          const o = t as Record<string, unknown>;
          return {
            name: String(o.name ?? ""),
            rule: String(o.rule ?? ""),
            description: String(o.description ?? ""),
          };
        });
        const handle = await context.writeResource(
          "alertTriggers",
          "alert-triggers",
          { triggers, capturedAt: new Date().toISOString() },
        );
        context.logger.info("{n} alert trigger(s) available", {
          n: triggers.length,
        });
        return { dataHandles: [handle] };
      },
    },
    listNotifiers: {
      description:
        "List the notifiers on the account (id, provider, description). Argument values such as email addresses or webhook URLs are not stored; only their names are. Free.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        context.logger.info("Listing notifiers", {});
        const { data } = await shodanRequest(
          context.globalArgs,
          "GET",
          "/notifier",
        );
        const d = asObject(data, "listNotifiers");
        if (!Array.isArray(d.matches)) {
          throw shapeError("listNotifiers", "a matches array");
        }
        const notifiers = (Array.isArray(d.matches) ? d.matches : []).map(
          (n) => {
            const o = (n ?? {}) as Record<string, unknown>;
            const argsObj = o.args && typeof o.args === "object"
              ? o.args as Record<string, unknown>
              : {};
            return {
              id: String(o.id ?? ""),
              provider: String(o.provider ?? ""),
              description: o.description == null ? "" : String(o.description),
              argNames: Object.keys(argsObj),
            };
          },
        );
        const total = Number(d.total ?? notifiers.length);
        const handle = await context.writeResource("notifiers", "notifiers", {
          notifiers,
          total: Number.isFinite(total) ? total : notifiers.length,
          capturedAt: new Date().toISOString(),
        });
        context.logger.info("{n} notifier(s) on the account", {
          n: notifiers.length,
        });
        return { dataHandles: [handle] };
      },
    },
    createAlert: {
      description:
        "Create a Shodan Monitor network alert over IPs or CIDR ranges YOU OWN. Defaults to dry-run (records the request, sends nothing); set dryRun=false to create it. Enable triggers afterwards with enableAlertTrigger.",
      arguments: z.object({
        name: z.string().min(1).describe("Name for the alert"),
        ips: z.string().min(1).describe(
          "Comma-separated IPs or CIDR ranges to monitor (must be yours)",
        ),
        expires: z.number().int().min(0).optional().describe(
          "Seconds the alert stays active; omit or 0 for no expiry",
        ),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { name: string; ips: string; expires?: number; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const ips = parseIpList(args.ips);
        context.logger.info(
          "createAlert {name}: {n} range(s) (dryRun={dryRun})",
          { name: args.name, n: ips.length, dryRun: args.dryRun },
        );
        const body: Record<string, unknown> = {
          name: args.name,
          filters: { ip: ips },
        };
        if (args.expires !== undefined) body.expires = args.expires;
        if (!args.dryRun) {
          // Shodan does not dedupe alerts by name; refuse a rerun that would
          // create a second alert over the same ranges.
          const { data } = await shodanRequest(
            context.globalArgs,
            "GET",
            "/shodan/alert/info",
          );
          const clash = asArray(data, "createAlert duplicate check").map(
            mapAlert,
          ).find(
            (a) => a.name === args.name,
          );
          if (clash) {
            throw new Error(
              `createAlert: an alert named '${args.name}' already exists (${clash.alertId}); use editAlert to change its ranges`,
            );
          }
        }
        const { handle, response } = await alertWrite(context, {
          action: "createAlert",
          target: args.name,
          dryRun: args.dryRun,
          method: "POST",
          path: "/shodan/alert",
          json: body,
        });
        const handles = [handle];
        if (!args.dryRun) {
          const a = mapAlert(response);
          if (!a.alertId) {
            throw new Error(
              "createAlert: Shodan returned no alert id; check listAlerts before retrying",
            );
          }
          if (a.alertId) {
            handles.push(
              await context.writeResource(
                "alert",
                `alert-${slugify(a.alertId, "unknown")}`,
                { ...a, capturedAt: new Date().toISOString() },
              ),
            );
          }
        }
        return { dataHandles: handles };
      },
    },
    editAlert: {
      description:
        "Replace the IPs/CIDR ranges a network alert monitors (the new list replaces the old one). Defaults to dry-run; set dryRun=false to apply.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        ips: z.string().min(1).describe(
          "Comma-separated IPs or CIDR ranges; replaces the current list",
        ),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; ips: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const ips = parseIpList(args.ips);
        const { handle } = await alertWrite(context, {
          action: "editAlert",
          target: id,
          dryRun: args.dryRun,
          method: "POST",
          path: `/shodan/alert/${id}`,
          json: { filters: { ip: ips } },
        });
        return { dataHandles: [handle] };
      },
    },
    deleteAlert: {
      description:
        "Delete a network alert. Defaults to dry-run; set dryRun=false to delete. Confirm the id with getAlert first.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const { handle } = await alertWrite(context, {
          action: "deleteAlert",
          target: id,
          dryRun: args.dryRun,
          method: "DELETE",
          path: `/shodan/alert/${id}`,
        });
        return { dataHandles: [handle] };
      },
    },
    enableAlertTrigger: {
      description:
        "Enable one or more triggers (comma-separated names from listAlertTriggers) on a network alert. Defaults to dry-run; set dryRun=false to apply.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        triggers: z.string().min(1).describe(
          "Comma-separated trigger names, e.g. new_service,vulnerable",
        ),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; triggers: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const triggers = parseTriggerList(args.triggers);
        const { handle } = await alertWrite(context, {
          action: "enableAlertTrigger",
          target: `${id}-${triggers}`,
          dryRun: args.dryRun,
          method: "PUT",
          path: `/shodan/alert/${id}/trigger/${triggers}`,
        });
        return { dataHandles: [handle] };
      },
    },
    disableAlertTrigger: {
      description:
        "Disable one or more triggers on a network alert. Defaults to dry-run; set dryRun=false to apply.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        triggers: z.string().min(1).describe("Comma-separated trigger names"),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; triggers: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const triggers = parseTriggerList(args.triggers);
        const { handle } = await alertWrite(context, {
          action: "disableAlertTrigger",
          target: `${id}-${triggers}`,
          dryRun: args.dryRun,
          method: "DELETE",
          path: `/shodan/alert/${id}/trigger/${triggers}`,
          parentAlertId: id,
        });
        return { dataHandles: [handle] };
      },
    },
    addAlertNotifier: {
      description:
        "Attach a notifier (id from listNotifiers, or `default` for the account email) to a network alert. Notifications only fire for enabled triggers. Defaults to dry-run; set dryRun=false to apply.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        notifierId: z.string().min(1).describe(
          "Notifier id, or 'default' for the account email",
        ),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; notifierId: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const notifier = assertNotifierId(args.notifierId);
        const { handle } = await alertWrite(context, {
          action: "addAlertNotifier",
          target: `${id}-${notifier}`,
          dryRun: args.dryRun,
          method: "PUT",
          path: `/shodan/alert/${id}/notifier/${notifier}`,
        });
        return { dataHandles: [handle] };
      },
    },
    removeAlertNotifier: {
      description:
        "Detach a notifier from a network alert. Defaults to dry-run; set dryRun=false to apply.",
      arguments: z.object({
        id: z.string().min(1).describe("Alert id"),
        notifierId: z.string().min(1).describe("Notifier id"),
        dryRun: dryRunArg,
      }),
      execute: async (
        args: { id: string; notifierId: string; dryRun: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const id = assertAlertId(args.id);
        const notifier = assertNotifierId(args.notifierId);
        const { handle } = await alertWrite(context, {
          action: "removeAlertNotifier",
          target: `${id}-${notifier}`,
          dryRun: args.dryRun,
          method: "DELETE",
          path: `/shodan/alert/${id}/notifier/${notifier}`,
          parentAlertId: id,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};

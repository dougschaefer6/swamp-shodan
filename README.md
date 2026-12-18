# @dougschaefer/shodan

A [swamp](https://github.com/swamp-club/swamp) model for the
[Shodan](https://www.shodan.io) internet-wide scan database. It finds and
profiles internet-exposed devices, and while I built it for auditing the AV/IoT
attack surface, it works for any exposure reconnaissance.

Every read method is **passive OSINT**: it queries Shodan's existing index and
never connects to, logs into, or exploits a third-party device. The one active
method, `requestScan`, asks Shodan to scan IPs **you own** and spends scan
credits; it validates the address list and defaults to dry-run. The Shodan
Monitor alert writes change account configuration only and also default to
dry-run.

## Installation

The model and its bundled workflow install together from the swamp registry.

```bash
swamp extension pull @dougschaefer/shodan
```

## Authentication

The model needs one Shodan API key, resolved from a vault and passed as a global
argument. Store it first, piped from stdin so it never lands in shell history:

```bash
pbpaste | swamp vault put my-vault shodan-api-key      # macOS
# or:  printf %s "$KEY" | swamp vault put my-vault shodan-api-key
```

Then create an instance whose global args reference the vault (`baseUrl` and
`internetDbUrl`, if overridden, must be https because the key travels in the
query string):

```bash
swamp model create @dougschaefer/shodan shodan \
  --global-arg 'apiKey=${{ vault.get(my-vault, shodan-api-key) }}'
```

## Methods

The methods fall into Shodan's search and host lookups, the on-demand scan
pair, query and DNS utilities, and the Shodan Monitor alert reads and writes.
The cost column matters because `search`, `dnsDomain` and `requestScan` spend
credits while most of the rest are free, and every method that changes
something on the account is marked as a dry-run-by-default write.

| Method                | Cost                         | Purpose                                                         |
| --------------------- | ---------------------------- | --------------------------------------------------------------- |
| `accountInfo`         | free                         | Plan and remaining query/scan credits. Validates the key.       |
| `search`              | 1 query credit / 100 results | Search and return trimmed device records + facets.              |
| `count`               | **free**                     | Total results + facets without spending query credits.          |
| `host`                | free*                        | Full banner history, open ports, and CVEs for one IP.           |
| `internetdb`          | **free, keyless**            | Open ports, CPEs, tags, and CVEs for one IP (no API key).       |
| `requestScan`         | scan credits                 | **Active, dry-run by default.** On-demand scan of IPs you own.  |
| `scanStatus`          | free                         | Status of one scan (`id`), or every scan on the account.        |
| `searchTokens`        | free                         | How Shodan parses a query; flags filters it silently ignored.   |
| `searchFacets`        | free                         | Every facet name `search`/`count` accept.                       |
| `searchFilters`       | free                         | Every filter name a query accepts.                              |
| `dnsResolve`          | free                         | Hostnames to IPs.                                               |
| `dnsReverse`          | free                         | IPs to hostnames.                                               |
| `dnsDomain`           | 1 query credit / page        | Subdomains and DNS records for a domain (100 records per page). |
| `listAlerts`          | free                         | Every Shodan Monitor network alert on the account.              |
| `getAlert`            | free                         | One network alert by id.                                        |
| `listAlertTriggers`   | free                         | Trigger names that can be enabled on an alert.                  |
| `listNotifiers`       | free                         | Notifier ids and providers (argument values are not stored).    |
| `createAlert`         | Monitor IP allowance         | **Write, dry-run by default.** Monitor IPs/CIDRs you own.       |
| `editAlert`           | Monitor IP allowance         | **Write, dry-run by default.** Replace an alert's IP list.      |
| `deleteAlert`         | free                         | **Write, dry-run by default.** Delete an alert.                 |
| `enableAlertTrigger`  | free                         | **Write, dry-run by default.** Turn triggers on.                |
| `disableAlertTrigger` | free                         | **Write, dry-run by default.** Turn triggers off.               |
| `addAlertNotifier`    | free                         | **Write, dry-run by default.** Attach a notifier to an alert.   |
| `removeAlertNotifier` | free                         | **Write, dry-run by default.** Detach a notifier from an alert. |

\* `host` lookups draw on your monthly allowance per Shodan's terms.

`requestScan` validates `ips` (IPv4/IPv6 addresses or CIDR ranges) and, by
default, only records the planned request in a `scanRequest` resource
(`dryRun: true`, `executed: false`) without spending credits. Pass
`--input dryRun=false` to send it. An applied request returns a scan id
immediately (recorded as `scan-request-<id>`); the scan itself runs
asynchronously. Poll it with `scanStatus --input 'id=<scanId>'` (which calls
`GET /shodan/scan/{id}`) until `status` is `DONE`, then run `host` against the
scanned IPs to read the fresh banners. Omit `id` to list every scan on the
account (`GET /shodan/scans`, paged up to `maxPages`, default 10). Each scan is
written as a `scanStatus` resource named `scan-<id>` with `scanId`, `status`,
`count`, and `created`; a listing also writes a `scanList` summary (`scan-list`)
with `total`, `returned`, and `truncated`, which is true when `maxPages` cut
the listing short.

### Instance names

`search`, `count`, `searchTokens`, `dnsResolve`, `dnsReverse`, and `dnsDomain`
name their instance from a readable slug of the query plus a short hash of the
full query, so queries that differ only past the slug (for example the same
query scoped to two cities) never overwrite each other; `search` and
`dnsDomain` also end in `-p<page>`. `host` writes `host-<ip>` (IPv6 colons
become `-`; a `history=true` pull adds `-history`) and `internetdb` writes
`idb-<ip>`. Both reject anything that is not a single IP address.

### Rate limits

Shodan allows about one request per second and answers HTTP 429 above that.
Read requests and the idempotent alert writes (PUT/DELETE) that get 429, 502,
503, or 504 are retried up to three times, waiting for `Retry-After` when the
server sends one and backing off from one second otherwise. POSTs
(`requestScan`, `createAlert`, `editAlert`) are never retried.
A 2xx response whose body is empty or not JSON (a captive portal or proxy
page), or whose JSON lacks the fields a method needs (for example a string
`plan` for `accountInfo`, a `status` for `scanStatus`, an array for the list
methods, an alert `id` after a live `createAlert`), is an error, never an
empty result, and `search`/`count` refuse a response without a
numeric `total` or a `matches` array. `dnsResolve` and `dnsReverse` need an
entry for every name asked about, `scanStatus` listings need a numeric `total`,
and an InternetDB 404 counts as "no information" only when it carries
InternetDB's JSON `detail`. Response text quoted in an error has the API key
(raw, percent-encoded or form-encoded) replaced with `***`. `ips` arguments are checked for valid octets and prefix
lengths (/0-32 for IPv4, /0-128 for IPv6).

### Checking a query before it costs anything

`search` spends query credits, and Shodan does not reject a filter it does not
know: it folds the `name:value` pair into the free-text part of the query and
searches for the literal string. `searchTokens` exposes that. Its resource lists
the recognised `filters`, their parsed `attributes`, the leftover `freeText`,
and `unrecognizedFilters` (any `name:` left in the free text). `valid` is false
when Shodan reported a parse error or a filter went unrecognised.
`searchFilters` and `searchFacets` return the full name lists if you want to
check a name directly.

### DNS

`dnsResolve` and `dnsReverse` are free and take comma-separated lists; each
writes one map resource plus an `unresolved` list. `dnsDomain` spends one query
credit per page of 100 records and takes `history`, `type` (A, AAAA, CNAME, NS,
SOA, MX, TXT), and `page`; check `more` to see whether another page exists.

### Shodan Monitor network alerts

The read methods (`listAlerts`, `getAlert`, `listAlertTriggers`,
`listNotifiers`) are free. Each alert is written as an `alert` resource named
`alert-<id>` with its monitored `ips`, enabled `triggers`, and notifier ids.
`listNotifiers` stores each notifier's argument names only, because the values
are email addresses or webhook URLs.

Every alert write defaults to `dryRun=true`, which validates the input, records
the exact request in an `alertChange` resource (`executed: false`), and sends
nothing. Pass `--input dryRun=false` to apply it. Only create or edit alerts
over address space you own; monitored IPs count against your plan's Monitor
allowance (see `accountInfo`). A delete (`deleteAlert`, `disableAlertTrigger`,
`removeAlertNotifier`) whose target is already gone is recorded as applied with
`alreadyAbsent: true` instead of failing, so a rerun is safe. For a trigger or
notifier, the 404 counts as already absent only after a lookup confirms the
alert itself exists; a wrong alert id still fails with `alert <id> not found`.
Each `alertChange` is named from the action plus a slug and hash of the full
target, so similar alert names never share an instance. The stored
`response` is reduced to the alert's mapped fields (notifier ids only) or
`{ success }`, never the raw body. A typical setup is `createAlert`, then
`enableAlertTrigger` with names from `listAlertTriggers`, then
`addAlertNotifier` with `notifierId=default` for the account email.
Notifications only fire for enabled triggers.

## Examples

These runs assume an instance named `shodan` created as shown above, and they
start with the free methods so you can confirm the key and size a query before
spending credits.

```bash
# Confirm the key works and see your credits
swamp model method run shodan accountInfo

# How many of a device type are exposed, scoped to a city — costs nothing
swamp model method run shodan count \
  --input 'query=product:"Crestron"' --input 'city=Springfield' \
  --input 'facets=org,country,port'

# The wall of shame: real exposed devices
swamp model method run shodan search \
  --input 'query=product:"Crestron"' --input 'country=US' --input 'limit=25'

# Drill into one address (CVEs included)
swamp model method run shodan host --input 'ip=192.0.2.4'

# Keyless, zero-credit lookup
swamp model method run shodan internetdb --input 'ip=192.0.2.4'

# Check whether an on-demand scan has finished (free)
swamp model method run shodan scanStatus --input 'id=EXAMPLESCANID'

# Check a query parses the way you meant before spending a credit
swamp model method run shodan searchTokens \
  --input 'query=product:"Crestron" port:41794'

# Map hostnames to addresses (free)
swamp model method run shodan dnsResolve \
  --input 'hostnames=www.example.com,mail.example.com'

# Plan a network alert over your own range (dry-run: nothing is created)
swamp model method run shodan createAlert \
  --input 'name=Office ranges' --input 'ips=192.0.2.0/24'
```

## Workflow

`shodan-av-recon` chains `accountInfo` → `count` → `search` for a one-command
recon run, scoped by an optional city/country. It ships in this package as the
`@dougschaefer/shodan-av-recon` workflow.

```bash
swamp workflow run @dougschaefer/shodan-av-recon \
  --input '{"query":"product:\"Crestron\"","city":"Springfield","limit":25}'
```

## Responsible use

Querying Shodan is legal passive reconnaissance, and displaying results is fine
because it is public data. Do **not** use the results to connect to or test devices you do
not own or have written authorization to assess. Use `requestScan` only against
your own address space, and plan the request first so the dry run shows exactly
what would be sent:

```bash
# Plan an on-demand scan of your own address (dry-run: no credits spent)
swamp model method run shodan requestScan --input 'ips=192.0.2.4'
```

## License

MIT. See [LICENSE.txt](./LICENSE.txt).

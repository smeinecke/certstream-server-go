# ctsearch query features - reference

This document describes ctsearch's extended query and inspection features as
contracts: input grammar, output semantics, and the design rationale where it
affects correctness. It is living documentation - update it when behavior
changes, rather than appending change notes.

Features covered:

1. `hosts:<scope>` - per-hostname inventory of a zone (subdomain finder)
2. wildcard-parent fallback for empty bare-hostname searches
3. cursor pagination for aggregate endpoints
4. `/ct/logs` per-log CT ingestion coverage/lag page

Explicit non-goals: SPKI pivoting, IP SAN indexing, changes to the `names:`
contract.

## 1. `hosts:<scope>` contract

### Input grammar

```
hosts:example.com      apex + all subdomains of example.com
hosts:%.example.com    subdomains only (any depth), excludes the apex
hosts:*.example.com    same as %. (accepted as an alias)
```

- The scope is lowercased and trailing-dot stripped, matching ctsearch's
  normalization for bare names. IDN input must already be punycode; no
  u-label conversion is attempted (same policy as all other query kinds).
- Anything else after `hosts:` is rejected with a clear error: empty input,
  mid-label wildcards (`hosts:x*.com`), substring patterns, IPs, compound
  queries (`hosts:x.com issuer:y` - the space splits into terms and hosts:
  cannot compound, same rule as names:).
- `dedup` and `noexp` flags are **rejected explicitly** for hosts: with an
  error message, because the precomputed aggregate cannot honor them with
  exactly defined semantics (the aggregate folds all rows indiscriminately).
  This is a deliberate rejection, not silent divergence.

### Output rows

One row per distinct `domain` value in scope:

| column | definition |
|---|---|
| domain | the SAN name as stored (wildcards appear literally as `*.x.com`) |
| certs | distinct CT entries carrying the name = `uniq` of `cert_index` |
| first_seen | min(`timestamp`) - first INSERT time of a row with this name |
| last_seen | max(`timestamp`) - most recent insert |
| last_not_after | max(`not_after`) - expiry of the longest-lived cert, unix seconds |
| cert_index | max(`cert_index`) - a representative link target, NOT a global id |

Semantics notes:

- `certs` counts distinct `cert_index` values, not certificate identities.
  A precert/leaf pair for the same certificate is two entries. Multi-SAN
  certificates count once per name. Retry-duplicated pipeline rows can never
  inflate it (see the idempotency analysis in section 2).
- `first_seen`/`last_seen` are INSERT times (`timestamp` is `DateTime
  DEFAULT now()`, never backfilled), not CT log timestamps. Crawler
  backfills therefore show the crawl date, not historical truth.
- Ordering is by `domain_rev` (the reversed name), which groups sibling
  subdomains adjacently and is the table's sort order. Pagination cursors
  are defined over this ordering only.

## 2. dom_stats schema and the idempotency question

```sql
CREATE TABLE certstream.dom_stats
(
    domain_rev     String,
    domain         String,
    certs          AggregateFunction(uniqCombined64, UInt64),
    first_seen     AggregateFunction(min, DateTime),
    last_seen      AggregateFunction(max, DateTime),
    last_not_after AggregateFunction(max, UInt64),
    mi             AggregateFunction(max, UInt64)
)
ENGINE = AggregatingMergeTree
ORDER BY (domain_rev, domain)
SETTINGS index_granularity = 8192;

CREATE MATERIALIZED VIEW certstream.dom_stats_mv TO certstream.dom_stats
AS SELECT
    reverse(domain) AS domain_rev,
    domain,
    uniqCombined64State(cert_index) AS certs,
    minState(timestamp)  AS first_seen,
    maxState(timestamp)  AS last_seen,
    maxState(not_after)  AS last_not_after,
    maxState(cert_index) AS mi
FROM certstream.certs
GROUP BY domain_rev, domain;
```

The MV pre-aggregates per insert block (`GROUP BY` over at most one batch):
states are mergeable, so partial aggregates fold correctly during background
merges and at query time. Insert-time memory stays bounded by the batch's
distinct-domain count. The backfill uses the same SELECT shape with external
aggregation enabled (month-sized chunks need
`max_bytes_before_external_group_by`).

### Why these aggregate functions - the retry-duplication analysis

`certs` has `non_replicated_deduplication_window = 100000`, which dedups
identical retried insert blocks in `certs` - **but MV fan-out writes are not
covered by that dedup**. Retried blocks measurably duplicated into
`certs_idx`/`certs_dom` in production (+112.8M rows, ~3.6%). The same hazard
applies to any new MV. Aggregation-by-aggregation:

- `min/max` states (first_seen, last_seen, last_not_after, mi): folding the
  same row twice is a no-op. **Idempotent - exact regardless of retries.**
- `countState` (plain row count): every duplicated fan-out row inflates it.
  **Not idempotent - rejected.**
- `uniqCombined64State(cert_index)`: set-union semantics - re-adding the
  same value cannot change the result. **Idempotent.** Additionally it
  counts distinct cert entries across a cert's multi-SAN rows correctly
  (one cert with 5 SANs contributes one count per name, not five).

`uniqCombined64` is exact for small cardinalities and within ~1-2% error for
very large ones (HLL-ish regime); this is documented, not hidden.

Queries against dom_stats always use the `-Merge` combinators with
`GROUP BY domain_rev, domain` because background merges are not guaranteed
to fold states:

```sql
SELECT domain, uniqCombined64Merge(certs), minMerge(first_seen),
       maxMerge(last_seen), maxMerge(last_not_after), maxMerge(mi)
FROM certstream.dom_stats
WHERE <scope>
GROUP BY domain_rev, domain
ORDER BY domain_rev
```

Schema notes pinned by testing:

- ClickHouse rejects AggregatingMergeTree dimension columns outside the
  sorting key - `ORDER BY (domain_rev, domain)` is required. Since reverse()
  is a bijection this ordering equals `domain_rev` alone.
- `GROUP BY domain_rev, domain` with aliases is valid in MV definitions.
- Tooling note: `clickhouse-client -q "INSERT ..."` reads trailing data from
  stdin and hangs forever when stdin is held open (systemd-run/ssh pipes) -
  always redirect `</dev/null` in scripts.

### Readiness gating

ctsearch uses dom_stats only when a readiness marker proves the backfill
completed and validated:

```sql
CREATE TABLE IF NOT EXISTS certstream.dom_stats_meta (k String, v String)
ENGINE = TinyLog;
-- readiness iff: SELECT v FROM dom_stats_meta WHERE k = 'backfill_complete'
-- returns '1'
```

If the marker is absent, hosts: falls back to a live `GROUP BY` over the
`certs` table with **identical** scope, columns, ordering, flags and page
boundaries (except `certs` there is a plain row count, which is exact for
the live path since it re-counts source rows). Query failures are surfaced
as errors, never silently downgraded.

## 3. Pagination

- Ordering: `domain_rev ASC` in both implementations. No mixing of forward
  domain order with reverse-domain order.
- Cursor: the `afterd` URL parameter, carrying the last emitted row's
  **plain domain** (human-debuggable). Server-side it is translated:
  `domain_rev > reverse(afterd)`. Because reverse() is a bijection and the
  ordering is over domain_rev, this is exact. `domain_rev` values are unique
  per row since `domain` is unique - no tie-breaker needed.
- Fetch page-size+1 rows; the extra row only signals "more exist" and is not
  displayed. The cursor for the next link is the last **displayed** row.
- Pagination is not a snapshot: concurrent inserts can shift contents
  between pages. Documented in openapi.yaml.
- Filter parameters are preserved in next-page links by construction.

## 4. Wildcard-parent fallback

Applies when **all** of these hold:

1. query is a syntactically valid, unqualified bare hostname (the parse
   kind `domain + subdomains`) - no operators, no wildcards, no compounds
2. the query is for the first page (`after`/`afterd` empty)
3. the result is successful (no error) and empty
4. the name has a valid parent within the registrable boundary:

   - `parent` = name with leftmost label stripped
   - fallback is **skipped** if `parent` is itself a public suffix
     (per the PSL incl. private section): `x.github.io` must not infer
     `*.github.io`, `x.co.uk` must not infer `*.co.uk`
   - labels must be valid DNS labels (1-63 chars, LDH, no leading/trailing
     hyphen); IDN input is punycode-only as elsewhere

The fallback runs exactly one lookup: `domain = '*.' + parent` (point
query), one level only - multi-level stripping is semantically wrong because
TLS wildcards cover exactly one label.

Results are annotated, not silently substituted:

- HTML: a notice row above results: "no exact matches - showing coverage by
  wildcard `*.example.com`"
- SSE: same notice in the stream
- NDJSON: `"wildcard_match": "*.example.com"` in the end object
- Normal pagination applies to the wildcard rows; `noexp` is honored.
- This is a stored-name fallback, not proof of certificate validity, trust,
  or hostname verification.

## 5. `/ct/logs` coverage page

Handler (`cmd/ctsearch/logs.go`) showing per-log ingestion state:

- Positions read from certstream-server's recovery file
  (`-ct-index-file`, default `/var/lib/certstream/ct_index.json`), a flat
  `{log-url: position}` JSON object. Missing/unreadable file renders a
  graceful "no data" page.
- Tree sizes fetched live from each log's `/ct/v1/get-sth`: concurrency
  limited (8), per-request timeout 5s, results cached 5min in-memory,
  failures per-log tolerated (rendered as position-only rows).
- Columns: log, position, tree size, lag (tree_size - position), coverage %.
  Sorted by lag descending - problems surface at top. Auto-refresh 60s.
- `output=json` returns the same data as JSON.
- Static-CT (tile) logs are rendered position-only when get-sth is absent
  (they have no RFC6962 endpoint).

## 6. dom_stats rollout procedure

Use this procedure when (re)building dom_stats against a running pipeline.
The cutover window is the exact disjoint boundary: create the tables and MV
**after** the final data copy but **before** any writer starts. Every row
inserted afterwards flows through the MV by construction; the copied corpus
is the frozen snapshot. No gap, no overlap, zero extra downtime.

Sequence:

1. Before writers start: run `cmd/ctsearch/schema/dom_stats.sql`
   (dom_stats, dom_stats_mv, dom_stats_meta). Start writers - live rows now
   aggregate.
2. Backfill the frozen pre-cutover corpus in chunks with
   `cmd/ctsearch/schema/backfill_dom_stats.sh`:
   - chunk key: month partitions of `certs` (`PARTITION BY
     toYYYYMM(timestamp)`) - natural, disjoint, sized chunks
   - each chunk inserts into a per-chunk staging table
     `dom_stats_bf_YYYYMM` with the same structure; completion recorded in a
     durable manifest table (`dom_stats_bf_log`)
   - ambiguous failure of a chunk: `DROP` its staging table and rebuild -
     never blindly retry aggregate inserts
   - throttled (`max_insert_threads`, sleep between chunks), aborts on
     error, restartable: completed chunks in the manifest are skipped
3. Validation: sample-compare aggregate vs live GROUP BY on random domains;
   row-count comparison (distinct domains in certs vs dom_stats groups)
4. Publish readiness: insert `backfill_complete = 1` into dom_stats_meta
   **and** atomically move staging rows into dom_stats
   (`INSERT INTO dom_stats SELECT * FROM dom_stats_bf_*` per chunk, then
   drop staging). Because all states are union-idempotent, even an
   overlapping chunk boundary could not corrupt min/max/uniq - but the
   chunking is disjoint by construction anyway.
5. Rollback/cleanup: `DROP TABLE dom_stats, dom_stats_mv, dom_stats_meta` -
   no production tables are ever dropped or altered. The feature degrades
   to the live path with the marker absent.

Resource envelope: single-pass scan of the certs table over hours;
dom_stats target size est. tens of GB (one row-group per distinct domain,
~hundreds of millions). Verify headroom on the target before starting.

## 7. Aux-table timestamp column (watch-mode prerequisite)

Watch-mode polls historically bypassed certs_idx/certs_dom because those
tables lacked a timestamp column. The fix sequence (safe against a running
pipeline):

1. `ALTER TABLE certs_idx ADD COLUMN IF NOT EXISTS timestamp DateTime
   DEFAULT toDateTime(0)` - same for certs_dom (instant metadata op).
2. Recreate certs_idx_mv/certs_dom_mv with timestamp in the SELECT. Order
   matters: CREATE the replacement MV first, THEN drop the old one - brief
   duplicate writes are harmless for these lookup tables, while a drop-first
   gap would silently miss inserts. Never reverse the order.
3. The watch poll path injects the timestamp predicate into the phase-1
   domwhere/p1where scoping (args appended in the same order). Phase-1
   windowing correctness depends on the predicate being inside the index
   scan - new certs carry high cert_indexes and would otherwise sit beyond
   the DISTINCT window forever on large zones.
4. Historical aux rows keep timestamp=epoch - invisible to watch polls,
   which is correct: watch only looks forward.

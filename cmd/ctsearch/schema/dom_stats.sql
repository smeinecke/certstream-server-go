-- dom_stats: per-domain certificate inventory aggregate backing the ctsearch
-- hosts: endpoint. Design doc: docs/features-20261204.md
--
-- Apply order matters: create dom_stats + dom_stats_mv BEFORE restarting
-- writers after the migration cutover, so every post-cutover insert flows
-- through the MV and the migrated corpus stays the exact disjoint backfill
-- snapshot. Then run backfill_dom_stats.sh.
--
-- Idempotency (validated 2026-12-04 on 26.10.5.57, see design doc):
-- retried insert blocks are deduped in certs but still fan out to MVs.
-- uniq/min/max states are union-idempotent and unaffected; plain counts
-- would inflate and are deliberately not used.

CREATE TABLE IF NOT EXISTS certstream.dom_stats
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

-- reverse(domain) matches the certs.domain_rev materialized column exactly
-- (certs_dom_mv uses the same expression). GROUP BY pre-aggregates within
-- each insert block; states fold at merge and query time.
CREATE MATERIALIZED VIEW IF NOT EXISTS certstream.dom_stats_mv TO certstream.dom_stats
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

-- readiness marker: hosts: uses the aggregate path only when this contains
-- k='backfill_complete', v='1'. Absent = live GROUP BY fallback.
CREATE TABLE IF NOT EXISTS certstream.dom_stats_meta
(
    k String,
    v String
)
ENGINE = TinyLog;

-- durable backfill progress manifest, one row per finished month chunk
CREATE TABLE IF NOT EXISTS certstream.dom_stats_bf_log
(
    partition String,
    rows      UInt64,
    finished  DateTime DEFAULT now()
)
ENGINE = TinyLog;

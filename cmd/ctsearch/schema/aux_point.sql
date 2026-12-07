-- Point-lookup aux tables for serial:/cn: query kinds.
--
-- certs is ordered by (domain, not_before, cert_index): perfect for name
-- scopes, useless for anything keyed by certificate attributes. The bloom
-- skip-indexes on serial_number/cn cannot help either - random values land
-- in every granule, so nothing is ever skipped, and point lookups degrade
-- to full-corpus scans (~76s measured for serial: at 5.7B rows).
--
-- These narrow copies are ordered by the lookup key instead: a point seek
-- yields the handful of cert_index values, and the outer query then only
-- touches the certs granules for those certs' few SAN domains.
--
-- Population is deliberately NOT a materialized view: the ingestion path
-- is latency-sensitive (broadcast drops when consumer buffers fill), so a
-- sidecar script (auxpop.sh) advances a watermark file instead. Rows are
-- immutable, timestamp is ingestion-time (DEFAULT now() everywhere), so
-- timestamp-windowed incremental scans lose nothing. Missed-row risk is
-- covered by the scan lag; crash-duplicates are harmless because the
-- cert_index IN-subquery semantics are unaffected by repeated values.

CREATE TABLE IF NOT EXISTS certstream.certs_serial
(
    `serial_number` String,
    `cert_index` UInt64 CODEC(T64, ZSTD(1)),
    `timestamp` DateTime DEFAULT toDateTime(0)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (serial_number, cert_index)
SETTINGS index_granularity = 8192;

CREATE TABLE IF NOT EXISTS certstream.certs_cn
(
    `cn` String,
    `cert_index` UInt64 CODEC(T64, ZSTD(1)),
    `timestamp` DateTime DEFAULT toDateTime(0)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(timestamp)
ORDER BY (cn, cert_index)
SETTINGS index_granularity = 8192;

-- Readiness markers (serial_bf_complete / cn_bf_complete): written by the
-- backfill when the tables are complete, read by ctsearch to decide
-- between the aux point-lookup path and the full-scan fallback.
CREATE TABLE IF NOT EXISTS certstream.aux_meta
(
    `k` String,
    `v` String
)
ENGINE = ReplacingMergeTree
ORDER BY k;

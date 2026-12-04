#!/bin/bash
# backfill_dom_stats.sh - chunked restartable backfill of certstream.dom_stats
# from the frozen pre-cutover corpus. Design: docs/features-20261204.md
#
# Usage:
#   backfill_dom_stats.sh           run pending chunks
#   backfill_dom_stats.sh combine   validate + combine staging into dom_stats,
#                                   publish readiness marker, drop staging
#
# Discipline (per approved plan):
# - one disposable staging table per month chunk (dom_stats_bf_YYYYMM)
# - completion recorded in certstream.dom_stats_bf_log only after the chunk's
#   insert verified non-empty-or-empty-as-expected
# - a staging table existing WITHOUT a manifest row means an ambiguous prior
#   attempt: it is dropped and rebuilt, never blindly continued
# - note: uniq/min/max states are union-idempotent by design, so even an
#   accidental overlap cannot corrupt results - the staging discipline is
#   belt-and-braces, not load-bearing correctness

set -euo pipefail

CH_HOST="${CH_HOST:-127.0.0.1}"
CH_PORT="${CH_PORT:-9000}"
CH_USER="${CH_USER:-default}"
CHPASS_FILE="${CHPASS_FILE:-/root/chwrite.password}"
DB=certstream
# external GROUP BY spill cap - the box has 32G total, CH capped ~22-24G;
# keep group-by memory bounded and let it spill to disk instead of OOMing
GB_CAP="${GB_CAP:-15000000000}"
SLEEP_BETWEEN="${SLEEP_BETWEEN:-5}"

PASS="$(cat "$CHPASS_FILE")"
CH="clickhouse-client --host $CH_HOST --port $CH_PORT --user $CH_USER --password $PASS"

q() { $CH -q "$1" </dev/null; }

STATS_COLS="domain_rev String, domain String,
  certs AggregateFunction(uniqCombined64, UInt64),
  first_seen AggregateFunction(min, DateTime),
  last_seen AggregateFunction(max, DateTime),
  last_not_after AggregateFunction(max, UInt64),
  mi AggregateFunction(max, UInt64)"

SELECT_SHAPE="SELECT reverse(domain) AS domain_rev, domain,
    uniqCombined64State(cert_index) AS certs,
    minState(timestamp)  AS first_seen,
    maxState(timestamp)  AS last_seen,
    maxState(not_after)  AS last_not_after,
    maxState(cert_index) AS mi
  FROM $DB.certs
  WHERE toYYYYMM(timestamp) = {part}
  GROUP BY domain_rev, domain
  SETTINGS max_bytes_before_external_group_by = $GB_CAP"

if [ "${1:-}" = "combine" ]; then
    # validation gate: every month partition of certs must have a manifest row
    missing=$(q "SELECT count() FROM (SELECT DISTINCT partition FROM system.parts WHERE database='$DB' AND table='certs' AND active) WHERE partition NOT IN (SELECT partition FROM $DB.dom_stats_bf_log)" 2>/dev/null || echo err)
    if [ "$missing" != "0" ]; then
        echo "REFUSING combine: $missing partitions lack a manifest row - run chunks first" >&2
        exit 1
    fi
    n=0
    for tbl in $($CH -q "SELECT name FROM system.tables WHERE database='$DB' AND name LIKE 'dom_stats\\_bf\\_2%' ORDER BY name" </dev/null); do
        rows=$($CH -q "SELECT count() FROM $DB.$tbl" </dev/null)
        echo "combining $tbl ($rows rows) into dom_stats"
        q "INSERT INTO $DB.dom_stats SELECT * FROM $DB.$tbl"
        q "DROP TABLE $DB.$tbl"
        n=$((n+1))
    done
    q "INSERT INTO $DB.dom_stats_meta (k, v) VALUES ('backfill_complete', '1')"
    echo "combine done ($n chunks); readiness marker published"
    echo "VERIFY: compare distinct-domain counts:"
    echo "  certs side:    $($CH -q "SELECT uniqExact(domain) FROM $DB.certs" </dev/null) (exact, slow scan)"
    echo "  dom_stats grp: $($CH -q "SELECT count() FROM (SELECT domain_rev FROM $DB.dom_stats GROUP BY domain_rev)" </dev/null)"
    exit 0
fi

partitions=$($CH -q "SELECT DISTINCT partition FROM system.parts WHERE database='$DB' AND table='certs' AND active ORDER BY partition" </dev/null)
echo "partitions: $(echo "$partitions" | tr '\n' ' ')"

for part in $partitions; do
    staging="dom_stats_bf_$part"
    done_already=$($CH -q "SELECT count() FROM $DB.dom_stats_bf_log WHERE partition = '$part'" </dev/null)
    if [ "$done_already" != "0" ]; then
        echo "$part: already in manifest - skip"
        continue
    fi
    staging_exists=$($CH -q "SELECT count() FROM system.tables WHERE database='$DB' AND table='$staging'" </dev/null)
    if [ "$staging_exists" != "0" ]; then
        echo "$part: stale staging table from ambiguous attempt - dropping and rebuilding"
        q "DROP TABLE $DB.$staging"
    fi
    echo "$part: building chunk..."
    q "CREATE TABLE $DB.$staging ($STATS_COLS) ENGINE = AggregatingMergeTree ORDER BY (domain_rev, domain)"
    if ! $CH -q "INSERT INTO $DB.$staging ${SELECT_SHAPE//\{part\}/$part}" </dev/null; then
        echo "$part: INSERT FAILED - dropping ambiguous staging, fix cause and rerun" >&2
        q "DROP TABLE IF EXISTS $DB.$staging"
        exit 1
    fi
    rows=$($CH -q "SELECT count() FROM $DB.$staging" </dev/null)
    src_rows=$($CH -q "SELECT count() FROM $DB.certs WHERE toYYYYMM(timestamp) = $part" </dev/null)
    if [ "$src_rows" != "0" ] && [ "$rows" = "0" ]; then
        echo "$part: SANITY FAIL - source has $src_rows rows but staging is empty" >&2
        q "DROP TABLE $DB.$staging"
        exit 1
    fi
    q "INSERT INTO $DB.dom_stats_bf_log (partition, rows) VALUES ('$part', $rows)"
    echo "$part: done ($rows domain groups from $src_rows rows), sleeping $SLEEP_BETWEEN s"
    sleep "$SLEEP_BETWEEN"
done

echo "all chunks complete. Inspect, then run: $0 combine"

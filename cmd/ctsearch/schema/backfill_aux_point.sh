#!/bin/bash
# backfill_aux_point.sh <wm0> - one-shot historical fill of certs_serial
# and certs_cn up to unixtime wm0 (the auxpop sidecar watermark captured at
# deployment). Rows after wm0 are the sidecar's job. Plain INSERT SELECT
# scans - no aggregation, so unlike the dom_stats backfill there is no
# memory sensitivity; cost is pure column IO. Partitions are scanned one
# per worker, both tables in parallel (they read disjoint column sets).
set -u
WM0=$1
PW=$(cat /root/chwrite.password)
CH="clickhouse-client --user default --password $PW"

PARTS=$($CH -q "SELECT DISTINCT partition FROM system.parts WHERE database='certstream' AND table='certs' AND active ORDER BY partition")
echo "partitions: $PARTS - upper bound $WM0 ($(date -d @$WM0 -Is))"

worker() {
        tbl=$1 col=$2
        for p in $PARTS; do
                echo "$(date +%H:%M:%S) $tbl $p start" >> /root/bfaux_$tbl.log
                if $CH -q "INSERT INTO certstream.$tbl
                        SELECT $col, cert_index, timestamp FROM certstream.certs
                        WHERE toYYYYMM(timestamp) = $p AND timestamp <= toDateTime($WM0)
                        SETTINGS max_threads=4, max_block_size=4096" 2>>/root/bfaux_$tbl.log; then
                        cnt=$($CH -q "SELECT count() FROM certstream.$tbl WHERE toYYYYMM(timestamp) = $p")
                        echo "$(date +%H:%M:%S) $tbl $p done rows=$cnt" >> /root/bfaux_$tbl.log
                else
                        echo "$(date +%H:%M:%S) $tbl $p FAILED" >> /root/bfaux_$tbl.log
                        return 1
                fi
        done
        echo "$(date +%H:%M:%S) $tbl ALL DONE" >> /root/bfaux_$tbl.log
}

rm -f /root/bfaux_certs_serial.log /root/bfaux_certs_cn.log
worker certs_serial serial_number &
worker certs_cn cn &
wait
echo "workers finished - check /root/bfaux_*.log"

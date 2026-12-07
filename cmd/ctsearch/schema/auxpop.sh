#!/bin/bash
# auxpop - incremental sidecar population of certs_serial / certs_cn.
#
# Watermark files in /root/auxpop_<tbl>.wm hold the unixtime upper bound of
# the last completed batch. Each run inserts (wm, now-LAG] from certs.
# Strict bounds mean zero duplicate rows in the common path; a crash after
# insert but before the wm write re-scans the window once, which is
# harmless for query correctness (IN-subquery semantics).
set -u
PW=$(cat /root/chwrite.password)
CH="clickhouse-client --user default --password $PW"
LAG=120   # seconds - never scan rows newer than now-LAG, lets in-flight inserts settle

populate() {
        tbl=$1 col=$2
        wmf="/root/auxpop_${tbl##*_}.wm"
        [ -f "$wmf" ] || { echo "$(date +%s)" > "$wmf"; echo "$tbl: initialized wm, skipping"; return 0; }
        wm=$(cat "$wmf")
        upper=$(date -u +%s)
        upper=$((upper - LAG))
        [ "$upper" -le "$wm" ] && return 0
        if $CH -q "INSERT INTO certstream.$tbl
                SELECT $col, cert_index, timestamp FROM certstream.certs
                WHERE timestamp > toDateTime($wm) AND timestamp <= toDateTime($upper)
                GROUP BY $col, cert_index, timestamp
                SETTINGS max_threads=2" 2>>/root/auxpop_errors.log; then
                echo "$upper" > "$wmf"
        else
                echo "$(date -Is) $tbl insert failed" >> /root/auxpop_errors.log
        fi
}

populate certs_serial serial_number
populate certs_cn cn

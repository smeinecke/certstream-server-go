#!/bin/bash
# ingressmon - per-minute ingestion pipeline metrics into certstream.ingress_metrics.
# Runs off a systemd timer aligned roughly to minute boundaries; each sample
# covers the journal/parts state of the trailing minute.
set -u
PW=$(cat /root/chwrite.password)
CH="clickhouse-client --user default --password $PW"

skips=$(journalctl -u certstream-server --since "1 min ago" -q 2>/dev/null | grep -c "buffer is full")
wserr=$(journalctl -u certhoover --since "1 min ago" -q 2>/dev/null | grep -ciE "error|reset|closed" || true)
read -r parts rows < <($CH -q "SELECT count(*), coalesce(sum(rows),0) FROM system.parts WHERE table='certs' AND active AND modification_time > now() - INTERVAL 1 MINUTE" 2>/dev/null)
merges=$($CH -q "SELECT count() FROM system.merges" 2>/dev/null)
load1=$(cut -d' ' -f1 /proc/loadavg)

$CH --async_insert=0 -q "INSERT INTO certstream.ingress_metrics VALUES (now() - 60, $skips, ${rows:-0}, ${parts:-0}, $merges, $load1, $wserr)" < /dev/null 2>/dev/null

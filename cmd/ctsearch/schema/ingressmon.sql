-- per-minute ingestion pipeline metrics, written by ingressmon.sh (systemd timer)
CREATE TABLE IF NOT EXISTS certstream.ingress_metrics
(
    `ts` DateTime,
    `skips` UInt32,          -- certstream-server "buffer is full" drops in this minute
    `insert_rows` UInt64,    -- rows landing in certs in this minute
    `insert_parts` UInt32,   -- insert batches landing in this minute
    `merges` UInt16,         -- active merges at sample time
    `load1` Float32,
    `ws_errors` UInt32       -- certhoover error/reconnect events in this minute
)
ENGINE = MergeTree
ORDER BY ts
TTL ts + INTERVAL 90 DAY
SETTINGS index_granularity = 8192;

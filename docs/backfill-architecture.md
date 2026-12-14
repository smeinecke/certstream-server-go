# Distributed backfill architecture - reference

Living documentation for the crawler-based CT archive backfill system: the
design, its correctness arguments, and operational lessons learned the hard
way. Update when the system changes.

## Overview

The archive never has complete coverage: live ingestion follows the firehose
but drops entries under load, and some logs are too large or too rate-limited
to ever mirror in real time. Backfill means crawling log entry ranges
positions-by-position and inserting what is missing.

The system has two kinds of machines:

- **the archive host** - runs ClickHouse (the `certs` corpus plus the
  `seen_certs` dedup key table) and the ingestion pipeline. Authoritative
  for everything. Disk IO on this host is the scarce resource the whole
  design optimizes.
- **backfill workers** - stateless, temporary machines running `certcrawler`
  instances. They can appear and disappear; nothing permanent depends on
  them. Everything they import remains in the archive regardless.

The central problem of naive backfilling: holes sit next to already-archived
regions (overlap), and re-fetching those produces mostly duplicates. Naive
duplicate detection costs the archive host a disk lookup per entry - at
crawler volume this is a read storm that starves everything else. The
architecture therefore pushes dedup work outward, to the workers.

## Components

### 1. certcrawler with prefiltering

certcrawler crawls a `[start, end)` entry range of one log, checkpointing
coverage intervals into a state file. Relevant flags:

```
-state-file PATH          canonical resume state - the unit of truth
-entry-type precert|cert  type filter for the job
-clickhouse-dsn ...       authoritative insert target (the archive host)
-clickhouse-http          use HTTP protocol (port 8123) instead of native
-prefilter-dsn ...        a *local* ClickHouse holding a copy of seen_certs
-dial-ips ip1,ip2,...     pin TLS dialing to specific edge IPs (see section 4)
```

**Prefilter semantics.** The worker holds a local copy of the archive's
`seen_certs` dedup keys. For each crawled entry:

```
key in local copy      -> proven duplicate -> dropped on the worker,
                          costs the archive host nothing at all
key not in local copy  -> shipped to the archive host, which runs its own
                          authoritative dedup regardless
```

Correctness never depends on the copy: it can only reduce traffic, never
drop anything novel, because membership is exact positive proof of
duplication and non-membership always falls through to the authoritative
check. Staleness at worst under-filters. This asymmetry is what makes the
workers safe to run unsupervised.

The crawler dual-writes its own `recordSeen` keys into both the local copy
and the archive, so the copy self-updates during crawling and even
in-crawl duplicates (retries, overlapping ranges) filter locally.

Because the prefilter absorbs duplicate detection locally, a crawler's
`inserted` counter measures *genuinely novel archive content*, and a low
insert rate in overlap regions is the system working correctly - not a
crawler malfunction.

#### write amplification in the local copy - the Buffer front

Operational lesson (2026-12): the local `seen_certs` copy is a MergeTree
whose keys are sha1-derived and therefore uniformly random. Every small
insert creates a part that overlaps the entire keyspace, so merge selection
constantly rewrites large swaths of the table. With crawler dual-writes
(chunked at 1000 rows) plus key-tee imports, the insert streams produced
~3 new parts/second; the table fragmented to >1500 parts and ClickHouse
merged continuously at ~49k rows/s - north of 30 CPU cores on the worker
box, starving the crawlers it exists to accelerate. Symptoms look like a
crawler/network problem (throughput collapse, latency inflation) while
`system.processes` can appear nearly empty because the cost is background
merge work, not queries.

Mitigation deployed: the MergeTree was renamed to `seen_certs_store` and a
Buffer engine table now fronts it under the original name:

```
RENAME TABLE certstream.seen_certs TO certstream.seen_certs_store;
CREATE TABLE certstream.seen_certs AS certstream.seen_certs_store
ENGINE = Buffer(certstream, seen_certs_store,
                16, 10, 60, 10000, 100000, 1048576, 16777216);
```

Reads on a Buffer table union the in-memory layers and the backing store,
so membership tests stay exact for unflushed keys; writes flush in large
time/row-bounded batches, cutting part creation ~10x with zero client
changes. Fragmentation accumulated before the change only converges back
over hours of background merging - that catch-up CPU is a one-time cost,
do not mistake it for a steady-state regression. Correctness note: Buffer
holds unflushed rows in memory only, so a hard crash loses at most one
flush window of keys - harmless here because the copy is only an
optimization (staleness under-filters, never mis-filters).

### 2. Key freshness replication ("key-tee")

The ingestion pipeline on the archive host appends every new dedup key it
writes to hourly flat files (one hex key per line). Workers pull those files
on a timer (15min cadence) and insert them into their local copies, keeping
the prefilter exact for recent time ranges. Insert path is idempotent in
effect because the copy is only ever used for membership tests - duplicate
rows in the copy are harmless.

Note the asymmetry with crawler writes: crawler-side keys never need the
tee because crawlers dual-write locally themselves.

### 3. Bloom prefilter on the archive host

The archive host's ingestion pipeline maintains a bloom filter over
`seen_certs` keys, incrementally fed by live writes and bulk-loaded by a
table scan. Lookup order for any dedup decision:

```
bloom says no   -> proven novel -> skip the disk lookup entirely
bloom says yes  -> maybe-seen -> authoritative ClickHouse lookup as before
```

This eliminates the dominant share of random read IO for dedup (empirically
65-85% of keys, improving over time as TTL expiry shrinks the corpus and the
false-positive rate with it). The filter is a memory-resident multi-GB
bitset; snapshots are persisted for restart survival.

Design constraints discovered in operation - see section 5 for details:

- a snapshot written from incomplete state must never replace a complete one
- "bitset complete" and "read side active" are independent states and must
  be tracked independently, or restart sequences can deadlock activation
- crawler-written keys bypass the pipeline's bloom hook (crawlers write
  `seen_certs` directly), so crawler keys are absent from the bloom - a
  bounded, rare-case superset gap, acceptable because bloom false-negatives
  only cost an unnecessary disk lookup, never correctness

### 4. Edge spreading for rate-limited logs

Some log operators front their CT endpoints with CDNs and rate-limit
per edge node. `certcrawler -dial-ips` pins dialing to a list of edge IPs,
spreading requests across edges and multiplying effective throughput when
the limit is per-edge.

A companion refresh mechanism keeps the edge list current:

1. harvest candidate edge IPs by resolving the log hostname through public
   resolvers with ECS (edns-client-subnet) hints spanning many /24s - CDN
   resolvers return different edges per client subnet
2. probe every candidate with a real TLS+HTTP `get-sth` request, classify
   200 (clean) vs 429 (throttled but alive)
3. prefer clean edges, pad with throttled ones if the pool is thin
4. restart the crawler only when the live edge set changed

Correct restart discipline for this mechanism is load-bearing - see the
next section, because every one of these lessons was learned by breaking it.

## 5. Operational lessons (each one cost us once)

### Go flag parsing stops at the first bare argument

certcrawler's flags must all be single tokens. If a systemd env file
carries a multi-line value (e.g. a newline-separated IP list), the unit's
`$CRAWL_ARGS` word-splits into bare arguments, Go's flag parser stops at
the first one, and **every flag after it is silently ignored** - including
`-state-file` and `-clickhouse-dsn`. The process then crawls with no resume
and no insertion, looking superficially healthy (it logs progress) while
archiving nothing. Always single-line, comma-joined values in env files.
Symptom to recognize: progress percentages restarting from zero after every
service restart.

### systemd units must own their processes

A oneshot service with `KillMode=process` whose script background-launches
a daemon (`nohup ... & disown`) creates orphans systemd cannot track: the
unit shows inactive while the real process runs unmanaged - no restart
recovery, no clean shutdown, no accurate monitoring. The correct pattern:
a long-running unit owns the daemon, and helper scripts effect restarts via
`systemctl restart` after rewriting config. systemd kills the whole cgroup
on restart, making orphan accumulation impossible by construction.

### pgrep-based lifecycle management kills at most one match

`pgrep -f pattern | head -1` followed by killing that one PID is an
accumulation bug: the moment two generations coexist (and any manual start,
service restart race, or previous bug can create that), each kill round
removes one and spawns one - the population never shrinks and can grow.
Also note `pgrep -f` matches its own invoking shell/ssh session when the
pattern appears in the session's command line - expect phantom matches in
`session-*.scope` cgroups and check process cgroups before concluding
anything.

### Killing crawlers: back up state files first

Crawler state files are the resume unit. Before terminating any generation
(kill, restart, migration), copy the state files aside. If two generations
diverged onto different state files, verify the victim's coverage is a
subset of the survivor's before discarding it - contiguous-interval
comparison makes this a cheap check.

### Binary deployment into running services

Replacing a running binary in place causes `Text file busy` and can leave
the path missing entirely if a failed copy chain involves different
filesystem namespaces (host vs container `/tmp`). Copy to a temp name in
the *target* filesystem, then atomic rename over the destination, and
verify checksums after.

### Bloom snapshot discipline

Shutdown-time snapshot writes must stream (a full in-memory copy of a
multi-GB bitset before writing can OOM the process - observed peak 21.8GB
on a 6GB bitset), must be written before the bitset memory is released,
and must carry an independent completeness marker. Write-incomplete state
must never overwrite a complete snapshot; conversely a snapshot loaded
from crash-stale state must not be re-persisted as "complete" or the
staleness gate can never engage. These two invariants are in tension -
resolve it by tracking bitset completeness separately from read-side
activation.

## 6. Monitoring signals

What healthy looks like:

- per-crawler journal: `progress: X/Y entries done` advancing, rate nonzero
  over multi-minute windows (instantaneous zero is normal during backoff)
- `inserted` counters climbing on crawlers in hole regions; low insertion
  with high fetch rates in overlap regions is correct behavior, not failure
- archive host: bloom-negative share dominant in dedup telemetry; array
  read throughput and IO-wait declining as merge backlog drains
- keytee sync rounds completing on workers (files pulled, ingested,
  cleaned up)

What deserves immediate attention:

- crawler processes whose cgroup is not their systemd unit (orphans)
- progress percentage resetting across restarts (argv truncation)
- ClickHouse auth errors in crawler logs (the crawler burns the operator's
  rate-limit budget while archiving nothing - worst of both worlds)
- crawler state file mtime advancing while the unit is inactive (something
  else is writing it - split brain)

## 7. Capacity and prioritization

Log operator rate limits dominate everything: throughput per log is capped
at whatever the operator tolerates (observed hundreds of entries per second
per log, sometimes improvable by edge spreading), so hole closure is a
weeks-scale race per log. Prioritize by **retirement risk, not hole size**:
a log whose coverage period is ending stops accepting new entries and its
tree freezes - what has been crawled by then is permanent, what hasn't is
on a countdown. Logs early in their coverage period keep growing and stay
readable for a year or more; losing the race against them now only means
finishing later.

Growth math for live logs: closure rate = crawl rate minus tree growth
rate. When crawl <= growth the hole does not shrink at all - check this
before assuming progress. Frozen trees (post-retirement-period) always
close eventually; partial coverage of them is pure win.

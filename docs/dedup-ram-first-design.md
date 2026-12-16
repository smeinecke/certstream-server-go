# RAM-first exact membership dedup layer - design draft

Status: draft for review, 2026-12-15. Supersedes nothing yet; the production
prefilter remains MergeTree. Written after the EmbeddedRocksDB migration
experiment (rejected on spindle arrays - see "lessons" below) and the
duplicate-write analysis.

## Purpose

Replace the ClickHouse `seen_certs` copies used as dedup prefilters on crawler
worker boxes (ctwork02 today, potentially sonar's ingestion path later) with a
small purpose-built service holding the key corpus in RAM.

The dedup layer answers one question - "have we seen this 128-bit cert key
before" - for batched lookups of up to 3000 keys, plus append writes of novel
keys. Nothing else. No scans, no analytics, no joins.

## Hard requirements (learned the expensive way)

1. **Random access in RAM, sequential I/O on disk only.** The spindle array
   serves ~1.5-2k random IOPS; production lookup demand is 5-10k IOPS worth of
   random keys. Any design whose lookup path touches disk randomly is dead on
   this hardware - this is the measured verdict of the rocksdb experiment,
   not a theory.
2. **No continuous historical compaction.** LSM compaction on a corpus this
   size either jams the array for hours (measured) or throttles into
   permanence. Persistence must be append-only.
3. **Predictable, fast cold start.** Restarts, cache eviction and crashes are
   production scenarios, not edge cases. Recovery must be bounded sequential
   reads, never dependent on opportunistic page-cache residency.
4. **Exact positives, tolerant negatives.** A false positive loses a cert
   forever (it is skipped everywhere). A false negative merely costs a
   remote lookup. So: exact membership structure, no bloom-only answers;
   on any doubt - memory pressure, partial recovery, corruption - the layer
   answers "not present" (fails open).
5. **Bounded peak memory**, cheap expiration, sustainable write throughput
   (~5-10k keys/s fleet aggregate writes, burstier).

## Corpus facts and sizing inputs

- Keys: 16 bytes, uniform-random sha-derived, incompressible.
- Rows in current MergeTree copy: 10.88B, but **~61% are duplicates**
  (measured: 1163 distinct keys in a 3000 consecutive-row sample).
  Dominant source identified and patched upstream: crawler failure-path
  blind writes (commit 52130bd).
- Unique-key estimate: **4-8B** - wide range because measurements disagree
  (consecutive-row sampling says ~4.2B; rocksdb's approximate count says
  ~8B and is untrustworthy). Exact count is a required instrumentation
  output of any prototype.
- True key ages are unknowable: the `ts` column was ALTER-added 2026-12-11
  and the entire pre-existing corpus carries that single fake timestamp
  (the documented "pre-ALTER cohort"). Hit-rate-by-age analysis is
  impossible from existing data - the prototype must gather its own
  hit-age histograms from day one.
- Retention today: 190 days, but the necessity of that depth is unproven.
  Empirically a corpus only 4 days deep already produced a 99.6% prefilter
  hit rate on elephant - strong hint that hit value concentrates heavily in
  recent keys. This needs confirmation, not assumption.

Memory math for exact storage of N keys (128-bit key + 32-bit ts):

| N keys | packed ideal | realistic w/ overhead |
|---|---|---|
| 4.2B | 84 GB | 100-115 GB |
| 8B   | 160 GB | 190-220 GB |

ctwork02 has 122 GB RAM. **Full exact residency of the unfiltered corpus
does not fit.** Therefore the design must either shrink the effective corpus
(retention/aging) or partition/shard - see decision points.

## Proposed architecture

### Core: generational exact-hash segments in RAM

- **Write path**: keys land in an append-only in-memory mutable segment
  (open-addressed hash table). Simultaneously appended to a write-ahead log
  on disk - sequential writes only.
- **Immutable generations**: the mutable segment rotates (time- or
  size-based) into an immutable packed structure - sorted arrays or compact
  hash tables, prefix-partitioned by leading key bits for lookup locality.
- **Lookup**: probe mutable segment + each generation. To keep generation
  count low, generations merge in memory (sequential memory passes, no disk
  involvement) tiered by size - an in-memory LSM shape, but compaction is
  memcpy-speed and never touches the array.
- **Expiration**: generational - whole segments age out and drop. Cheapest
  possible expiry, zero per-key cost, and fail-safe (dropping too much is
  a false negative, the acceptable direction).

### Persistence: WAL + periodic snapshots, both sequential

- WAL: append-only key+ts records, rotated, checksummed. Truncated after
  each snapshot.
- Snapshots: packed segment images written sequentially. Recovery = read
  newest snapshot + replay WAL tail - all sequential, bounded by corpus
  size at array bandwidth (~85 GB at 150-200 MB/s = **~8-10 minutes**
  worst-case cold start, predictable and constant).
- No compaction, no random writes, no in-place mutation, ever.

### Failure semantics (load-bearing)

- Crash: recover from snapshot+WAL. If either is corrupt, drop the
  affected generation and continue degraded - the layer is a cache, remote
  dedup is authoritative.
- Memory pressure: shed oldest generations first; never block writes to
  the point of pipeline backpressure cascades. Fail open.
- Query answers are exact for what is held; absence means "probably novel",
  never "definitely novel" in effect - downstream dedup is the backstop.

## Decision points (need input before implementation)

1. **Retention depth.** 190d mirrors the remote TTL but is unvalidated.
   The 4-day-corpus/99.6%-hit observation suggests far less may suffice.
   The prototype must emit hit-age histograms; sizing then follows evidence
   instead of assumption. Retention directly multiplies memory cost.
2. **Fit strategy** since full residency exceeds 122 GB at the worst-case
   key estimate:
   a. accept shorter retention (evidence-driven),
   b. prefix-shard the corpus across machines (ctwork02 has only one box),
   c. hybrid: exact-hot recent window + bloom-front for the cold tail -
      bloom positives *confirmed against remote*, never trusted blindly
      (false-positive-safe because confirmation is authoritative).
   My leaning: (a) with (c) as fallback if measurement says depth matters.
3. **Implementation language**: Rust or Go. The fleet crawler is Go,
   certhoover is Rust; the service is small either way. Memory control
   argues Rust; team velocity may argue Go.
4. **Interface**: minimal binary protocol over TCP - `filter(keys) ->
   present-bitmask`, `put(keys)`, plus stats. Crawler changes are confined
   to the prefilter client; keytee importer retargets writes. ClickHouse
   leaves the dedup path on worker boxes entirely.
5. **Sonar applicability**: deliberately out of scope for v1. Sonar already
   has the bloom front-end serving a similar purpose at smaller memory
   cost; the architecture should prove itself on the crawler fleet first.

## Validation gates before any production cutover

(A lesson straight from the rocksdb incident - each maps to a failure we
actually hit.)

- cold-start benchmark from killed state, measured, bounded
- sustained production-equivalent concurrency against a *cold* corpus,
  not a warm one
- memory bounded under write burst + lookup storm simultaneously
- correct behavior when a snapshot/WAL segment is deliberately corrupted
- duplication-free write behavior under simulated lookup failure
  (the 61%-duplicates lesson: writes must never depend on lookup success)

## Lessons appendix - why each requirement exists

- *Random IOPS ceiling*: measured 100% array util at ~1.5-2k IOPS, 20-44ms
  latency, self-jamming positive feedback with only 32 concurrent
  3000-key query batches. EmbeddedRocksDB experiment rejected 2026-12-15.
- *Cold start must be survivable*: the rocksdb deployment never reached
  steady state because warming through random production traffic takes
  hours at array speeds, during which the fleet jams. Sequential file
  warming (vmtouch-style) is a valid hack for benchmarks but cannot be a
  production requirement.
- *MergeTree's hidden virtue*: its degenerate-scan cost is CPU-heavy but
  *sequential* IO - the resource the array actually has. Any replacement
  must beat it on the bottleneck axis, not on paper.
- *Duplicates upstream beat compaction downstream*: 6.6B redundant rows
  were written because writes depended on lookup success (failure-path
  blind writes). Fixed in commit 52130bd; prototypes must not reintroduce
  the shape.
- *Native-protocol measurement trap*: a ufw IPv6-loopback drop masqueraded
  as 10s query latencies throughout the incident. Measurement artifacts
  must be ruled out before trusting benchmark numbers - control queries
  (`SELECT 1`) belong in every measurement harness.

## Phase-2 validation evidence (2026-12-15, certdedup v0 + fleet shadow)

Prototype at github/certdedup (commits 878ae43, 26096cd). Shadow mode wired
into certcrawler (-certdedup-addr, commit acdacac): watches prefilter traffic,
reports to certdedup asynchronously, ClickHouse remains authoritative for all
production decisions. Evidence sampler: systemd timer on ctwork02, 5-minute
cadence, /root/certdedup-evidence/evidence.csv.

Measured prototype properties (compressed-time and scale tests):

- throughput: 562k keys/s through TCP with 12 client threads - >100x the
  fleet-wide production need (~6.5k keys/s)
- memory per key: 21-27 B dense-measured; power-of-2 growth steps visible in
  production (64->1032MB doublings) exactly as predicted
- memory release at expiry: RSS dropped 607MB -> 83MB at the exact moment of
  generation expiry - large allocations return to the OS, the 95-day
  lifecycle is not a slow leak
- recovery matrix complete: WAL replay exact across repeated mid-generation
  kills; snapshot reload exact (500k keys, correct immutability); torn tails
  truncate; corrupt snapshots detected fail-open
- snapshot writing must NOT hold the engine lock: first implementation wrote
  multi-GB snapshots inside the mutex (found in review before it ever fired
  in production). Tables now Arc-shared; immutable generations never change,
  so the snapshotter clones the Arc under lock and streams outside it
- worst observed lookup stall: 511ms during freeze-rehash under 100x
  production insert load. At production rates: sub-second, once per
  generation per day. Accepted for v0; revisit if cutover gates object

Failure modes caught by validation (the ones review missed):

- *WAL creation silently lost after restart*: create_new(true) fails when
  the same-generation segment already exists (any restart mid-generation).
  The .ok() swallow turned the daemon unpersisted while appearing healthy
  for hours. Append-mode open + loud logging fixed (26096cd). Lesson: in a
  fail-open design, every silent degradation path needs a loud log line -
  "fail open" must never mean "fail invisible"
- *protocol count-prefix mismatch* in the first load-generator client:
  every batch rejected, client ignored error statuses and reported success.
  Lesson: validation harnesses must verify effect (server-side counters),
  not just absence of client errors

Open measurements the shadow run is producing (updated as they resolve):

- bootstrap influx curve: started flat ~5.9k keys/s (= tail of pre-existing
  keys reappearing in traffic plus true novel keys). Must decay toward the
  true novel-key floor; its decay shape sizes the honest memory projection
- coverage convergence per log (cd-hit share of ch-hit keys): elephant flat
  ~20% over the first 5 hours, hetu ~2%. Flatness at hour-scale means
  duplicate recurrence horizons are longer than hours - the curve shape
  over days answers how long, which is the retention evidence the destroyed
  pre-ALTER timestamps could never provide
- elephant cd-hit/ch-miss consistently high (thousands per window):
  certdedup catching duplicates ClickHouse misses (write-visibility lag and
  fail-open holes) - candidate evidence the RAM layer can exceed the
  store-of-record's effective accuracy in the windows that matter

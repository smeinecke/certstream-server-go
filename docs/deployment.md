# Installation and systemd deployment - reference

Living documentation for how the pieces are installed and wired with systemd.
Host roles are generic: "the archive host" (ClickHouse + ingestion + query
services) and "backfill workers" (crawler fleet). Adjust paths and unit names
to your deployment.

## Topology

```
archive host (or its container)              backfill worker
├ clickhouse-server (distro unit)            ├ ch-tunnel.service
├ certhoover.service                         ├ clickhouse-server (local copy)
├ certstream-server.service                  ├ certcrawler@<job>.service × N
├ ctsearch.service                           ├ keytee-sync.service/.timer
└ certcrawler@.service (optional, legacy)    └ edge-refresh.service/.timer (per CDN log)
```

## Archive host units

### certhoover.service

```ini
[Unit]
Description=certhoover certificate transparency to ClickHouse service
After=network.target

[Service]
Type=simple
WorkingDirectory=/etc/certhoover
RuntimeDirectory=certhoover
ExecStart=/usr/local/bin/certhoover
Environment=CERTHOOVER_CONFIG=/etc/certhoover/config.toml
Restart=on-failure
WatchdogSec=60

[Install]
WantedBy=multi-user.target
```

Notes:

- The process writes a liveness file into its runtime directory; systemd's
  watchdog kills it when pings stop. **Under heavy IO/memory pressure the
  watchdog can starve even though the process is healthy** - a SIGABRT kill
  then bypasses the graceful-shutdown path (no final bloom snapshot) and
  triggers crash-recovery behavior on next start. Override upward in a
  drop-in rather than editing the base unit:

  ```
  # /etc/systemd/system/certhoover.service.d/watchdog.conf
  [Service]
  WatchdogSec=180
  ```

  This drop-in pattern keeps the base unit close to upstream while local
  tuning stays visible in one place (`systemctl cat` shows both layers).
- Graceful shutdown is load-bearing: bloom snapshots, key-tee flush. Never
  `kill -9` the process as routine operations - use `systemctl restart` and
  expect shutdown to take seconds, not minutes. If it takes minutes,
  something is wrong with snapshot writing - investigate rather than force.

### certstream-server.service

```ini
[Unit]
Description=certstream-server
Wants=network-online.target
After=network-online.target

[Service]
WorkingDirectory=/tmp
User=certstream
Group=certstream
ExecStart=/usr/local/bin/certstream-server --config /etc/certstream.yaml
StandardOutput=journal
StandardError=inherit
LimitNOFILE=65536
LimitMEMLOCK=infinity
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Runs the websocket ingestion front-end as an unprivileged user. The high
fd limit is required (many concurrent log connections); MEMLOCK is for the
upstream runtime.

#### egress rotation and the mesh-routing requirement

Live ingestion distributes CT fetches across socks5 egress endpoints
(`general.egress_proxies` in certstream.yaml). This exists because
CDN-fronted logs shape sustained pulling per source IP to a few hundred
entries/s regardless of client-side parallelism - measured on cloudflare
nimbus2027: one IP collapses to ~300/s sustained with mass HTTP 429s while
the log grows at ~260/s. Each additional egress IP contributes an
independent token bucket; the budget scales linearly with endpoint count.

The production endpoints are hev-socks5-server instances on the proxyvpn
tinc mesh (192.168.73.0/24), reachable from the archive host. **The
container cannot reach the mesh by default** - two independent breaks, both
required as fixes on the host:

1. ufw's FORWARD policy is DROP. Container-originated traffic to the mesh
   dies on the host before routing. Fixed in /etc/ufw/before.rules:
   `-A ufw-before-forward -s 10.210.0.0/28 -d 192.168.73.0/24 -j ACCEPT`
2. The container's veth subnet is unroutable on remote mesh hosts (no
   return path). Fixed in the *nat section of the same file:
   `-A POSTROUTING -s 10.210.0.0/28 -d 192.168.73.0/24 -j MASQUERADE`

Both live in before.rules so they survive `ufw reload`. Symptoms of losing
them: thousands of SYN-SENT sockets in the container, dial timeouts in the
journal, ingestion positions frozen while the process looks busy. Diagnose
with `ss -tn` inside the container netns and the masquerade packet counter
(`iptables -t nat -L POSTROUTING -n -v`).

Rotation is per-dial, not per-request: keepalive connections pin their
egress for their lifetime, spreading load statistically without per-request
socks handshake overhead. Failed dials rotate to the next endpoint inside
the same call, so a dead endpoint costs at most its own dial timeout.
Endpoint membership is static config - changes need a service restart.

### ctsearch.service

The hardened unit - a reference example for the other services:

```ini
[Unit]
Description=ctsearch - crt.sh-style query UI over certstream.certs
After=clickhouse-server.service network.target

[Service]
DynamicUser=yes
LoadCredential=chpass:/root/ctro.password
ExecStart=/usr/local/bin/ctsearch -listen 127.0.0.1:8088 \
  -clickhouse-dsn 127.0.0.1:9000 -clickhouse-user ctro \
  -clickhouse-password-file %d/chpass -base / \
  -crawler-state-dir /root/crawlstates
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
```

Patterns worth copying:

- `DynamicUser=yes` + the full sandbox - appropriate because ctsearch needs
  no writable filesystem state of its own.
- `LoadCredential=chpass:/path` passes the ClickHouse password through
  systemd's credential mechanism: the file lands in `$CREDENTIALS_DIRECTORY`
  (`%d` in ExecStart) visible only to the service, never in the unit file,
  never in the process environment (where `/proc/PID/environ` would expose
  it).
- Binds localhost only; external access is via the reverse proxy layer.

### clickhouse-server

Distro-packaged unit, unmodified. Note for capacity planning: ClickHouse
merges are the dominant steady-state IO cost - unit-level IO scheduling
(`IOWeight`, `IOSchedulingClass`) is available if it ever needs to yield to
ingestion explicitly.

## Worker units

### ch-tunnel.service - connectivity to the archive host

```ini
[Unit]
Description=ssh tunnel to archive ClickHouse
After=network.target

[Service]
ExecStart=/usr/bin/ssh -N \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:9123:<archive-clickhouse-addr>:8123 <archive-host>
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

- Crawlers insert through `127.0.0.1:9123` using the HTTP protocol
  (`-clickhouse-http`), because the native protocol listener is bound to
  localhost on the archive side while HTTP is reachable on the container
  interface. Check which listeners are actually exposed before choosing.
- `ExitOnForwardFailure=yes` is essential: without it ssh can be "up" while
  the forward is dead and every insert silently fails.
- systemd services cannot use interactive ssh-agent forwarding. Install a
  **dedicated, non-interactive key** for the tunnel user on the archive
  host, locked down with `command=` or at minimum `no-pty,no-agent-forwarding`
  in authorized_keys. Never copy a personal key.

### certcrawler@.service - the crawler template

```ini
[Unit]
Description=certcrawler backfill for %i
After=network-online.target ch-tunnel.service
Wants=ch-tunnel.service

[Service]
Type=simple
EnvironmentFile=/etc/crawlerjobs/%i.env
ExecStart=/root/bin/certcrawler $CRAWL_ARGS \
  -state-file /root/crawlstates/%i.state \
  -clickhouse-dsn 127.0.0.1:9123 -clickhouse-http \
  -clickhouse-database certstream -clickhouse-table certs \
  -clickhouse-user default -clickhouse-password-file /root/chwrite.password \
  -prefilter-dsn 127.0.0.1:9000 \
  -prefilter-database certstream \
  -prefilter-user default -prefilter-password-file /root/ch-local.password \
  -quiet
Restart=on-failure
RestartSec=30
Nice=10

[Install]
WantedBy=multi-user.target
```

Design points:

- One template, one env file per job: `systemctl enable --now
  certcrawler@<job>` is the whole lifecycle. `%i` substitutes the instance
  name into env path and state-file path, so **state files are always
  canonical per unit name** - never rename a job without moving its state
  file, or the new instance starts from zero while looking healthy.
- `After=`/`Wants=` on the tunnel: crawlers boot after connectivity exists.
- `Nice=10`: crawling is batch work; interactive debugging and ClickHouse
  always win the CPU.
- `Restart=on-failure` not `always`: a clean exit means the range is done -
  the job finished and should stay finished.
- **The env file must keep every flag value a single token** (see the argv
  lesson in backfill-architecture.md). Example `/etc/crawlerjobs/<job>.env`:

  ```
  CRAWL_ARGS=-log https://example.ct/log -entry-type precert \
      -concurrency 16 -group-size 4096 -start 0 -end -1 \
      -dial-ips 203.0.113.10,203.0.113.11,203.0.113.12
  ```

  Written as a single physical line in reality - the line break above is
  for readability only. Multi-line values word-split into bare arguments
  and silently disable every flag after them.

### keytee-sync.service/.timer

```ini
# keytee-sync.service
[Unit]
Description=pull key tee into local seen_certs copy
[Service]
Type=oneshot
ExecStart=/root/bin/sync-keytee.sh

# keytee-sync.timer
[Unit]
Description=keytee sync every 15min
[Timer]
OnBootSec=5min
OnUnitActiveSec=15min
[Install]
WantedBy=timers.target
```

The script rsyncs the archive host's key-tee directory into an inbox,
ingests files older than ~70min (younger files may still be appended to),
and deletes remote files only after confirmed ingestion. Defensive details
worth keeping: ingest failures leave files in place for the next round
rather than dropping data; the 70min age gate means an interrupted round
never loses keys.

### edge-refresh.service/.timer (per-CDN-log)

```ini
# edge-refresh.service
[Unit]
Description=refresh CDN edge IPs and restart crawler if changed
[Service]
Type=oneshot
ExecStart=/root/refresh_edges.sh
TimeoutStartSec=600

# edge-refresh.timer
[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
Persistent=true
[Install]
WantedBy=timers.target
```

The script rewrites the crawler job's env file and runs `systemctl restart`
on the unit when the edge set changed - it never launches processes itself.
`Persistent=true` catches up missed fires after downtime. The full restart
discipline rationale is in backfill-architecture.md section 5.

## Binary deployment procedure

Binaries are deployed by direct copy - there is no package pipeline. The
safe sequence:

```sh
# build on the worker/admin machine, copy INTO the target filesystem:
scp certcrawler target:/root/bin/certcrawler.new
ssh target 'chmod +x /root/bin/certcrawler.new &&
            mv /root/bin/certcrawler.new /root/bin/certcrawler'   # atomic rename
systemctl restart certcrawler@job     # per dependent unit
```

Rules learned from failure:

- **Never `cp` over a running binary** (`Text file busy`), and never
  rm-then-copy (the window leaves the path missing; if the copy source is
  in a different filesystem namespace - host vs container `/tmp` - the
  "recovery" can strand you with no binary at all). Copy beside + rename
  is atomic on the same filesystem.
- Inside containers, copy into the container's own filesystem, not a
  same-named host path.
- Verify the deployed checksum against the build before restarting
  anything: a stale or half-written binary that *starts* can run for hours
  before behavioral differences surface.
- For certhoover specifically, prefer restart windows when bloom-scan
  state makes restarts cheap, and read backfill-architecture.md section 5
  (snapshot discipline) before touching anything bloom-adjacent.

## State and data paths

| path | content | loss consequence |
|---|---|---|
| `/root/crawlstates/<job>.state` (worker) | crawler coverage intervals | re-crawl of covered ranges - wasteful, not fatal |
| `/var/lib/certhoover/` (archive) | bloom snapshots, key-tee files | bloom: hours-long rescan + disk-pressure return; keytee: prefilter freshness degrades |
| `/var/lib/certstream/ct_index.json` (archive) | live ingestion positions per log | ingestion re-reads or skips entries - the real state is also reconstructed from ClickHouse, verify before trusting |
| `/etc/crawlerjobs/<job>.env` (worker) | job definitions | recreation from this documentation |
| password files (`ch*.password`) | ClickHouse credentials | lockout until restored |

Backup priority follows the table top-down: state files are cheap to copy
and expensive to regenerate.

## Boot recovery

Everything described here is `WantedBy=multi-user.target`/`timers.target`
and enabled, so a worker reboot recovers unattended: tunnel and local
ClickHouse first, crawlers resume from checkpointed state, timers catch up
missed rounds (`Persistent=true` where it matters). Verify after any
unit-file edit: `systemctl is-enabled` for every unit you expect to survive
boot - "active but not enabled" is the classic silent gap.

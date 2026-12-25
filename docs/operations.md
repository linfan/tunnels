# Operations

## Running an instance

`tun` runs in the foreground as the current user. It does not install itself
as a service and never changes file permissions for you.

```ini
# /etc/systemd/system/tun-db-host.service
[Unit]
Description=tun mesh instance (db-host)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tun
Group=tun
EnvironmentFile=/etc/tun/db-host.env
ExecStart=/usr/local/bin/tun listen --config /etc/tun/db-host.jsonc
Restart=on-failure
RestartSec=5s
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/tun

[Install]
WantedBy=multi-user.target
```

```bash
# /etc/tun/db-host.env
TUN_API_TOKEN_FILE=/etc/tun/api.token
```

Checklist for a production host:

- key file `0600`, owned by the service user; `--state-dir` writable when
  pinning;
- the API on `127.0.0.1`, or token plus TLS when it must be reachable;
- `LimitNOFILE` above the expected connection count (`--max-connections`
  plus tunnel sessions);
- NTP enabled: control records use a ±300s window.

## Startup and shutdown

Startup order: parse and validate configuration (exit 2 on any problem) →
load the identity → bind tunnel listeners → start the API (exit 3 if a bind
fails). A failure after some listeners were bound rolls them back.

The banner prints the identity, mode, admission mode, bound endpoints, API
address, forwarding, E2E mode, conflict policy, every export rule and the
file rule counts. A missing export or file rule set prints a warning, because
such an instance refuses every mapping and every transfer.

`SIGINT` or `SIGTERM` starts a graceful shutdown: the API answers `503`
(except `/v1/healthz`), local mappings are withdrawn and their listeners
closed, `GOAWAY` is sent to every neighbour, in flight streams are drained for
`--drain-timeout` (default 30s, `0` cuts immediately) and the process exits
with code 0.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | clean exit, including a graceful shutdown |
| 1 | runtime error (for example an API call failed) |
| 2 | configuration or validation error; every problem is listed |
| 3 | a tunnel listener or the API could not bind |

## Monitoring

```bash
tun status --api http://127.0.0.1:7801
tun peers  --api http://127.0.0.1:7801
tun links  --api http://127.0.0.1:7801
curl -sS http://127.0.0.1:7801/v1/metrics
```

What healthy looks like:

- `view.members` equals the expected instance count on every node;
- `view.digest` is identical across instances (same topology);
- `view.syncing` is false and `view.stale` is false;
- every peer you expect is `online` with a hop count that matches the
  topology;
- each link reports `established` with a plausible `rtt_micros`;
- `isolated` is false.

Counters worth alerting on:

| Counter | Rises when |
|---|---|
| `tun_auth_failures_total` | a handshake was rejected |
| `tun_api_unauthorized_total` | an API request had a missing or wrong token |
| `tun_ctl_rejected_total{reason}` | a control record was dropped (stale, untrusted, invalid, rate limited, unknown kind) |
| `tun_export_denied_total{source,port}` | the target refused a mapping request |
| `tun_mapping_conns_total{result}` | mapping connections ended, by outcome |
| `tun_stream_errors_total{code}` | stream level failures, for example `open_sig_invalid` |
| `tun_file_transfer_failures_total{code}` | file transfers that failed |
| `tun_ctl_digest_mismatch_total` | a mapping digest did not match and a repair was requested |
| `tun_isolated_claim_mismatch_total` | a peer claimed an isolation state that its records contradict |
| `tun_name_conflicts_total` | a name conflict was adjudicated |
| `tun_file_discard_ignored_total` | a discard message matched nothing (idempotent) |

Audit events in the log: `mapping created`, `mapping deleted` (with drained
and forced counts), `target denied` (source, host, port, stage), `name
conflict`, `file_transfer_paused`, `file_transfer_cancelled` (with
`temp_files_removed`, `record_removed`, `discard_pending`), `relay downstream
open failed`, `relay bridge failed`, and API authorisation failures.

## Capacity and limits

| Limit | Flag | Default |
|---|---|---|
| members | `--max-members` | 256 |
| source route hops | `--max-hops` | 16 |
| mappings per instance | `--max-mappings` | 128 |
| connections per mapping | `--max-conns-per-mapping` | 1024 |
| connections per instance | `--max-connections` | 16384 |
| TCP sessions per link | `--pool-size` | 4 |
| served streams per link | fixed | 8192 |
| concurrent file transfers | `--max-transfers` | 4 |
| file size | `--file-max-size` | 10 GiB |
| API concurrency | fixed | 32 |
| API rate | fixed | 100/s, burst 200 |
| records buffered per link while synchronising | fixed | 4096 |
| mapping records per member | fixed | 1024 |

Above a limit the instance refuses and counts rather than growing without
bound. The stream cap is per link and covers every session of a pooled link;
a refused stream answers `too_many_streams`. The two fixed caps on control records are counted under
`tun_ctl_rejected_total{reason="pending_limit"}` and
`tun_ctl_rejected_total{reason="map_limit"}`; a dropped record is repaired by
the sequence and digest checks once the link is established. Beyond roughly a thousand members the control plane design should be
re-evaluated; the default assumes a few hundred.

## Troubleshooting

**No peers at all**

- Check the banner: mode, bound endpoints and the API address.
- `listen` side: is the port reachable (`ss -lntp`, firewall, security
  group)? Does the address in `--listen` include the routable interface?
- `connect` side: does `--connect` use the right scheme and port? The dial is
  retried with backoff, so `tun links` may be empty for up to a minute.
- Trust: is the peer's `node_id` in both trust lists, and does each side's
  entry bind the same name to the same key? A mismatch shows up as
  `tun_auth_failures_total` on the listener.

**A peer is missing although the link is up**

- Compare `view.digest` between the two instances. Different digests mean the
  topologies differ: look for a third instance that is not relaying
  (`--forward=false`) or a stale record.
- Check `view.syncing` and `view.stale`.
- If the instance was restarted, its `epoch` changed; records are replaced
  immediately, so a short convergence delay is normal.

**Authentication failures**

- Key file mode: `chmod 600`.
- Trust list validation errors are reported at startup, so a running instance
  had a valid list; the mismatch is on the other side.
- Network key: both sides must use the same key; a rotated key requires a
  restart everywhere.
- Name pinning: an unpinned name can be claimed by another key holder; check
  `<state-dir>/pins.json`.

**Name conflict**

`GET /v1/status` shows `name_conflict` with both node ids. The loser is the
instance that reports it. Rename one of them (a rename is a new identity:
key file, trust list entries, restart) or remove the duplicate.

**Mapping fails**

| Symptom | Check |
|---|---|
| `validate_failed` / `port_not_exported` | the target's `--export` rules and the source name in `--export-from`; restart the target after changing them |
| `target_policy_denied` | metadata or non unicast address; see the deny list in [exports and mappings](exports-and-mappings.md) |
| `target_connect_failed` | is the service listening on the target host, on the exported address |
| `local_port_in_use` / `local_port_unavailable` | another mapping, the API port, a tunnel listener, or another process |
| `403 bind_not_allowed` | `--allow-public-bind` is required for a non loopback bind |
| `503 directory_unavailable` | the view is still synchronising; retry shortly |
| connections reset, `target_unavailable` | the target left the mesh; the mapping recovers by itself |

**File transfer fails**

| Symptom | Check |
|---|---|
| `file_local_not_allowed` | `--file-local-root` covers the path with the right mode |
| `file_not_exported` | the target's `--file-export` and `--file-export-from` |
| `file_exists` | the destination already exists; nothing is overwritten |
| `file_resume_invalid` | the part file belongs to a different transfer; retry without `--resume` |
| `file_no_space` | free space on the receiving side |
| `file_checksum_mismatch` | transport corruption or a modified source; the transfer is not retried |
| `e2e_unsupported` | `--e2e=required` on either end, and the other end did not use E2E |
| transfers stuck in `paused` | the link dropped; resume with `--resume`, or cancel to free the disk |

**Performance**

- TCP over TCP degrades on lossy links; try `udp://` for the affected hop.
- Raise `--pool-size` if one link carries many streams.
- A relay is a TLS endpoint: its CPU and its link bandwidth bound the path.
  Use `--e2e=required` if the relay must not read the payload.
- Large transfers: set `rate_limit` so a transfer does not starve interactive
  mappings.

**Clock skew**

Records outside ±300s are dropped with a warning and counted under
`tun_ctl_rejected_total{reason="stale"}`. If peers never converge and digests
differ, check NTP first.

## Upgrades and restarts

- Mappings and transfer history are not persisted; recreate mappings after a
  restart (script the create call, it is idempotent).
- Configuration is read once: plan trust list, export and file rule changes as
  restarts.
- A restart of the same identity keeps `node_id` and the E2E key, so peers
  recognise it and replace its records immediately.
- Keep the binary and the configuration in version control, and roll back by
  restarting the previous binary: the wire protocol version is fixed per
  release, and mixed versions negotiate through the HELLO handshake.

## Known limitations

- No NAT traversal, no inner UDP mapping, no SOCKS5, no TUN device, no online
  key rotation and no runtime reload of trust lists or rules.
- File rules are checked against the resolved path, so a symlink cannot escape
  a prefix. An attacker who can replace a parent directory between the check
  and the write can still redirect it: keep exported and local directories
  writable only by the operator.
- Linux is the validated platform; Windows and macOS builds are cross compiled
  but their platform specific behaviour has not been exercised on real
  machines.
- The API has no event stream; poll `status`, `peers` and `links`.
- Destructive cancel cannot guarantee the peer had not already landed the
  file.

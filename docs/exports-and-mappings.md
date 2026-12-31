# Exports and mappings

A **mapping** opens a local TCP port on one instance and forwards every
accepted connection through the mesh to a service behind another instance. The
receiving instance decides whether to serve it, using its **export rules**.

With `--p2p` enabled (the default), mapping validation and mapping connections
between non-adjacent members first try a point to point tunnel (LAN candidates
then UDP hole punching). Once a point to point link is established, stream bytes
go directly between the two instances rather than through an intermediate
relay, and fall back to normal source routing if P2P cannot be established or
the direct link drops.

## Export rules

An export rule is an address prefix, a port or port range, and optionally a
list of source instance names that may use it.

```bash
--export 127.0.0.1:5432                        # one address, one port
--export 10.20.30.0/24:8000-8100               # a network, a port range
--export 127.0.0.1:5432 --export-from client-a,client-b
--export '127.0.0.1:5432@client-a+client-b'    # the same, inline
--export '[::1]:8080'                          # IPv6 (brackets recommended)
--export-all                                   # every loopback port: dangerous
```

- **Zero trust**: an instance without export rules refuses every mapping
  request. The startup banner prints a warning when there are none.
- **No API**: rules come only from flags, environment variables or the config
  file. Changing them requires a restart. This is deliberate: opening local
  services is an operator decision, not something the control API may do.
- **`--export-all`** exports `127.0.0.0/8` and `::1` on every port. It cannot
  be combined with `--export` or `--export-from`.

### Source lists

`--export-from` accepts a comma separated list. The names are collected in
order and then attached to the rules:

| Rules | Names | Result |
|---|---|---|
| 1 | any number | every name applies to that rule |
| N | N | paired positionally: the *i*-th name restricts the *i*-th rule |
| N | other | startup error; repeat `--export-from` once per rule, or use the inline `@name-a+name-b` form |

So both of these are equivalent:

```bash
--export 127.0.0.1:5432 --export-from client-a,client-b
--export '127.0.0.1:5432@client-a+client-b'
```

Environment and config file forms:

```bash
TUN_EXPORT="127.0.0.1:5432,10.20.30.0/24:8000-8100" TUN_EXPORT_FROM="client-a,client-b"
```

```jsonc
{
  "export": ["127.0.0.1:5432", "10.20.30.0/24:8000-8100"],
  "export_from": ["client-a", "client-b"]
}
```

A rule with sources is matched against the **source instance of the OPEN**,
which is proven by the OPEN source signature; a relay cannot forge it.

### What the target checks, in order

1. The OPEN source signature, and that the signer is `path[0]`. Failure ends
   the request with `open_sig_invalid` before anything else happens.
2. The target name in the OPEN must be this instance.
3. `target_host` syntax (IP literal or DNS name).
4. Resolution: IP literals are used directly, names are resolved **once**.
5. Unicast filter: unspecified addresses, multicast, IPv4 broadcast,
   `0.0.0.0/8` and IPv6 link-local addresses without a zone are refused.
6. Built-in deny: cloud metadata addresses
   (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) are refused unless
   `--allow-metadata-address` is set.
7. Export rules: address inside the prefix, port inside the range, source
   allowed.
8. Only the addresses that survived are dialled, as IP literals, so the
   authorisation decision and the dial target can never diverge. Dialling uses
   Happy Eyeballs with a `--target-dial-timeout` (default 10s) budget.

Result codes you will see on the wire and in `validate_failed` details:

| Code | Meaning |
|---|---|
| `port_not_exported` | no rule covers the address, port or source |
| `target_policy_denied` | unicast filter or metadata deny (`details` carries the stage) |
| `target_dns_failed` | the name did not resolve, or returned no usable address |
| `target_addr_invalid` | malformed host or port zero |
| `target_connect_failed` | nothing is listening, or every candidate failed |

### Updating the exported port list

Because rules are startup configuration, an update is an edit plus a restart:

1. Edit the flags, the environment or the config file.
2. Restart the target instance.
3. Read the banner: it prints every rule, or a warning when there are none.
4. Prove the change: `tun map create …` runs a validation probe against the
   target and fails with `validate_failed` plus the target's code if the port
   is no longer exported.

What a restart does to existing mappings:

- mappings on **other** instances stay in place, but connections to a port
  that is no longer exported fail fast with `port_not_exported`;
- mappings **on the restarted instance** disappear (they are not persisted);
- in flight streams are drained for `--drain-timeout` before the process
  exits, so plan a maintenance window for busy instances.

Removing a rule is a revocation: after the restart the target refuses new
OPENs for that address and port. Removing a source name from a rule revokes
only that source.

## Creating a mapping

```bash
curl -sS -X POST http://127.0.0.1:7801/v1/mappings \
  -H 'Content-Type: application/json' \
  -d '{"target":"db-host","local_port":15432,"target_port":5432}'
```

```jsonc
{
  "target": "db-host",       // required, instance name
  "local_port": 15432,       // required, 1..65535
  "target_port": 5432,       // required, 1..65535
  "bind_addr": "127.0.0.1",  // optional, IP literal, default 127.0.0.1
  "target_host": "127.0.0.1",// optional, IP literal or DNS name, default 127.0.0.1
  "validate": true           // optional, default true
}
```

`201 {"created": true, "mapping": {…}}` on success, `200 {"created": false, …}`
for an identical repeat.

Checks, in order (the first failure wins and nothing is left behind):

| Check | Failure |
|---|---|
| target name syntax | `400 invalid_name` |
| `bind_addr`, `target_host` syntax | `400 invalid_host` |
| port range | `400 invalid_port` |
| mapping to your own local port | `409 self_loop` |
| identical mapping already exists | `200`, `created: false` |
| same local port, different target | `409 local_port_in_use` |
| wildcard and specific bind overlap | `409 local_port_in_use` |
| local port used by the API or a tunnel listener | `409 local_port_in_use` |
| mapping count limit | `409 mapping_limit` |
| target unknown | `404 target_not_found` |
| target offline or in conflict | `409 target_offline` |
| network view still synchronising | `503 directory_unavailable` |
| no route, or more than `--max-hops` | `409 target_unreachable` / `too_many_hops` |
| non loopback bind without `--allow-public-bind` | `403 bind_not_allowed` |
| port already taken by another process | `409 local_port_unavailable` |
| privileged port without permission | `403 local_bind_permission_denied` |
| any other bind failure | `409 local_bind_failed` |
| validation probe refused | `409 validate_failed` with `details.target_code` |
| deleted while it was still being created | `409 mapping_deleted` |

With `validate: false` the mapping is created immediately and problems appear
at connection time: the connection is reset and `stats.last_error` records
why. Use it when the target service starts later.

## Lifecycle and states

| State | Meaning |
|---|---|
| `ready` | listener healthy, target reachable |
| `target_unavailable` | listener healthy, target missing or unroutable; new connections are reset immediately |
| `listener_error` | `accept` keeps failing; retried with backoff, existing connections unaffected |
| `failed` | the listener died unexpectedly; the entry stays for inspection and must be deleted |
| `draining` | deletion requested, no new connections, existing ones finishing |

Target reachability is re-evaluated every five seconds; a mapping recovers
automatically when the target comes back. Statistics (`active_connections`,
`total_connections`, `rejected_connections`, `bytes_from_local`,
`bytes_to_local`, `last_error`) are available on the owner; the network wide
listing shows other instances' mappings without statistics.

## Deleting a mapping

```bash
curl -sS -X DELETE http://127.0.0.1:7801/v1/mappings/m_0123456789abcdef0123456789abcdef
```

```json
{ "deleted": true, "state": "draining", "drained": 3, "forced": 0 }
```

- The listener closes immediately, so the local port is released right away.
- Existing connections keep running until they finish or `--drain-timeout`
  (default 30s) expires; `--drain-timeout=0` cuts them immediately and reports
  them as `forced`.
- A `map_del` record is flooded, so other instances stop listing the mapping.
- Unknown id: `404 mapping_not_found`. Malformed id: `400 invalid_request`.
- Deleting twice: the second call reports `deleted: false` while draining, or
  `404` once the mapping is gone.

## Limits

| Limit | Flag | Default |
|---|---|---|
| mappings per instance | `--max-mappings` | 128 |
| concurrent connections per mapping | `--max-conns-per-mapping` | 1024 |
| concurrent connections per instance | `--max-connections` | 16384 |
| target dial budget (including DNS) | `--target-dial-timeout` | 10s |
| drain time on delete and shutdown | `--drain-timeout` | 30s |

Connections above a limit are reset immediately and counted in
`rejected_connections`; nothing is queued.

## Common problems

| Symptom | Cause | Fix |
|---|---|---|
| `validate_failed` with `port_not_exported` | target has no matching rule | add `--export` on the target and restart it |
| `validate_failed` with `target_policy_denied` | metadata or non unicast address | use a normal address, or `--allow-metadata-address` for metadata |
| `409 local_port_in_use` | another mapping, the API or a tunnel listener uses the port | pick another local port |
| `404 target_not_found` | the target has not joined the mesh | check `tun peers` on both sides, trust lists and firewall |
| connections reset, `target_unavailable` | the target left or lost its route | the mapping recovers by itself once it returns |
| mapping works, then stops after a restart | mappings are not persisted | recreate it, or script the create call |

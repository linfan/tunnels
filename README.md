# tun

`tun` is a cross platform command line tool that builds a self organising,
encrypted tunnel mesh between instances. A single process can listen, dial out
or relay; instances authenticate each other with keys, flood signed link state
records and route streams along source routes. Every instance exposes an HTTP
API for port mappings, directory queries and file transfers.

```
  app ──TCP──> [instance A] ══tunnel (TCP or UDP/QUIC)══> [instance B] ──TCP──> target_host:target_port
  127.0.0.1:5432     │                                        │
                HTTP API :7801                          HTTP API :7802

  multi hop, no single point:
  [A] ══> [R1] ══> [B]        the path is written into the OPEN frame
    └────> [R2] ────┘         links can fail over without operator action
```

## Highlights

- **Two carriers**: TCP (TLS 1.3 plus a frame multiplexer with credit based
  flow control and a session pool) and UDP (QUIC with built in TLS 1.3).
- **Link state mesh**: signed LSAs, epoch based record rollover, `maps_digest`
  anti entropy, BFS source routing with deterministic tie breaking.
- **Admission**: `trust-list` (default, pinned public keys) or `network-key`
  (shared key derives a CA), plus optional name pinning.
- **Port mappings**: `POST /v1/mappings` opens a local port and bridges every
  connection into the mesh; the target instance authorises with export rules.
- **Point to point direct tunnels and NAT traversal** (`--p2p`, default on):
  on demand point to point QUIC links between members (LAN host candidates
  first, then UDP hole punching coordinated through mesh neighbours with a
  built in STUN-like reflector on every instance — no external STUN service
  needed), falling back automatically to mesh source-route relays. Direct
  links never enter the LSA neighbour graph and can work in `connect` mode.
- **File transfer**: `POST /v1/files/push` and `/v1/files/pull` with chunk and
  whole file SHA-256 verification, resume, rate limiting, pause and destructive
  cancel.
- **Optional end to end encryption** (`--e2e=off|preferred|required`) for both
  port mappings and file transfers: the endpoint information (or the `FileReq`)
  travels inside a sealed meta box and every stream byte is wrapped in an E2E
  record, so a relay only ever forwards ciphertext.
- **Security by default**: TLS 1.3 only, mutual authentication, no session
  resumption, zero trust exports and file rules, loopback only API.

## Quick start

```bash
# 1. identities
tun keygen --name db-host --key-file db-host.key.json
tun keygen --name client-a --key-file client-a.key.json

# 2. a trust list on each side (node_id and public key come from `tun id`)
cat > db-host.trust.json <<'EOF'
{ "version": 1, "peers": [
  { "name": "db-host",  "public_key": "<base64>", "node_id": "<32 hex>" },
  { "name": "client-a", "public_key": "<base64>", "node_id": "<32 hex>" }
] }
EOF

# 3. the target instance exports one local service and one file prefix
tun listen --name db-host --key-file db-host.key.json --trust-file db-host.trust.json \
  --listen tcp://0.0.0.0:7000 --api-port 7801 \
  --export 127.0.0.1:5432 --file-export /srv/backup:rw

# 4. the client dials it and creates a mapping through the API
tun connect --name client-a --key-file client-a.key.json --trust-file client-a.trust.json \
  --connect tcp://db-host:7000 --api-port 7802 --file-local-root /srv/data:rw

tun map create --api http://127.0.0.1:7802 --target db-host --local-port 15432 --target-port 5432
psql -h 127.0.0.1 -p 15432        # reaches db-host:5432 through the tunnel

tun files push --api http://127.0.0.1:7802 --target db-host \
  --local-path /srv/data/dump.sql --target-path /srv/backup/dump.sql
```

`relay` mode combines `--listen` and `--connect`; a relay forwards streams for
other instances unless `--forward=false`.

## Configuration

Every startup parameter exists as a flag, as a `TUN_*` environment variable and
as a key in an optional JSONC file (`--config`). Precedence is
**flag > environment > config file > default**. Unknown options are rejected,
and a secret (`--api-token`, `--network-key`) can only come from the
environment or a file, never from the command line.

```bash
TUN_API_PORT=7801 TUN_EXPORT="127.0.0.1:5432,10.0.0.0/24:8000-8100" tun listen ...
```

`internal/config` holds the full parameter table; `tun --help` prints every
option with its environment variable and default (and `tun <command> --help`
prints the options for one command), and the table is enforced by a test that
fails if an option lacks its environment variable.

## Point to point direct connections and NAT traversal

With `--p2p=true` (default, env `TUN_P2P`) every instance binds one shared UDP
socket (`--p2p-port` / `TUN_P2P_PORT`, default `0` = ephemeral) that carries QUIC
point to point tunnels, STUN-like reflexive address discovery and small hole
punching datagrams. `tun help` lists the exact flags and environment variables.

When a node A opens a stream towards a non-adjacent member B (mapping validation,
mapping connections or file transfers), `Mesh.Route` first tries to establish a
shortest path before falling back to the overlay source route:

1. **Same LAN / host candidates**: concurrent QUIC dials to B's local interface
   candidate addresses (`host` phase, ~800 ms window).
2. **NAT hole punching**: A discovers its own public reflexive address (`srflx`)
   from P2P-capable neighbours via built in RFC 5389 XOR-MAPPED-ADDRESS responses,
   exchanges signed `host`/`srflx` candidates with B in a routed `KindPunch`
   (`0x0D`) message relayed hop by hop along the mesh path via C, warms the UDP
   NAT mappings with fixed-size punch datagrams and dials B's candidates with
   QUIC over the shared socket.
3. **Overlay relay fallback**: if hole punching fails (for example symmetric NAT
   or a peer with `--p2p=false`), A keeps using its normal LSA source route
   (`A -> C -> B`). Failures arm a 60 s per peer cooldown so subsequent
   connections do not pay the punch timeout again.

Security and topology properties:

- Direct links use the same mutual TLS 1.3, identity `NodeID` binding,
  trust-list/network-key admission, name pinning, LSA synchronisation and name
  conflict adjudication as ordinary links. `--e2e` and target export rules work
  identically on direct links.
- Direct links are **not** LSA neighbours: `LSA.neighbors`, `hop` and other
  nodes' routes are unchanged and P2P churn never triggers LSA floods. Use
  `direct: true` on `GET /v1/peers` and `GET /v1/links` to see when traffic uses a
  point to point link.
- If a direct link breaks, new connections immediately revert to the overlay
  route (already open streams on a severed transport fail, matching link loss).
- Hole punching works best on endpoint-independent (cone) NATs that preserve UDP
  source ports; symmetric NAT or per-destination randomised port mappings
  typically fall back to mesh relays (intentional).
- Pass `--p2p=false` (or `TUN_P2P=false`) to disable P2P completely. Star
  topologies that intentionally pin all traffic through a gateway should set
  `--p2p=false` on leaves, or disable it on specific nodes.

## HTTP API

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/healthz` | liveness |
| GET | `/v1/status` | identity, view digest, links, counters, name conflict |
| GET | `/v1/peers` | network members with hop, via and state |
| GET | `/v1/links` | established links with carrier, RTT and counters |
| GET | `/v1/mappings?scope=local\|network` | mappings |
| POST | `/v1/mappings` | create a mapping (idempotent) |
| GET/DELETE | `/v1/mappings/{id}` | inspect or delete (drains, releases the port) |
| POST | `/v1/files/push`, `/v1/files/pull` | transfer a file (`?wait=false` for 202); `e2e` in the response reports whether it was end to end encrypted |
| GET | `/v1/files/transfers` | transfer registry |
| GET | `/v1/files/transfers/{id}` | transfer detail |
| POST | `/v1/files/transfers/{id}/pause` | pause, keeping temporary files |
| DELETE | `/v1/files/transfers/{id}` | destructive cancel, deleting temporary files |
| GET | `/v1/metrics` | counters (loopback only) |

Requests are protected by a method whitelist, `Origin` rejection, `Host`
validation, an optional bearer token (mandatory off loopback, together with
TLS), a token bucket, a concurrency cap, a 64 KiB body cap and strict JSON
decoding. Errors use a stable envelope: `{"error":{"code":"…","message":"…"}}`.

## Security notes

- A relay terminates TLS and, with `--e2e=off` (the default), can see the
  payload it forwards, including file paths and file content. Use trusted
  relays, `--forward=false` or `--e2e=required`; with E2E the relay sees only
  stream metadata (target instance name, transfer id, sizes and timing).
- `network-key` mode means every key holder can mint identities; `trust-list`
  binds names to keys. `--pin-names=on` protects already seen names.
- Export rules and file rules are zero trust: without them an instance refuses
  every mapping and every file transfer.
- Control records carry a ±300s time window, so keep clocks in sync.
- Destructive cancel cannot be undone and does not guarantee the peer had not
  already landed the file; pause is the reversible stop.

## Build and test

```bash
make build          # dist/tun
make cross          # six platform binaries plus SHA256SUMS
make test           # unit and integration tests
make race           # everything under -race
make e2e            # the five node acceptance test (-tags e2e)
make fuzz           # every fuzz target (FUZZTIME=60s by default)
```

The acceptance test (`test/e2e`) builds five instances in one process tree —
`node-a -UDP-> node-c`, `node-b -TCP-> node-c`, `node-d -UDP-> node-c`,
`node-e -TCP-> node-d` — and drives the HTTP API to verify membership and hop
counts, port mappings for seven node pairs (direct, relayed and three hop,
mixed carriers) with byte exact round trips, network wide mapping visibility,
and file push plus pull for four node pairs with checksum verification.

On Linux with `unshare`, `ip` and `/dev/net/tun`, `make e2e` also runs isolated
network namespace scenarios with real `tun` CLI processes (star topology
disabled via in-process P2P config for the star acceptance, enabled for the P2P
tests) backed by userspace TUN NAT gateways (`internal/app/p2p_test.go` covers
in-process cases; `test/e2e/nat_p2p_test.go` and `test/e2e/lan_fallback_p2p_test.go`
cover the namespace cases):

- two different LANs behind cone NAT: A->B UDP hole punching succeeds via C
  coordination, 2 MiB of mapping traffic and a file push add zero bytes on C's
  link counters, and a P2P-disabled peer still relays through C;
- A and B on the same LAN behind a C star: direct LAN host-candidate connection
  (`method=host`, no hole punching) and zero bytes relayed by C;
- two different LANs behind symmetric NAT: hole punching fails with `--p2p=true`
  and traffic automatically degrades to relaying through C.

## Known limitations

- Linux is the validated platform. Windows and macOS are cross compiled but
  their platform specific behaviour (socket options, ACLs, firewalls) has not
  been exercised on real machines.
- No inner UDP mapping, no SOCKS5, no TUN device, no online key rotation and
  no runtime reload of trust lists or export rules. UDP hole punching works on
  cone NATs; symmetric NAT uses the existing relay paths (no external STUN/TURN).
- Mappings are not persisted: restarting an instance drops its mappings.
- Fault injection (`tc netem`) and long running soak tests are not automated in
  this repository; the race detector and the acceptance test are.

## Layout

```
cmd/tun            entry point
internal/app       composition root (identity, mesh, transport, proxy, mappings, files, api)
internal/api       HTTP API
internal/cli       subcommands and API client
internal/config    flags, environment and JSONC merging
internal/file      file transfer
internal/identity  keys, certificates, trust lists, pins, TLS profiles
internal/mapping   port mappings
internal/mesh      link state, routing, naming, synchronisation
internal/mux       TCP frame multiplexer
internal/obs       logging, counters, event bus
internal/proxy     endpoint, relay and target data plane
internal/target    target policy and dialling
internal/transport links, handshake, TCP and QUIC carriers
internal/wire      frame, envelope and OPEN codecs
test/e2e           five node acceptance test
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | runtime error |
| 2 | configuration or validation error (all problems are listed) |
| 3 | a listener or the API could not bind |

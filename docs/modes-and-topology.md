# Modes and topology

`tun` has three instance modes. The mode is chosen by the subcommand, and the
endpoint flags must agree with it; an inconsistent combination fails at
startup, and `--mode` (if given) must match the subcommand.

| Mode | Flags | Accepts inbound links | Dials out | Typical use |
|---|---|---|---|---|
| `listen` | `--listen` only | yes | no | a hub, a service host, anything with a stable address |
| `connect` | `--connect` only | no | yes | a leaf behind NAT or a firewall, a workstation |
| `relay` | both | yes | yes | a transit node that also serves its own services |

`--forward` (default `true`) is orthogonal to the mode: it decides whether the
instance relays streams for *other* instances.

## What each mode can do

| Capability | listen | connect | relay |
|---|---|---|---|
| Be a mapping **source** (open a local port) | yes | yes | yes |
| Be a mapping **target** (serve an exported service) | yes | yes | yes |
| Be a **relay hop** for others | if `--forward` and it has at least two neighbours | if `--forward` and it has at least two neighbours | yes |
| Be reached by a new instance | yes | no | yes |

A `connect` instance with a single neighbour is never chosen as an
intermediate hop by the routing algorithm, because a path through it would
have to enter and leave through the same link. Give it a second `--connect`
if you want it to transit traffic.

## Topology patterns

**Hub and spokes.** One `listen` hub, many `connect` leaves. Simple, but the
hub is a single point of failure for paths that traverse it.

**Mesh with redundancy.** Give every leaf two `--connect` endpoints, for
example to two different hubs:

```bash
tun connect --name leaf-a --key-file leaf-a.key.json --trust-file trust.json \
  --connect tcp://hub-1:7000 --connect udp://hub-2:7000 --api-port 7802
```

Each endpoint gets its own supervisor, so a dead hub is retried
independently. Existing streams do not migrate when a route changes; the
application reconnects and the new connection uses the new path.

**Relayed transit.** A `relay` in the middle lets two `connect` leaves reach
each other even though neither can be dialled:

```
leaf-a ──connect──> relay ──<──connect── leaf-b
```

**Mixed carriers.** Any link can be TCP or UDP independently; a path may
traverse several carriers. The acceptance test exercises exactly that:
`node-a -UDP-> node-c`, `node-b -TCP-> node-c`, `node-d -UDP-> node-c`,
`node-e -TCP-> node-d`, with mappings between every interesting pair.

## Choosing a carrier

| | `tcp://` | `udp://` |
|---|---|---|
| Transport | TLS 1.3 over TCP plus the `tun/1` frame multiplexer | QUIC (TLS 1.3 built in) |
| Sessions per link | `--pool-size` (default 4), streams spread over them | 1 connection |
| Flow control | per stream and per link credit windows, control frames prioritised | QUIC native |
| Middleboxes | works wherever TCP works | may be blocked or throttled by UDP unfriendly networks |
| Address changes | a link breaks when the address changes | QUIC connection migration survives NAT rebinding |
| Head of line | TCP over TCP can suffer on lossy links | QUIC avoids it per stream |

Practical guidance: use `tcp://` by default, especially across the internet
and through proxies; use `udp://` inside networks you control, on lossy or
high latency paths, or for mobile peers whose addresses change.

Both carriers require mutual authentication and TLS 1.3; neither uses 0-RTT,
and TCP links disable session resumption entirely.

## Isolation, membership and routing

- An instance with no established link is **isolated**: its link state record
  lists no neighbours and nobody can route to it. It can still create
  mappings towards reachable targets.
- After a link is established, both sides exchange their full link state
  database, adjudicate name conflicts and only then mark the link usable.
  Mapping and file traffic therefore never flows over a half initialised link.
- Routing is breadth first over the link state graph: hop count first, then
  accumulated RTT, then the lexicographic order of node ids, so every
  instance computes the same path. Paths are limited to `--max-hops`
  (default 16).
- A link that stops answering keepalives (three missed, 45s by default) is
  torn down, the neighbour is removed and a new link state record is flooded.

## Names and conflicts

Names are case sensitive and must match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`. Two different identities may not hold the
same name.

| Situation | `--name-conflict-policy=incumbent-wins` (default) | `tie-break` |
|---|---|---|
| A newcomer claims a name that an online member holds | the newcomer is rejected; the online member is untouched | decided by node id |
| Two already connected networks both contain that name (partition heal) | decided by node id | decided by node id |
| Two isolated instances with the same name connect | decided by node id | decided by node id |

"Decided by node id" means the lexicographically smaller `node_id` keeps the
name. The loser enters a **conflict** state: it logs an error, its mappings
are withdrawn, and `GET /v1/status` exposes `name_conflict` with both node
ids. It keeps retrying with backoff and recovers automatically if the winner
disappears. There is no automatic rename.

A restart of the *same* identity is not a conflict: the `node_id` is
unchanged, only the `epoch` differs, and the old records are replaced
immediately instead of waiting for them to expire.

## When to use which knobs

| Goal | Knob |
|---|---|
| keep a leaf from transiting traffic | `--forward=false` |
| reduce control plane traffic | raise `--lsa-refresh` and `--lsa-ttl` (keep ttl at least 3x refresh) |
| keep the mapping table private | `--map-propagation=owner-only` |
| avoid surprise evictions | keep the default `incumbent-wins` |
| tolerate a hostile relay | `--e2e=required` on both ends |
| survive an unreliable path | add a second `--connect` to a different hub |

## Point to point direct links (`--p2p`)

When `--p2p` is enabled (default `true`), a `connect` leaf with no `--listen`
tunnel endpoint can still receive point to point tunnels on the shared P2P UDP
socket. Those links are authenticated and admitted like any other link but are
kept out of the LSA `neighbors` table: the overlay topology remains the hub and
spoke graph operators configured, while a member with a direct link to another
member routes its own new streams to it directly (`[A, B]`).

Priority order for member to member streams (mappings and file transfers):

1. Existing direct LSA neighbour link (one overlay hop).
2. On demand point to point link via host (LAN) candidates.
3. UDP hole punched point to point tunnel coordinated via a public mesh peer.
4. Existing BFS source route through relays (for example `A -> C -> B`).

A point to point link never changes `Member.hop` (that field always reports the
overlay BFS distance); `Member.direct` and `LinkInfo.direct` report whether a
direct tunnel is currently in use. Relays do not see point to point stream
traffic at all, which also means `RelayTap` diagnostics and relay byte counters
only observe streams that actually traverse the relay.

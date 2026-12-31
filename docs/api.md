# HTTP API

Every instance exposes the same `/v1` API. It is the only way to create and
delete mappings, to transfer files and to inspect the mesh.

## Exposure and authentication

```bash
# loopback only, no token (default)
tun listen … --api-addr 127.0.0.1 --api-port 7801

# loopback, token required
TUN_API_TOKEN=$(cat /etc/tun/api.token) tun listen … --api-require-token

# remote: token and TLS are both mandatory
tun listen … --api-addr 10.0.0.5 --api-port 7801 \
  --api-tls-cert /etc/tun/api.crt --api-tls-key /etc/tun/api.key \
  --api-token-file /etc/tun/api.token
```

- `--api-port` is required; `--api-addr` must be an IP literal.
- A non loopback API **refuses to start** without both a token and a TLS
  certificate. There is no plaintext fallback and no
  `--api-allow-plaintext` option (passing it is an unknown option error).
- The token comes from `--api-token-file` or `TUN_API_TOKEN`; there is no
  `--api-token` flag. It is compared in constant time.
- The API port and the tunnel listener ports are reserved: a mapping cannot
  bind them.

## Request defences

| Defence | Behaviour |
|---|---|
| methods | only `GET`, `POST`, `DELETE`; anything else is `405`, `OPTIONS` included, and no CORS headers are ever sent. The read only endpoints (`healthz`, `status`, `peers`, `links`, `metrics`, the transfer listing) answer `405` for anything but `GET` |
| `Origin` | any request carrying an `Origin` header is `403` |
| `Host` | must match the bind address and the API port; `127.0.0.1`, `localhost` and `[::1]` are accepted on a loopback bind. A foreign host is `403` (DNS rebinding protection) |
| `Content-Type` | a `POST` with a body must send exactly `application/json` (parameters such as `charset` are fine, `application/jsonp` is not), otherwise `415` |
| body size | at most 64 KiB, otherwise `413` |
| header size | at most 16 KiB |
| JSON | unknown fields, trailing data and type errors are `400`; ports must be JSON integers (floats and numeric strings are rejected) |
| rate limit | 100 requests per second, burst 200; over the limit is `429` with `Retry-After: 1` |
| concurrency | 32 in flight; beyond that `503 unavailable` |
| shutdown | while shutting down every endpoint except `/v1/healthz` answers `503 unavailable` |
| errors | a stable envelope that never contains stack traces, key material, tokens or internal paths |

Error envelope:

```json
{ "error": { "code": "port_not_exported", "message": "the target refused the mapping",
             "details": { "target_code": "port_not_exported" } } }
```

## Endpoints

### `GET /v1/healthz`

```json
{ "status": "ok", "name": "db-host" }
```

Answered even while the instance is shutting down. It is still subject to the
shared defences, including the token check, so a probe must send the token
when one is configured.

### `GET /v1/status`

```json
{
  "name": "db-host",
  "node_id": "3f2a…",
  "fingerprint": "3f2a…",
  "epoch": "…",
  "mode": "listen",
  "admission": "trust-list",
  "version": "1.0.0",
  "uptime_s": 3612,
  "isolated": false,
  "view": { "members": 5, "digest": "sha256:…", "syncing": false, "stale": false,
            "lsdb_seqs": { "3f2a…": 42 } },
  "links": [ { "peer": "client-a", "carrier": "tcp", "state": "established",
               "rtt_micros": 812, "bytes_in": 12345, "bytes_out": 6789,
               "streams": 2, "sessions": 4, "direct": false } ],
  "mappings": 3,
  "transfers": 1
}
```

`view.digest` is `SHA-256` over the sorted `(node_id, seq)` list: two
instances with the same digest hold the same topology. `view.stale` means a
mapping view is still incomplete; creating a mapping towards a remote target
then answers `503 directory_unavailable`, while existing mappings keep
working. `name_conflict` appears when this instance lost a name adjudication.

### `GET /v1/peers`

Every member with `name`, `node_id`, `fingerprint`, `epoch`, `endpoints`,
`forward`, `hop`, `via`, `state` (`online`, `unreachable`, `conflict`), `rtt_ms`,
`maps_digest`, `seq` and `direct`. `hop` and `via` describe the LSA overlay
route; `direct` is `true` when an established point to point link to that member
is preferred for new streams.

### `GET /v1/links`

The established links of this instance: peer, carrier, remote address, state,
RTT, byte counters, open streams, pooled sessions and `direct` (`true` for a
point to point P2P link that is not part of the LSA neighbour graph).

### Mappings

| Method | Path | Notes |
|---|---|---|
| `GET` | `/v1/mappings?scope=local\|network&target=&state=` | `scope` defaults to `local`; an unknown `state` is `400` |
| `POST` | `/v1/mappings` | `201` created, `200` idempotent repeat |
| `GET` | `/v1/mappings/{id}` | id must match `^m_[0-9a-f]{32}$` |
| `DELETE` | `/v1/mappings/{id}` | drains, releases the port |

See [exports and mappings](exports-and-mappings.md) for the request body, the
validation order and every error code.

### Files

| Method | Path | Notes |
|---|---|---|
| `POST` | `/v1/files/push` | `?wait=false` returns `202` |
| `POST` | `/v1/files/pull` | same body |
| `GET` | `/v1/files/transfers?state=&direction=` | newest first; an unknown `state` or `direction` is `400` |
| `GET` | `/v1/files/transfers/{id}` | id must match `^t_[0-9a-f]{32}$` |
| `POST` | `/v1/files/transfers/{id}/pause` | `{paused, state, part_retained}` |
| `DELETE` | `/v1/files/transfers/{id}` | `{cancelled, state, temp_files_removed, record_removed, discard_pending}` |

See [file transfer](file-transfer.md) for the semantics of resume, pause and
cancel.

### `GET /v1/metrics`

Counter snapshot as JSON, for example
`tun_auth_failures_total`, `tun_ctl_rejected_total{reason}`,
`tun_export_denied_total{source,port}`, `tun_mapping_conns_total{result}`,
`tun_stream_errors_total{code}`, `tun_file_transfer_failures_total{code}`,
`tun_ctl_digest_mismatch_total`, `tun_isolated_claim_mismatch_total`,
`tun_name_conflicts_total`, `tun_file_discard_ignored_total`,
`tun_api_unauthorized_total`. Only served on a loopback bind; otherwise `403`.

## Examples

```bash
API=http://127.0.0.1:7801
AUTH=(-H "Authorization: Bearer $TUN_API_TOKEN")

# create, inspect, delete a mapping
curl -sS -X POST "$API/v1/mappings" "${AUTH[@]}" -H 'Content-Type: application/json' \
  -d '{"target":"db-host","local_port":15432,"target_port":5432}'
curl -sS "$API/v1/mappings?scope=network" "${AUTH[@]}"
curl -sS -X DELETE "$API/v1/mappings/m_0123456789abcdef0123456789abcdef" "${AUTH[@]}"

# start a transfer in the background and follow it
curl -sS -X POST "$API/v1/files/push?wait=false" "${AUTH[@]}" -H 'Content-Type: application/json' \
  -d '{"target":"db-host","target_path":"/srv/backup/dump.sql","local_path":"/srv/data/dump.sql"}'
curl -sS "$API/v1/files/transfers?state=running" "${AUTH[@]}"
curl -sS "$API/v1/files/transfers/t_0123456789abcdef0123456789abcdef" "${AUTH[@]}"
```

## Status codes

| Status | When |
|---|---|
| `200` | read, idempotent repeat, pause or cancel that changed nothing |
| `201` | mapping created |
| `202` | transfer accepted with `wait=false` |
| `400` | malformed request, invalid field, malformed id |
| `401` | missing or wrong token |
| `403` | `Origin`, foreign `Host`, unauthorised local path, unexported remote path, metrics off loopback |
| `404` | unknown mapping, transfer or endpoint |
| `405` | method not allowed |
| `409` | conflict: port in use, self loop, file exists, validation failed, unreachable target |
| `413` | body or file too large |
| `415` | wrong `Content-Type` |
| `429` | rate limited, or too many transfers |
| `500` | internal error (details are logged locally, never returned) |
| `503` | shutting down, concurrency cap, or the network view is unavailable |
| `507` | not enough free space for a transfer |

## Auditing

Every state change is logged with structured fields: mapping created and
deleted (with drained and forced counts), export denials (source, target,
port, stage), name conflicts (both fingerprints), file transfers started,
finished, failed, paused and cancelled (with `temp_files_removed`,
`record_removed`, `discard_pending`), and API authorisation failures. Payloads,
tokens and key material are never logged.

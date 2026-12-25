# Getting started

This page builds `tun`, creates two identities, connects them and proves that
a port mapping and a file transfer work.

## 1. Build

```bash
make build            # dist/tun for the current platform
make cross            # six platform binaries plus SHA256SUMS
go build ./cmd/tun    # or just build in place
```

The binary is static (`CGO_ENABLED=0`) and needs no runtime dependencies.

## 2. Create identities

Every instance owns one key file. `node_id` and `fingerprint` derive from the
public key and never change; only the per process `epoch` changes on restart.

```bash
tun keygen --name db-host  --key-file db-host.key.json
tun keygen --name client-a --key-file client-a.key.json
tun id --key-file db-host.key.json
```

```json
{
  "name": "db-host",
  "node_id": "3f2a…",
  "fingerprint": "3f2a…",
  "public_key": "…base64…",
  "e2e_pub": "…hex…"
}
```

The key file is written with mode `0600`. A key file that group or other can
read makes the instance refuse to start; `chmod 600` it, or pass
`--allow-insecure-key-perms` to downgrade the refusal to a warning.

## 3. Build a trust list

`trust-list` is the default admission mode: each instance decides exactly
which public keys it accepts, and which name each key may claim.

```json
{
  "version": 1,
  "peers": [
    { "name": "db-host",  "public_key": "<from tun id>", "node_id": "<from tun id>" },
    { "name": "client-a", "public_key": "<from tun id>", "node_id": "<from tun id>" }
  ]
}
```

Rules the loader enforces (all violations are reported together, exit code 2):

- `node_id` must equal the value derived from `public_key`;
- names and node ids must be unique;
- names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$` (case sensitive).

Put the same file on both sides, or a file that contains at least the peers
each side needs.

## 4. Start the target instance

The target publishes one local service and one file prefix. Without export
rules an instance refuses every mapping request, which is why the startup
banner prints a warning when there are none.

```bash
tun listen \
  --name db-host --key-file db-host.key.json --trust-file trust.json \
  --listen tcp://0.0.0.0:7000 \
  --api-port 7801 \
  --export 127.0.0.1:5432 \
  --file-export /srv/backup:rw
```

The banner shows the identity, mode, admission mode, bound endpoints, API
address, forwarding and E2E settings, and every export and file rule.

## 5. Start the client instance

```bash
tun connect \
  --name client-a --key-file client-a.key.json --trust-file trust.json \
  --connect tcp://db-host:7000 \
  --api-port 7802 \
  --file-local-root /srv/data:rw
```

`connect` mode dials out and never listens, so it needs no inbound firewall
rule. The dial is supervised: on failure it retries with full jitter backoff
from 1s up to 60s, and the backoff resets once a link has been up for 30s.

## 6. Verify the mesh

```bash
tun peers  --api http://127.0.0.1:7802     # members, hop counts, state
tun status --api http://127.0.0.1:7802     # identity, view digest, links
tun links  --api http://127.0.0.1:7802     # carrier, RTT, byte counters
```

A healthy two node network shows two peers, one link and a `view.digest` that
matches on both sides.

## 7. Create a mapping

```bash
tun map create --api http://127.0.0.1:7802 \
  --target db-host --local-port 15432 --target-port 5432
psql -h 127.0.0.1 -p 15432
```

The create call validates the target before it returns: it opens a
`validate_only` stream, the target checks its export rules and tries to dial
`127.0.0.1:5432`. A refused target fails the create call with
`validate_failed` and the target's own code in `details.target_code`
(for example `port_not_exported`), and no mapping is left behind.

Repeat the same call and you get `200 {"created": false, …}` with the same
mapping id: creation is idempotent for an identical request.

## 8. Transfer a file

```bash
tun files push --api http://127.0.0.1:7802 \
  --target db-host \
  --local-path /srv/data/dump.sql \
  --target-path /srv/backup/dump.sql

tun files list --api http://127.0.0.1:7802
```

Both ends must authorise the path: the local side needs
`--file-local-root /srv/data:ro` or `:rw`, the remote side needs
`--file-export /srv/backup:rw`. The response reports `state`, `sha256` and
whether the transfer was end to end encrypted.

## Next steps

- Add a third instance and let it relay: [modes and topology](modes-and-topology.md).
- Publish more services and change the exported port list:
  [exports and mappings](exports-and-mappings.md).
- Lock the network down: [identity and trust](identity-and-trust.md),
  [operations](operations.md).

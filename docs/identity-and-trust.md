# Identity and trust

Every instance owns exactly one persistent identity. Admission decides who
may join the mesh; the identity decides who someone is.

## The identity

| Item | Definition |
|---|---|
| key file | JSON, mode `0600`, holds the Ed25519 identity key and the X25519 E2E key |
| `node_id` | first 16 bytes of `SHA-256(public key)`, 32 hex characters |
| `fingerprint` | full `SHA-256(public key)`, 64 hex characters |
| `epoch` | 128 bit random value generated per process start |
| `name` | 1..63 characters, `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`, case sensitive |

`node_id`, `fingerprint` and the E2E public key are stable across restarts.
Only `epoch` changes, which is how peers recognise a restart and replace the
old records instead of treating the instance as a new one.

```bash
tun keygen --name db-host --key-file db-host.key.json
tun id     --key-file db-host.key.json     # name, node_id, fingerprint, public_key, e2e_pub
```

`keygen` refuses to overwrite an existing file. The private key never appears
in a flag, an environment variable or a log: only the key file *path* is
accepted.

## Admission mode: trust list (default)

The instance accepts a peer only if that peer's public key is listed, and the
name the peer claims must be the name the list binds to that key.

```json
{
  "version": 1,
  "peers": [
    { "name": "db-host", "public_key": "<base64>", "node_id": "<32 hex>",
      "added_at": "2026-01-01T00:00:00Z", "comment": "primary database host" }
  ]
}
```

Loader validation, all problems reported at once, exit code 2:

- `node_id` must equal the value derived from `public_key`;
- duplicate names and duplicate node ids are rejected;
- names must be syntactically valid.

Handshake checks, in order: the certificate key must be Ed25519 and present
in the list, the certificate carries only a `name_hash` commitment (never the
plaintext name), the HELLO name must match both the commitment and the list,
and the HELLO identity fields must match the certificate. Any failure closes
the connection before any application data is exchanged.

### Adding a peer

1. On the new host: `tun keygen` then `tun id --key-file …` to obtain
   `public_key` and `node_id`.
2. On **every** instance that should accept it: add an entry to the trust
   list file.
3. Restart those instances (see "Restart is required" below).
4. Verify with `tun peers` on both sides.

### Revoking a peer

Remove its entry and restart the instances that trusted it. After the
restart, new links from that identity are refused. Links that already existed
are not re-validated, so a revoked peer keeps its current sessions until they
end or the instance restarts. To cut access immediately, restart the instance
and, if necessary, close the link.

### Rotating an identity key

There is no online key rotation. A new key means a new `node_id`, so the
instance is a *new* member:

1. `tun keygen` a new key file (you may keep the same name).
2. Update the trust list entry for that name with the new `public_key` and
   `node_id` on every peer.
3. Restart the peers, then restart the instance with the new key file.
4. Remove the old entry once nothing references it.

Because the name to identity binding lives in the trust list, the name is
only as safe as the trust lists that mention it.

### Restart is required

Trust lists, export rules, file rules, the pins mode, the network key and the
conflict policy are read once at startup; there is no reload API and no
SIGHUP handling. Plan changes as a restart, and remember that a restart drops
local mappings (they are not persisted).

## Admission mode: network key

A shared 32 byte key derives a certificate authority, so every key holder can
mint identities. It is convenient for small or dynamic networks, and weaker
than a trust list: anyone holding the key can claim any **unpinned or
offline** name with a fresh identity.

```bash
tun keygen --network-key            # prints network_key: <64 hex>

# network-key mode must be selected explicitly; the default is trust-list
TUN_ADMISSION=network-key TUN_NETWORK_KEY=<64 hex> tun listen …
tun listen … --admission network-key --network-key-file /etc/tun/network.key
```

Both sides must select the mode and use the same key. Passing
`--network-key-file` or `TUN_NETWORK_KEY` without `--admission network-key`
leaves the instance in trust-list mode and it will ask for `--trust-file`
instead.

- Both a file and the environment variable at once is a startup error.
- The key file may end with a single newline; the value must be 64 hex
  characters.
- Each process issues its own leaf certificate from the derived CA. The leaf
  carries the **persistent** identity public key, so `node_id` stays stable.
- The derived CA private key is used once, to issue this process's leaf
  certificate, and is then dropped from memory.

### Rotating the network key

Every instance must restart with the new key; instances on different keys
cannot authenticate each other. Treat it as a maintenance window: roll the
key on all listeners first, then on the dialers.

## Name pinning

Pinning protects names that have already been seen, in `network-key` mode
where names are not bound by a trust list.

```bash
tun listen … --pin-names=on --state-dir /var/lib/tun
```

| `--pin-names` | Behaviour |
|---|---|
| `off` (default) | no pinning |
| `on` | the first time a name is seen, its identity fingerprint is written to `<state-dir>/pins.json`; later connections with the same name and a different fingerprint are refused. Requires a writable `--state-dir`. |
| `readonly` | existing pins are enforced, unknown names are accepted with a warning. Use it on read only state directories. |

A pin binds a name to the fingerprint of the **persistent** identity key, so a
restarting instance is never rejected by its own pin. A corrupt `pins.json`
fails startup instead of being silently cleared.

## Clocks

Signed control records carry a ±300 second time window. Instances whose clocks
differ by more than that drop each other's records; the drop is logged and
counted, never silent. Keep NTP running on every host. Large skew shows up as
peers that never converge and as `view.digest` values that differ between
instances.

## Backups and disaster recovery

- The key file **is** the identity. Losing it means the instance loses its
  `node_id`; you must generate a new key and update every trust list that
  referenced the old one.
- Back up key files with the same care as private keys, and keep their mode at
  `0600`.
- Trust lists, export rules and file rules live in files you control; back
  them up together with the key file so a rebuilt host comes back with the
  same identity and the same authorisations.
- Mappings and transfer history are not persisted and are not part of a
  backup.

## Hardening checklist

- [ ] trust list mode, or network key plus `--pin-names=on`
- [ ] key files `0600`, owned by the service user
- [ ] `--state-dir` on a writable, private path when pinning
- [ ] API bound to `127.0.0.1`, or token plus TLS when it must be remote
- [ ] export and file rules as narrow as possible (address, port range, source)
- [ ] `--e2e=required` when a relay is not fully trusted
- [ ] NTP enabled on every host

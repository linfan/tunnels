# File transfer

File transfer moves a file between two instances through the mesh. It uses
the same links and source routes as port mappings, but its authorisation model
is a **path prefix** instead of an address and port, and both ends are zero
trust.

## Authorisation

| Side | Flag | Needed for |
|---|---|---|
| local | `--file-local-root <prefix>:ro` | push (reading the local file) |
| local | `--file-local-root <prefix>:rw` | pull (writing the local file) |
| remote | `--file-export <prefix>:ro` | pull (reading the remote file) |
| remote | `--file-export <prefix>:rw` | push (writing the remote file) |

`rw` implies `ro`. Rules may restrict sources with `--file-export-from`, using
the same pairing rules as `--export-from` (comma lists, positional pairing,
or the inline `prefix:rw@name-a+name-b` form).

```bash
# target instance
tun listen … --file-export /srv/backup:rw --file-export /srv/pub:ro

# initiator
tun connect … --file-local-root /srv/data:rw
```

An instance without file rules refuses everything; the startup banner prints a
warning. Like export rules, file rules have **no API** and need a restart to
change.

## Path rules

Both sides enforce the same path rules:

- absolute paths only, at most 1024 bytes, no NUL byte;
- no `..` component anywhere (it is rejected, not resolved);
- prefix matching on component boundaries, so `/srv/data` does not authorise
  `/srv/database/x`;
- the final component is opened without following symlinks, and the parent
  directory is resolved and re-checked, so a symlinked parent cannot escape
  the prefix;
- the destination must be a regular file or not exist: directories, devices,
  FIFOs, sockets and symlinks are refused;
- an existing destination is never overwritten;
- parent directories are never created.

## Push and pull

```bash
tun files push --api http://127.0.0.1:7802 \
  --target db-host \
  --local-path /srv/data/dump.sql \
  --target-path /srv/backup/dump.sql \
  --rate-limit 20MiB/s

tun files pull --api http://127.0.0.1:7802 \
  --target db-host \
  --target-path /srv/backup/dump.sql \
  --local-path /srv/data/restored.sql
```

```jsonc
// POST /v1/files/push   (same body for /v1/files/pull)
{
  "target": "db-host",
  "target_path": "/srv/backup/dump.sql",   // path on the target instance
  "local_path": "/srv/data/dump.sql",      // path on this instance
  "rate_limit": "20MiB/s",                 // optional
  "resume": false                          // optional
}
```

Add `?wait=false` to get `202` with a `transfer_id` immediately while the
transfer runs in the background.

## How a transfer runs

1. The initiator opens a stream with `proto = 2` and a `FileReq` (mode,
   target path, chunk size, rate limit, transfer key).
2. The target verifies the OPEN source signature, checks its file rules and
   the path rules, checks free space, and answers `OPEN_ACK`.
3. The source sends `FILE_HEADER`; the receiver answers `FILE_ACK` with the
   offset it is willing to accept (this is where resume is decided).
4. The source sends 1 MiB `FILE_CHUNK` records, each with its SHA-256. The
   receiver verifies every chunk before writing it to `<final>.tun-part` and
   appends the hash to `<final>.tun-part.idx`.
5. The source sends `FILE_TRAILER` with the total size and the whole file
   SHA-256. The receiver verifies both, `fsync`s and renames the part file
   into place, deletes the index and answers `FILE_RESULT`.
6. Both sides close the stream.

A checksum failure is fatal: the transfer fails with
`file_checksum_mismatch` and is never retried or downgraded.

## Resume

```bash
tun files push … --resume
```

- The receiver rehashes the existing `.tun-part` chunks and compares them with
  the index; it never trusts the index. Mismatching chunks are truncated away
  to the last verified chunk boundary.
- If the transfer key, size, modification time or chunk size do not match, the
  transfer fails with `file_resume_invalid`. It is **not** silently restarted
  from zero.
- A paused or failed transfer with the same key is resumed under the **same
  `transfer_id`**, so a pause and resume is one task in the registry.
- Without `--resume` an existing part file is discarded and the transfer
  starts from zero.

## Pause and destructive cancel

```bash
tun files pause  --api http://127.0.0.1:7802 t_0123456789abcdef0123456789abcdef
tun files cancel --api http://127.0.0.1:7802 t_0123456789abcdef0123456789abcdef
```

| | Pause | Cancel |
|---|---|---|
| HTTP | `POST /v1/files/transfers/{id}/pause` | `DELETE /v1/files/transfers/{id}` |
| Temporary files | kept | deleted on both ends |
| Registry record | kept, `state: paused` | removed; the id becomes 404 |
| Resumable | yes, same `transfer_id` | no, a full transfer is required |
| Peer behaviour | aborts and keeps its part file | deletes its part file |

- Pausing a transfer that is not running returns `200 {"paused": false, …}`
  with no side effects.
- Cancelling a finished transfer returns `200 {"cancelled": false, "state":
  "done"}` and keeps the record; the landed file is untouched.
- Cancel sends a reset with code `5017` and, if the link is unavailable, queues
  a `file_discard` control message that is delivered once the link returns. The
  receiving side only ever deletes part files it registered itself for that
  exact transfer key.
- Cancel only touches a path while the cancelled transfer still owns it: an
  old paused or failed record can never release the path lock of a transfer
  that is running on the same path, and never deletes that transfer's
  temporary files.
- Cancel does **not** guarantee the peer had not already renamed the file into
  place. If it had, no temporary file is left behind and the final file stays;
  clean it up manually.
- A paused or failed transfer keeps occupying disk space. Cancel it when you
  are sure you will not resume.

## Rate limits and resource caps

| Setting | Flag | Default |
|---|---|---|
| per transfer request | `rate_limit` in the request | unlimited |
| instance wide cap | `--max-file-rate` | 0 (no cap) |
| maximum file size | `--file-max-size` | 10 GiB |
| concurrent transfers | `--max-transfers` | 4 |
| no progress timeout | `--file-timeout` | 60s |
| retained records | `--transfer-history` | 64 |

The effective rate is `min(request, --max-file-rate)`. Only payload bytes are
charged, and the burst is `max(chunk size, rate / 10)`. For a pull the limit
travels with the OPEN and is enforced by the sending side.

The receiver checks free space before writing (`remaining × 1.01 + 64 MiB`) and
fails with `file_no_space` when it is insufficient. Records are evicted from
the registry oldest first (`done`, then `failed`, then `paused`); running
transfers are never evicted.

## End to end encryption

With `--e2e=off` (the default) a relay sees the file path (in the OPEN) and
the file content (it terminates TLS). With `--e2e=preferred` or
`--e2e=required` on the initiator and an E2E key advertised by the target:

- the `FileReq` travels inside the sealed meta box instead of in the clear;
- every file record is wrapped in an E2E record;
- the relay forwards only ciphertext plus stream metadata (target instance
  name, transfer id, sizes, timing);
- the response reports `"e2e": true`.

With `--e2e=required` a target that does not advertise an E2E key is refused
with `e2e_unsupported`; there is no silent downgrade. The target enforces the
same rule: an instance started with `--e2e=required` refuses a plaintext file
request with `e2e_unsupported`, whatever the initiator asked for.

## Querying transfers

```bash
tun files list --api http://127.0.0.1:7802
tun files get  --api http://127.0.0.1:7802 t_0123456789abcdef0123456789abcdef
```

`GET /v1/files/transfers` accepts `state` (`running`, `paused`, `done`,
`failed`) and `direction` (`push`, `pull`) filters and returns the newest
first. The registry lives only on the instance that started the transfer: an
id from another instance is a `404` and cannot be paused or cancelled there.

## Errors

| Code | HTTP | Meaning |
|---|---|---|
| `file_local_not_allowed` | 403 | the local path is not covered by `--file-local-root`, or the mode is too weak |
| `file_not_exported` | 403 | the target path is not covered by `--file-export`, or the source is not allowed |
| `invalid_path`, `file_path_invalid` | 400 | relative path, `..`, NUL, too long |
| `file_rate_limit_invalid` | 400 | unparsable `rate_limit` |
| `file_not_found` | 404 | source file or parent directory missing |
| `file_exists` | 409 | destination already exists (never overwritten) |
| `file_not_regular` | 409 | destination is a directory, device, FIFO, socket or symlink |
| `file_too_large` | 413 | above `--file-max-size` |
| `file_no_space` | 507 | not enough free space |
| `file_limit` | 429 | `--max-transfers` or the history limit reached |
| `e2e_unsupported` | 409 | `--e2e=required` on either end, and the other end did not use E2E |
| `file_checksum_mismatch` | 409 | chunk or whole file verification failed |
| `file_resume_invalid` | 409 | resume state does not match this transfer |
| `file_transfer_not_found` | 404 | unknown id, or an id from another instance |
| `invalid_request` | 400 | malformed transfer id |

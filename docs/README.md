# tun documentation

Detailed operating and usage documentation for `tun`, the self organising
tunnel mesh. The [project README](../README.md) is the short overview; these
pages go deep on day to day operation.

## Reading order

| Page | Read it when you need to |
|---|---|
| [Getting started](getting-started.md) | build the binary and bring up a first two node network |
| [Modes and topology](modes-and-topology.md) | choose between `listen`, `connect` and `relay`, pick TCP or UDP, plan redundancy |
| [Identity and trust](identity-and-trust.md) | create keys, add or revoke peers, rotate keys, use name pinning |
| [Exports and mappings](exports-and-mappings.md) | publish a local service, update the exported port list, create and delete mappings |
| [File transfer](file-transfer.md) | push and pull files, resume, pause, cancel, rate limit, encrypt |
| [HTTP API](api.md) | call the API directly, authenticate, interpret error codes |
| [Configuration](configuration.md) | full parameter reference: flags, environment variables, config file, defaults |
| [Operations](operations.md) | deploy, monitor, troubleshoot, capacity limits, exit codes |

## The 60 second model

- Every instance has one **persistent identity** (an Ed25519 key file). Its
  `node_id` is the first 16 bytes of `SHA-256(public key)`, and it stays the
  same across restarts. A restart only changes the per process `epoch`.
- Instances authenticate each other over TLS 1.3 and then exchange **signed
  link state records**. Every instance therefore holds the same topology and
  computes its own shortest path; there is no root and no single point of
  failure.
- A **mapping** opens a local TCP port. Every accepted connection becomes one
  stream inside the mesh, routed along a **source route** that is written into
  the OPEN frame and validated hop by hop.
- The **target instance** decides whether to serve a mapping with its **export
  rules**. No rules means every request is refused.
- A **relay** terminates TLS and splices two streams. With `--e2e=off` (the
  default) it can read the payload; with `--e2e=required` it only forwards
  ciphertext.

## Quick reference

```bash
tun keygen --name NAME --key-file FILE [--network-key]
tun id     --key-file FILE

tun listen  --name NAME --key-file FILE --trust-file FILE --listen tcp://0.0.0.0:7000 --api-port 7801
tun connect --name NAME --key-file FILE --trust-file FILE --connect tcp://host:7000 --api-port 7801
tun relay   --name NAME --key-file FILE --trust-file FILE --listen ... --connect ... --api-port 7801

tun map list | create --target NAME --local-port N --target-port M | delete ID
tun peers | status | links | doctor
tun files push --target NAME --target-path PATH --local-path PATH
tun files pull --target NAME --target-path PATH --local-path PATH
tun files list | get ID | pause ID | cancel ID
```

Client commands talk to `--api` (default `http://127.0.0.1:7801`) and
authenticate with `--api-token-file` or `TUN_API_TOKEN`.

`tun --help` prints every option with its environment variable and default, and
`tun <command> --help` prints one command's options; both are generated from the
same parameter table that
[configuration](configuration.md) documents.

## Three rules that surprise people

1. **Nothing is hot reloaded.** Trust lists, export rules, file rules, pins
   mode, the network key and the conflict policy are read at startup. Change
   them and restart the instance.
2. **Mappings are not persisted.** A restart drops every local mapping; the
   remote side learns about it through the mesh and removes the record.
3. **Exports and file rules are zero trust and have no API.** An instance
   without rules refuses everything, and only its operator can open it up.

## Where things live

| Path | Contents |
|---|---|
| `cmd/tun` | entry point |
| `internal/app` | composition root that wires every layer |
| `internal/config` | the authoritative parameter table (flag, env, default) |
| `internal/api` | HTTP surface, authentication, request defences |
| `internal/cli` | subcommands and the API client |
| `internal/identity` | key files, trust lists, network key CA, pins, TLS profiles |
| `internal/mesh` | link state, routing, naming, synchronisation |
| `internal/transport` | links, handshake, TCP and QUIC carriers |
| `internal/mux` | TCP frame multiplexer |
| `internal/proxy` | endpoint, relay and target data plane |
| `internal/mapping`, `internal/target` | mappings and target policy |
| `internal/file`, `internal/e2e` | file transfer and end to end encryption |
| `test/e2e` | five node acceptance test |

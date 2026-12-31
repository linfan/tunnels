# Configuration

Every startup parameter exists three times: as a command line flag, as a
`TUN_*` environment variable and as a key in an optional JSONC configuration
file. The precedence is

```
flag  >  environment  >  config file  >  built-in default
```

A value that is not set anywhere falls back to the default in the table
below; parameters without a default are required (or unused in that mode).

## Syntax rules

**Flags**

```bash
--api-port 7801                 # value in the next argument
--api-port=7801                 # or attached
--export 127.0.0.1:5432 --export 127.0.0.1:6379   # repeatable list
--forward=false                 # booleans: bare flag means true
```

- A boolean flag without a value means `true`. To turn one off use the
  `--flag=false` form; `--flag false` is rejected.
- Unknown options are an error (exit code 2). There is no silent fallback and
  no `--api-allow-plaintext`.
- Positional arguments are rejected in the instance modes; the client
  commands take their own subcommand words (`map create`, `files push`, …).

**Secrets**

`--api-token` and `--network-key` are **not** flags: they can only come from
the environment (`TUN_API_TOKEN`, `TUN_NETWORK_KEY`) or from a file
(`--api-token-file`, `--network-key-file`). Passing them on the command line
is refused so they never appear in `ps` output or shell history. A secret key
in the JSONC configuration file is accepted as well: treat such a file exactly
like a token file and keep it out of version control.

**Environment**

The variable name is the flag name upper-cased with `-` replaced by `_` and a
`TUN_` prefix: `--api-port` is `TUN_API_PORT`. List options take a comma
separated value:

```bash
TUN_EXPORT="127.0.0.1:5432,10.20.30.0/24:8000-8100"
TUN_LISTEN="tcp://0.0.0.0:7000,udp://0.0.0.0:7001"
```

An environment variable that is set but empty is treated as unset.

**Config file**

```bash
tun listen --config /etc/tun/tun.jsonc
TUN_CONFIG=/etc/tun/tun.jsonc tun listen
```

```jsonc
{
  // comments are allowed, including /* block comments */
  "name": "db-host",
  "key_file": "/etc/tun/db-host.key.json",   // underscores or dashes both work
  "trust_file": "/etc/tun/trust.json",
  "listen": ["tcp://0.0.0.0:7000", "udp://0.0.0.0:7001"],
  "api_port": 7801,
  "forward": true,
  "export": ["127.0.0.1:5432", "10.20.30.0/24:8000-8100"],
  "export_from": ["client-a", "client-b"],
  "file_export": ["/srv/backup:rw"],
  "file_local_root": ["/srv/data:rw"],
  "lsa_refresh": "60s",
  "log_level": "info"
}
```

- Values may be strings, booleans, numbers or arrays; durations are strings
  such as `"45s"` or `"2m"`.
- An unknown key in the file is an error, so a typo never silently disables a
  rule.
- A missing or unreadable file is an error.

## Validation

Startup validation reports **every** problem at once and exits with code 2:

```
tun listen: --api-port must be between 1 and 65535
tun listen: --export-from: invalid instance name "bad name"
tun listen: a non loopback API needs TUN_API_TOKEN or --api-token-file
tun listen: --mode relay does not match the listen subcommand
tun listen: --forward: "maybe" is not a boolean (use true or false)
```

Mode consistency is checked as well: `listen` needs at least one `--listen`
and refuses `--connect`, `connect` is the mirror image, `relay` needs both,
and an explicit `--mode` must match the subcommand.

A value that does not parse as its own type is an error as well: a boolean
that is not `true` or `false`, an integer that is not a number and a duration
that is not `30s` or `2m` are all reported. Nothing ever falls back to `false`
or `0`, so a typo can never silently disable forwarding or lift a cap. Client
commands apply the same check before they talk to an API.

## Parameter reference

`tun --help` prints the same table at runtime, with the environment variable and
default of every option; `tun <command> --help` prints one command's options.
The table below is generated from
`internal/config`, which is also the source the environment-completeness test
checks.

| Flag | Environment | Type | Default | Purpose |
|---|---|---|---|---|
| `--name` | `TUN_NAME` | string | — | instance name (required) |
| `--key-file` | `TUN_KEY_FILE` | string | — | identity key file (required) |
| `--trust-file` | `TUN_TRUST_FILE` | string | — | trust list file (trust-list mode) |
| `--network-key-file` | `TUN_NETWORK_KEY_FILE` | string | — | file holding the 64 hex network key |
| `--network-key` | `TUN_NETWORK_KEY` | string, environment only | — | network key value (env only) |
| `--admission` | `TUN_ADMISSION` | string | trust-list | trust-list or network-key |
| `--allow-insecure-key-perms` | `TUN_ALLOW_INSECURE_KEY_PERMS` | boolean | — | downgrade key permission errors to warnings |
| `--pin-names` | `TUN_PIN_NAMES` | string | off | off, on or readonly |
| `--state-dir` | `TUN_STATE_DIR` | string | — | writable directory for pins and state |
| `--mode` | `TUN_MODE` | string | — | listen, connect or relay (derived when omitted) |
| `--listen` | `TUN_LISTEN` | list (repeatable) | — | tunnel endpoint to bind, e.g. tcp://0.0.0.0:7000 (repeatable) |
| `--connect` | `TUN_CONNECT` | list (repeatable) | — | tunnel endpoint to dial (repeatable) |
| `--forward` | `TUN_FORWARD` | boolean | true | relay streams for other instances |
| `--endpoints` | `TUN_ENDPOINTS` | list (repeatable) | — | endpoints advertised in the LSA |
| `--p2p` | `TUN_P2P` | boolean | true | establish direct point to point tunnels before relaying |
| `--p2p-port` | `TUN_P2P_PORT` | integer | 0 | UDP port for point to point tunnels and NAT traversal (0 = ephemeral) |
| `--name-conflict-policy` | `TUN_NAME_CONFLICT_POLICY` | string | incumbent-wins | incumbent-wins or tie-break |
| `--map-propagation` | `TUN_MAP_PROPAGATION` | string | network | network or owner-only |
| `--max-members` | `TUN_MAX_MEMBERS` | integer | 256 | maximum network members |
| `--max-hops` | `TUN_MAX_HOPS` | integer | 16 | maximum source route hops |
| `--lsa-refresh` | `TUN_LSA_REFRESH` | duration | 60s | LSA refresh interval |
| `--lsa-ttl` | `TUN_LSA_TTL` | duration | 180s | LSA lifetime |
| `--pool-size` | `TUN_POOL_SIZE` | integer | 4 | TCP sessions per link |
| `--keepalive` | `TUN_KEEPALIVE` | duration | 15s | keepalive interval |
| `--drain-timeout` | `TUN_DRAIN_TIMEOUT` | duration | 30s | drain timeout for links and mappings |
| `--export` | `TUN_EXPORT` | list (repeatable) | — | export rule addr:port[-port] (repeatable) |
| `--export-from` | `TUN_EXPORT_FROM` | list (repeatable) | — | source instances for the preceding --export |
| `--export-all` | `TUN_EXPORT_ALL` | boolean | — | export every loopback port (dangerous) |
| `--allow-metadata-address` | `TUN_ALLOW_METADATA_ADDRESS` | boolean | — | allow cloud metadata target addresses |
| `--allow-public-bind` | `TUN_ALLOW_PUBLIC_BIND` | boolean | — | allow non loopback mapping bind addresses |
| `--max-mappings` | `TUN_MAX_MAPPINGS` | integer | 128 | maximum local mappings |
| `--max-conns-per-mapping` | `TUN_MAX_CONNS_PER_MAPPING` | integer | 1024 | maximum connections per mapping |
| `--max-connections` | `TUN_MAX_CONNECTIONS` | integer | 16384 | maximum connections per instance |
| `--target-dial-timeout` | `TUN_TARGET_DIAL_TIMEOUT` | duration | 10s | target dial budget including DNS |
| `--e2e` | `TUN_E2E` | string | off | off, preferred or required |
| `--api-addr` | `TUN_API_ADDR` | string | 127.0.0.1 | API bind address |
| `--api-port` | `TUN_API_PORT` | integer | — | API port (required) |
| `--api-token-file` | `TUN_API_TOKEN_FILE` | string | — | file holding the API token |
| `--api-token` | `TUN_API_TOKEN` | string, environment only | — | API token value (env only) |
| `--api-require-token` | `TUN_API_REQUIRE_TOKEN` | boolean | — | require a token even on loopback |
| `--api-tls-cert` | `TUN_API_TLS_CERT` | string | — | API TLS certificate |
| `--api-tls-key` | `TUN_API_TLS_KEY` | string | — | API TLS private key |
| `--file-export` | `TUN_FILE_EXPORT` | list (repeatable) | — | file export rule prefix:ro|rw (repeatable) |
| `--file-export-from` | `TUN_FILE_EXPORT_FROM` | list (repeatable) | — | source instances for the preceding --file-export |
| `--file-local-root` | `TUN_FILE_LOCAL_ROOT` | list (repeatable) | — | local path rule prefix:ro|rw (repeatable) |
| `--file-max-size` | `TUN_FILE_MAX_SIZE` | integer | 10737418240 | maximum file size in bytes |
| `--max-transfers` | `TUN_MAX_TRANSFERS` | integer | 4 | maximum concurrent transfers |
| `--max-file-rate` | `TUN_MAX_FILE_RATE` | integer | 0 | instance file rate cap in bytes per second |
| `--file-timeout` | `TUN_FILE_TIMEOUT` | duration | 60s | no progress timeout |
| `--transfer-history` | `TUN_TRANSFER_HISTORY` | integer | 64 | retained transfer records |
| `--api` | `TUN_API` | string | http://127.0.0.1:7801 | API base URL for client commands |
| `--scope` | `TUN_SCOPE` | string | local | mapping query scope: local or network |
| `--target` | `TUN_TARGET` | string | — | target instance name |
| `--local-port` | `TUN_LOCAL_PORT` | integer | — | local mapping port |
| `--target-port` | `TUN_TARGET_PORT` | integer | — | target service port |
| `--bind-addr` | `TUN_BIND_ADDR` | string | — | local bind address for a mapping |
| `--target-host` | `TUN_TARGET_HOST` | string | — | target host for a mapping |
| `--target-path` | `TUN_TARGET_PATH` | string | — | remote file path |
| `--local-path` | `TUN_LOCAL_PATH` | string | — | local file path |
| `--rate-limit` | `TUN_RATE_LIMIT` | string | — | file transfer rate limit, e.g. 1MiB/s |
| `--resume` | `TUN_RESUME` | boolean | — | resume an interrupted file transfer |
| `--wait` | `TUN_WAIT` | boolean | true | wait for a file transfer to finish |
| `--config` | `TUN_CONFIG` | string | — | JSONC configuration file |
| `--log-level` | `TUN_LOG_LEVEL` | string | info | debug, info, warn or error |

## Notes per group

**Identity and admission.** `--name` must match the name inside the key file.
`--admission` selects `trust-list` (the default, needs `--trust-file`) or
`network-key` (needs exactly one of `--network-key-file` and
`TUN_NETWORK_KEY`). The mode is never inferred from the presence of a network
key, so a network-key deployment must set `--admission network-key` or
`TUN_ADMISSION=network-key` on every instance.
`--pin-names` needs `--state-dir`; `on` additionally needs it to be writable.

**Mode and endpoints.** `--listen` and `--connect` take `tcp://host:port` or
`udp://host:port`. `--endpoints` is what the instance advertises in its link
state record; when it is empty the `--listen` addresses are advertised.

**Point to point tunnels.** `--p2p` (default `true`, `TUN_P2P`) enables direct
QUIC links between members on demand: LAN host candidates first, then UDP hole
punching coordinated through neighbours with a built in STUN-like reflector,
then normal relay fallback. `--p2p-port` (`TUN_P2P_PORT`, 0..65535, default `0`)
fixes the shared UDP port used for both listening and dialing P2P QUIC, which is
convenient for router port forwarding. Disable P2P with `--p2p=false` or
`TUN_P2P=false` to preserve a pure hub/star topology.

**Mesh.** `--lsa-refresh` and `--lsa-ttl` control steady state control
traffic: keep the TTL at least three times the refresh interval.
`--pool-size` is the number of TCP sessions per link; streams are spread over
them. `--map-propagation=owner-only` keeps your mappings out of other
instances' listings.

**Mapping and target.** Export and file rules are zero trust and have no API.
`--allow-public-bind` is required before a mapping may bind a non loopback
address; `--allow-metadata-address` lifts the built-in cloud metadata deny.

**End to end encryption.** `--e2e=required` refuses a peer without an E2E key
instead of downgrading, and a target that requires it refuses a plaintext
OPEN as well, so neither end can be downgraded by the other; `preferred` uses
E2E when both sides support it. It applies to port mappings and to file
transfers.

**API.** `--api-port` is required. A non loopback `--api-addr` additionally
requires a token and a TLS certificate and key; there is no plaintext
fallback.

**Files.** `--file-max-size` is in bytes. `--max-file-rate` caps every
transfer in bytes per second (`0` means no cap). `--transfer-history` bounds
the retained records.

**Client commands.** `--api` is the base URL for `map`, `peers`, `status`,
`links` and `files`; the token comes from `--api-token-file` or
`TUN_API_TOKEN`. `--wait=false` makes a file transfer return immediately.

**Observability.** `--log-level` accepts `debug`, `info`, `warn` and `error`.
Logs are structured, secrets are redacted and repeated identical messages are
rate limited with an aggregated count.

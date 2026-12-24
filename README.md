# shell-client (`sc`)

Interactive shell over HTTPS/WSS using a Cloudflare Worker WebSocket hub.
No port forwarding, no firewall rules.

Default hub: `https://event-hub.hrv-clan.workers.dev`

## Build

```bash
cargo build --release
# static Linux binary (glibc-independent):
rustup target add x86_64-unknown-linux-musl
sudo apt install musl-tools
cargo build --release --target x86_64-unknown-linux-musl
```

Prebuilt static binaries are attached to GitHub Releases (tag `v*`):

- `sc-x86_64` — Linux x86_64 (musl)
- `sc-x86` — Linux 32-bit x86 (musl)

```bash
chmod +x sc-x86_64
./sc-x86_64 --server start
```

## Server

```bash
sc --server start [--server-url <url>]   # create config + start daemon (quiet)
sc -s start [--server-url <url>]         # same, -s is short for --server
sc -h | --help
sc -v | --version
sc --server stop
sc --server restart [--server-url <url>]
sc --server passwd                       # reload without dropping sessions
sc --server url <url>                    # switch hub
sc --server connect-info                 # print ID, hub, fingerprint
```

Files (`~/.sc` by default, or dir of `SC_CONFIG_FILE`):

| File | Content | Mode |
|---|---|---|
| `daemon.conf` | `id`, `public_key`, `private_key`, `password_salt`, `password_hash`, `server_url` | `0600` |
| `daemon.pid` | daemon pid | `0600` |
| `daemon.log` | debug log (rotates to `daemon.log.old` at 1 MB) | — |

`SC_CONFIG_FILE=/path/to/my.conf` overrides `~/.sc/daemon.conf`; `daemon.pid`
and `daemon.log` follow its parent directory.

`id` is 12 digits derived from `sha256(public_key)` (`000:000:000:000`).

## Client

```bash
sc <000:000:000:000> [--server-url <url>]
```

Client hub precedence: `--server-url` > `~/.sc/client.conf` (`server_url=...`) > default hub.
Known server keys are stored in `~/.sc/known_servers` (`id=pubkey@hub`, TOFU).

On first connect, compare `[FINGERPOINT]` with `sc --server connect-info` on the server.

## Protocol

1. Both sides connect to the hub with `X-Room-Key: <id>` (`room = sha256(id)` in Worker).
2. Client sends `discover`; daemon replies `hello` with its X25519 public key, nonce and password salt.
3. TOFU: pin `id -> pubkey@hub`; changed key or hub aborts.
4. Client seals a random 32-byte session key via ephemeral X25519 + HKDF + AES-256-GCM
   (AAD binds `server_nonce|id|pubkey`). Server replies with encrypted `session_ok`.
5. Client sends `Argon2id(password, salt)` — never plaintext — over the encrypted channel.
6. Encrypted PTY stream (`portable-pty`, raw mode, resize, 16 KB chunks);
   AES-GCM AAD binds `t|from|to|n` to stop reordering/cross-talk.
7. On `SIGTERM` daemon broadcasts `close` so clients exit immediately;
   a 35 s watchdog covers hard kills. Client resets terminal modes (raw, mouse
   tracking, alternate screen, cursor) on exit even if the remote app was killed.
8. Client sends an encrypted ping every 15 s; daemon drops idle sessions
   (kills the shell and stops sending output) after ~45-60 s without pings.

## Errors

Single-line, e.g. `Error: connect timeout`, `Error: auth failed`, `Error: key changed (possible MITM)`.

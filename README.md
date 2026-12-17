# zvnc

Ultra-lean, zero-dependency Zig 0.16 WebSocket-to-Unix-socket RFB (VNC) gateway with per-route HMAC-SHA256 signed-cookie authentication and an embedded dark responsive HTML5 noVNC viewer (macOS & iOS Safari friendly).

## Why zvnc?

- **Single tiny static binary** — zero runtime dependencies, ideal for lightweight Linux hosts and ARM64 servers (`aarch64-linux-musl`).
- **Signed cookies instead of HTTP Basic Auth** — avoids iOS Safari WebKit Bug #80362, where WebSocket upgrades fail on HTTP 401 Basic Auth challenges.
- **Per-route isolation** — each VNC route gets its own scoped `HttpOnly; SameSite=Strict` signed cookie (`zvnc_<route.name>`, `Path=<route.path>/`), separate password hash, and separate brute-force rate-limit bucket.
- **Unix domain socket backends** — keeps VNC servers off TCP entirely (e.g., `/run/zvnc/profile1.sock`).
- **Embedded mobile-friendly viewer** — dark responsive HTML5 noVNC UI with a collapsible toolbar, Clipboard modal (Paste to Browser + optional Ctrl+V / Copy from Browser), mobile virtual keyboard bridge, quick keys (`Ctrl+V`, `Esc`, `Fit/1:1`, `Reconnect`, `Logout`), and compatibility with Ubuntu 24.04 `novnc` 1.3.0 (`./novnc/core/rfb.js`).

## Security Model

- Constant-time password verification (`std.crypto.timing_safe.eql` over SHA-256 digests).
- HMAC-SHA256 signed session cookies (`<exp_unix>.<hmac_sha256_hex>` over `<route.name>:<exp_unix>`).
- Per-IP/route brute-force rate limiting (max 8 failed login attempts per 5 minutes → `429 Too Many Requests`, respecting `X-Forwarded-For` first IP).
- Cross-Site WebSocket Hijacking (CSWSH) protection checking `Origin` against `X-Forwarded-Host` / `Host` (`403 Forbidden` on mismatch).
- Strict static file path traversal prevention (rejects `..`, backslashes, null bytes, leading `/`, percent-encoded traversal, and symlink escapes outside `novnc_dir`).
- Security headers on HTTP responses (`X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`).

## Requirements

- [Zig](https://ziglang.org/) `0.16.0`
- noVNC static assets on the target host (e.g., `apt install novnc`, installed at `/usr/share/novnc`)

## Building & Testing

Run all unit and end-to-end integration tests:

```sh
zig build test --summary all
```

Build for the local host:

```sh
zig build -Doptimize=ReleaseSafe
```

Cross-compile a static Linux ARM64 binary:

```sh
zig build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseSafe
```

## Configuration

Copy `zvnc.example.toml` to `/etc/zvnc/zvnc.toml` and edit your routes:

```toml
listen = "0.0.0.0:16090"
session_secret = ""       # hex/string secret; if empty, 32 random bytes generated at startup
session_ttl_hours = 168   # 7 days
secure_cookie = true      # adds `; Secure` to Set-Cookie
novnc_dir = "/usr/share/novnc"

[[routes]]
name = "profile1"
path = "/profile1"
unix_socket = "/run/zvnc/profile1.sock"
password_sha256 = "<64-char lowercase hex sha256>"
title = "Profile 1 Browser"
```

Generate a SHA-256 password hash and session secret:

```sh
printf '%s' 'your-strong-password' | sha256sum
openssl rand -hex 32
```

Run `zvnc`:

```sh
zvnc --config /etc/zvnc/zvnc.toml
```

## HTTP Endpoints

| Method & Path | Behavior |
| --- | --- |
| `GET /health` | Returns `200 OK` JSON `{"status":"ok","routes":<N>}` |
| `GET <route.path>` | `308 Permanent Redirect` to `<route.path>/` |
| `GET <route.path>/` | Embedded noVNC viewer if authenticated, else dark Login page |
| `POST <route.path>/login` | Verifies form `password`, sets signed cookie, redirects `303` |
| `POST <route.path>/logout` | Clears route cookie (`Max-Age=0`), redirects `303` to `<route.path>/` |
| `GET <route.path>/novnc/<relpath>` | Authenticated static noVNC assets from `novnc_dir` |
| `GET <route.path>/ws` | Authenticated, Origin-checked RFC 6455 WebSocket ↔ Unix RFB bridge |

## Reverse Proxy Example (Caddy)

```caddyfile
vnc.example.com {
    reverse_proxy 127.0.0.1:16090
}
```

## Systemd Service

See [`deploy/systemd/zvnc.service`](deploy/systemd/zvnc.service) for a hardened systemd unit file.

## License

MIT — see [`LICENSE`](LICENSE).

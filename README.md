# Tailnet Proxy

Open your **tailnet's devices** — and, if you like, **chosen websites** — from
any Chrome, through **your own encrypted proxy**. No VPN app, no admin rights
on the computer: just a browser extension. Everything else the browser does
stays direct.

This repo is the **server**: a small Docker container that joins your
tailnet with its own Tailscale node and acts as the proxy. Browsers use it
through the **Tailnet Proxy** Chrome extension (distributed privately), which
sends only tailnet addresses (`100.x`, `*.ts.net`, short names like
`homeserver`) and your routed websites through the proxy, logs in for you and
shows per tab how a site is reached. superui (a router UI) has the same proxy
built in.

## How it works

```
Chrome ──TLS──▶ your proxy (home, port 443) ──▶ tailnet devices / routed sites
   └── everything else: direct
```

- The connection to the proxy is TLS with a real certificate (Let's Encrypt).
- Every browser has its own login (token); 10 wrong logins from one address
  block it for 15 minutes.
- The proxy only connects to your tailnet (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`), networks you add, and websites you list —
  never the rest of the internet.

## Self-host with Docker

You need: a machine at home with Docker, a domain name pointing at your home
IP, and TCP 443 forwarded from your router to that machine.

1. Create a Tailscale auth key (admin console → Settings → Keys).
2. Copy `docker-compose.yml` and `.env.example` (as `.env`), fill in
   `TS_AUTHKEY`, `TP_HOSTNAME` (e.g. `proxy.example.com`) and `TP_ACME_EMAIL`.
3. `docker compose up -d` — the proxy joins your tailnet and gets its
   certificate on first connection.
4. Create a login for each browser:

   ```
   docker compose exec tailnet-proxy tailnet-proxy user add "Work laptop"
   ```

   It prints a **setup code** (shown once).
5. In the Tailnet Proxy extension open **Settings**, paste the code, **Save**.

Other commands: `tailnet-proxy user list`, `tailnet-proxy user rm NAME`.

### Configuration (environment)

| Variable | Default | |
|---|---|---|
| `TP_HOSTNAME` | — | public name browsers connect to (required) |
| `TP_LISTEN` | `:8443` | listen address inside the container |
| `TP_PUBLIC_PORT` | `443` | port browsers use |
| `TP_TLS` | `acme` | `acme` (Let's Encrypt) or `files` |
| `TP_CERT_FILE` / `TP_KEY_FILE` | | certificate when `TP_TLS=files` |
| `TP_ACME_EMAIL` | | Let's Encrypt contact |
| `TP_ALLOW` | | extra destination networks (CIDRs), e.g. your LAN |
| `TP_ROUTES_FILE` | | websites to send through the server, one per line |
| `TP_DNS` | | resolver, e.g. `100.100.100.100:53` (MagicDNS) |
| `TP_TS_SOCKET` | | tailscaled socket: device list + DNS suffix |
| `TP_SUFFIX` | auto | tailnet DNS suffix for short names |
| `TP_TRUST_IP` | `true` | after a browser logs in, trust its address for 12 h (Chrome's own background requests can't be answered by an extension) |

## Protocol

Shared by the server and superui:

- `CONNECT host:port` / absolute-URI requests with
  `Proxy-Authorization: Basic <name>:<token>`
- `GET /.superui/routes` (Bearer token) → `{domains, tunnels, port, suffix}`
- `GET /.superui/devices` (Bearer) → `{devices: [{name, dns, ip, os, online}]}`
- `GET /.superui/ping` → `204`

## Privacy

The extension's privacy policy: https://rodmodrtf.github.io/tailnet-proxy/privacy

## License

MIT

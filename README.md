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

1. Create a Tailscale auth key (admin console → Settings → Keys) and put it in
   `.env` as `TS_AUTHKEY=…` (see `.env.example`).
2. `docker compose up -d` — the proxy joins your tailnet.
3. Open the **admin web UI** at `http://tailnet-proxy:8080` from a tailnet
   device (or `http://<this machine>:8080` on your LAN). It answers only
   private addresses. The **setup guide** walks you through:
   1. an admin password,
   2. the public hostname and port,
   3. a check of DNS, the port forward and the certificate (Let's Encrypt,
      automatic),
   4. the first login — its **setup code** goes into the extension
      (Settings → paste → Save).

The web UI also has an overview (Tailscale, certificate, connections, blocked
addresses), **logins** (add, remove, allow routed websites per login),
**routes** (websites sent through this server) and **settings**.

Logins can also be managed from the command line:
`docker compose exec tailnet-proxy tailnet-proxy user add "Work laptop"`
(`user list`, `user rm NAME`).

### Environment

Settings live in `/data/settings.json` once the web UI has saved them; these
variables only seed the first start:

| Variable | Default | |
|---|---|---|
| `TP_HOSTNAME` | — | public name browsers connect to |
| `TP_PUBLIC_PORT` | `443` | port browsers use |
| `TP_TLS` | `acme` | `acme` (Let's Encrypt) or `files` (`TP_CERT_FILE`, `TP_KEY_FILE`) |
| `TP_ACME_EMAIL` | | Let's Encrypt contact |
| `TP_ALLOW` | | extra destination networks (CIDRs), e.g. your LAN |
| `TP_DNS` | | resolver, e.g. `100.100.100.100:53` (MagicDNS) |
| `TP_SUFFIX` | auto | tailnet DNS suffix for short names |
| `TP_TRUST_IP` | `true` | trust a browser's address for 12 h after it logs in |

Always from the environment: `TP_LISTEN` (`:8443`), `TP_ADMIN_LISTEN`
(`:8080`, `off` disables), `TP_DATA` (`/data`), `TP_TS_SOCKET` (tailscaled
socket: device list + suffix), `TP_ROUTES_FILE` (extra routed domains).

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

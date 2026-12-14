# Tailnet Proxy

Open your **tailnet's devices** — and, if you like, **chosen websites** — from
any Chrome, through **your own encrypted proxy**. No VPN app, no admin rights
on the computer: just a browser extension. Everything else the browser does
stays direct.

This repo is the **server**: a single Docker container that joins your
tailnet with its own built-in Tailscale node, can run WireGuard tunnels, and
acts as the proxy. Browsers use it
through the **Tailnet Proxy** Chrome extension
([Chrome Web Store](https://chromewebstore.google.com/detail/tailnet-proxy/gphomjcnhgpdohodmebeghaofaanefan)), which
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
- **Built-in Tailscale node** (tsnet): the container is its own machine on
  your tailnet. No tailscaled, no sidecar, no `NET_ADMIN`, no `/dev/net/tun`.
  Join with an auth key or a sign-in link; Headscale works too.
- **WireGuard tunnels** in user space (wireguard-go + gVisor netstack): paste
  or upload a `.conf` (e.g. from a VPN provider) and pick, per routed
  website, whether it leaves through this server's internet or a tunnel.
  DNS for those websites goes through the tunnel as well. If a tunnel is
  down, its websites fail rather than leak out of the server's own line.
- **Exit nodes**: with the built-in node, a routed website can also leave
  through a tailnet **exit node** — e.g. your router at home (superui) — so
  it sees that device's internet connection. Only those websites use it, not
  the server's own traffic. One exit node at a time.

## Self-host with Docker

You need:

- **a machine with Docker** (amd64 or arm64, e.g. a Raspberry Pi) — either
  at home, or a small **VPS** (handy when your home line is behind CGNAT,
  as many mobile/LTE connections are, and can't accept incoming
  connections; the proxy then reaches home over your tailnet);
- **a domain name** with an A record pointing at that machine's public IP
  (your home IP, or the VPS's);
- **TCP 443 reachable** from the internet: forwarded on your home router, or
  open in the VPS firewall. Let's Encrypt issues the certificate over it.

```sh
mkdir tailnet-proxy && cd tailnet-proxy
curl -fsSLO https://raw.githubusercontent.com/Rodmodrtf/tailnet-proxy/main/docker-compose.yml
docker compose up -d
docker logs tailnet-proxy        # shows the one-time setup code
```

Update later with `docker compose pull && docker compose up -d`.
Images: `ghcr.io/rodmodrtf/tailnet-proxy:latest` or a version tag such as
`:v2.4.0` (public, no login needed).

1. Start it as above (optionally with `TP_TS_AUTHKEY=…` in `.env`, see
   `.env.example`).
2. Open the **admin web UI** at `http://<this machine>:8080` on your LAN (or
   `http://tailnet-proxy:8080` from a tailnet device once it has joined). It
   answers only private addresses. On the **Tailscale** page, click
   *Sign in to Tailscale* (or paste an auth key) to add the container to
   your tailnet.
3. The **setup guide** walks you through:
   1. an admin password — first enter the one-time **setup code** printed in
      the container's log (`docker logs tailnet-proxy`), so nobody else on
      your network can claim the server first,
   2. the public hostname and port,
   3. a check of DNS, the port forward and the certificate (Let's Encrypt,
      automatic),
   4. the first login — its **setup code** goes into the extension
      (Settings → paste → Save).

The web UI also has an overview (Tailscale, certificate, connections, blocked
addresses, update notice), **activity** (open connections with their route
and traffic, remembered browser addresses you can end, blocked addresses you
can unblock, recent events), **logins** (add, rename, new setup code,
remove, allow routed websites per login),
**routes** (websites sent through this server, each via its internet or a
tunnel), **Tailscale** (node status, sign-in, log out, device list), **tunnels**
(WireGuard: add, replace, on/off, handshake and traffic) and **settings**.

Subnet routes advertised on your tailnet are accepted by the built-in node;
add those networks under Settings → *Extra networks* to reach them.

Already run Tailscale on the host? Choose *The host's Tailscale* on the
Tailscale page and share its socket instead: mount `/run/tailscale` and set
`TP_TS_SOCKET=/run/tailscale/tailscaled.sock`, `TP_DNS=100.100.100.100:53`,
with `network_mode: host` and `user: "0"`.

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
| `TP_ADDRESS_SIGNIN` | `true` | `false`: never trust a browser's address; every connection must carry its login (extension 2.4+ secure login) |
| `TP_TS_AUTHKEY` | | join the tailnet with the built-in node using this key |
| `TP_TS_EMBEDDED` | | `true`: use the built-in node (sign in from the web UI) |
| `TP_TS_HOSTNAME` | `tailnet-proxy` | the built-in node's machine name |

Always from the environment: `TP_LISTEN` (`:8443`), `TP_ADMIN_LISTEN`
(`:8080`, `off` disables), `TP_DATA` (`/data`), `TP_TS_SOCKET` (tailscaled
socket, when not using the built-in node), `TP_TS_ADMIN` (`8080`: the
admin UI's port on the tailnet, `off` disables), `TP_ROUTES_FILE` (extra
routed domains), `TP_ADMIN_HOSTS` (extra names the admin UI may be opened
by, comma-separated — IP addresses, single-label, `.local`/`.lan` and
tailnet names always work; others are refused to stop DNS rebinding).

## Protocol

Shared by the server and superui:

- `CONNECT host:port` / absolute-URI requests with
  `Proxy-Authorization: Basic <name>:<token>`
- `GET /.superui/routes` (Bearer token) → `{domains, tunnels, port, suffix}`
  (`tunnels` maps each domain to the tunnel it leaves through, or
  `this server`)
- `GET /.superui/devices` (Bearer) → `{devices: [{name, dns, ip, os, online}]}`
- `GET /.superui/ping` → `204`
- `POST /.superui/sites` (Bearer) `{domain, via}` adds one of the login's own
  routed websites (extension 2.5+: *Route this site*); `via` is an `id` from
  `paths` in the routes reply (`""` this server, a tunnel, `exit:<node>`).
  `DELETE /.superui/sites?domain=` removes it. Only logins allowed to use
  routes; other logins never see them. The routes reply also carries
  `mine` (the login's own sites) and `paths`.
- `GET /.superui/session` (Bearer) → signs the caller's address in for
  30 min (the extension renews it every minute);
  `DELETE /.superui/session` ends it (extension 2.3+, when turned off or
  the login is forgotten)

Things to know:

- A signed-in address is trusted without a per-request login, so anyone
  sharing that public IP (same NAT, other apps on the PC) can use the proxy
  for your tailnet and routed websites while you're signed in.
  To rule that out, use the extension's **secure login** (2.4+) in every
  browser and turn off *Allow sign-in by address* in Settings.
- Routed websites must resolve to public addresses: a routed name pointing
  at a private, loopback, link-local or this server's own address is refused.

## Privacy

The extension's privacy policy: https://rodmodrtf.github.io/tailnet-proxy/privacy

## License

MIT

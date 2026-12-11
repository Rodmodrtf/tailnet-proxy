# Tailnet Proxy — privacy policy

_Last updated: 11 December 2026_

Tailnet Proxy is a browser extension that sends traffic for your own private
network (and websites you choose) through a proxy server **that you run** —
either the self-hosted Tailnet Proxy server or the superui router software.

**What the extension stores.** On your computer, in the browser's extension
storage: the proxy server's name and port, your login name and token, the
list of routed websites your server provides, sites you chose to bypass, and
favourite devices. Nothing else.

**Where data goes.** Only to the proxy server you configured. Requests for
your tailnet's addresses and your routed websites are sent through it, as
you'd expect from a proxy; every other request goes directly from your
browser to the website, untouched. The extension reads tab addresses only to
show how the current site is reached; it does not record or send your
browsing history anywhere.

**No third parties.** The extension has no analytics, no telemetry, no ads,
and sends no data to the developer or anyone else. The developer cannot see
your traffic or your settings.

**Your server.** What your proxy server logs is up to you; the self-hosted
server logs only start-up messages and blocked login attempts.

**Removing data.** Use *Forget* in the extension's Settings, or uninstall the
extension.

Questions: open an issue at https://github.com/Rodmodrtf/tailnet-proxy/issues

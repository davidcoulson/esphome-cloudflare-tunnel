# ESPHome Cloudflare Tunnel

ESPHome external component: a native Cloudflare Tunnel connector (TLS 1.3, HTTP/2, Cap'n Proto RPC). MIT.

```yaml
external_components:
  - source: github://davidcoulson/esphome-cloudflare-tunnel
cloudflare_tunnel:
  token: !secret cf_tunnel_token   # the base64 token from the Zero Trust dashboard
  hostname: device.example.com     # must match the tunnel's public hostname (service http://localhost:80)
  application_streams: 4           # 2 or 4; each open WebSocket takes one
  upstream_port: 80                # GET/HEAD not matching a page, and WebSockets, are proxied to 127.0.0.1:<port> (web_server); 0 disables
  pages:                           # optional static responses, checked before the proxy
    - path: /hello
      content: hello
web_server:                        # what the proxy exposes
```

Needs the `esp-idf` framework (built and tested on 5.5.4, ESP32-S3). Requires WiFi/Ethernet plus `time:` (SNTP) — the tunnel waits for a valid clock.

The tunnel must have a public hostname route for `hostname` (service `http://localhost:80`) in Zero Trust, or it registers but never goes Online: the edge only sends the ingress config once the route exists, and the device retries every 30 s with "No ingress configuration received".

## How it works
Own implementation, written from the public [cloudflared](https://github.com/cloudflare/cloudflared) sources (no code copied): TLS 1.3 to the edge on 7844 (`h2.cftunnel.com`), the device acts as the HTTP/2 server (nghttp2), registers over Cap'n Proto RPC on the control stream, and takes its ingress config from the edge. Host-side tests of the Cap'n Proto/RPC/token code against Go-generated vectors are in `test/host`.

## Limits
- Edge discovery uses `region1.v2.argotunnel.com` / `region2.v2.argotunnel.com` directly instead of cloudflared's SRV lookup. The token's endpoint field is ignored.
- IPv6-only works in principle (set `network: enable_ipv6: true`; the IPv6 address is sent as the local IP) but is untested on a device (both edge hostnames do have AAAA records).
- One edge connection (dashboard shows Degraded). Config check is simple: some ingress rule must name `hostname`.
- Proxy: GET/HEAD only (request bodies dropped) and WebSockets, which are passed through unchanged as in cloudflared. Chunked responses and SSE (`/events`) are handled.
- Needs nghttp2 (`espressif/nghttp`) and IDF `json` components, fetched at build.

## Verified
Ran on an ESP32-C6 (ESPHome 2026.10.0, IDF 6.1.0) over IPv4 against the real Cloudflare edge: registered, and the device's web UI loads over HTTPS through the tunnel hostname. Compiled (IDF 5.5.4) for ESP32, ESP32-S3, ESP32-C3 and ESP32-P4 (`test/*.yaml`) but not flashed on those.

## Not verified
IPv6-only operation: the C6 reached IPv6 networking but the connect to the edge failed with "Host is unreachable" on a ULA-only VLAN (a network/firewall issue, not confirmed). The register request has no byte-level oracle beyond self-consistency.

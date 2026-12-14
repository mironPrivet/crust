# Proxies

The `proxies` list defines outbound connections. Every entry needs a `name` and a
`type`; the remaining fields depend on the protocol. Names are referenced from
[proxy groups](./proxy-groups) and [rules](./rules). A name may not shadow a
built-in (`DIRECT`/`REJECT`/`REJECT-DROP`/`COMPATIBLE`/`PASS`/`PASS-RULE`); a
repeated leaf name is tolerated and the last declaration wins.

```yaml
proxies:
  - name: hk-01
    type: trojan
    server: example.com
    port: 443
    password: "•••"
```

## Built-in proxies

These always exist and need no definition:

| Name | Behavior |
| --- | --- |
| `DIRECT` | Connect straight to the destination, no proxy |
| `REJECT` | Silently close the connection |
| `REJECT-DROP` | Drop packets with no response |
| `COMPATIBLE` | Dial direct, tagged `Compatible` (mihomo compat) |
| `PASS` | As a rule target: skip the rule silently and keep matching |
| `PASS-RULE` | Inside `SUB-RULE` blocks: skip the inner rule; at top level it rejects |

## Common fields

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | — | **Required.** Unique identity |
| `type` | string | — | **Required.** Protocol (below) |
| `dialer-proxy` | string | — | Reach this server *through* another proxy/group (chained dialing). UDP-capable transports (e.g. kcptun's KCP sessions) tunnel their datagrams over the front proxy's UDP association too. Static-config cycles are rejected at load; a cycle that only forms through dynamic provider group membership fails the dial with a named error at 16 hops. Also honoured on provider-sourced nodes and via `override.dialer-proxy` on the provider; the value must name a top-level `proxies:`/`proxy-groups:` entry — provider node names are not valid targets |

Several protocols are gated behind Cargo features (`ss`, `trojan`, `vless`, `vmess`,
`hysteria2`, `snell`, `anytls`). Default builds enable the common set.

---

## Shadowsocks — `ss`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | Hostname or IP |
| `port` | u16 | ✓ | — | 1–65535 |
| `password` | string | ✓ | — | |
| `cipher` | string | ✓ | — | e.g. `aes-256-gcm`, `chacha20-ietf-poly1305` |
| `udp` | bool | | `false` | Enable UDP relay |
| `plugin` | string | | — | `obfs`/`simple-obfs` (behind `ss-obfs`), `v2ray-plugin` (behind `ss-v2ray-plugin`); `gost-plugin`, `shadow-tls`, `restls`, `jls`, `kcptun`, `ech-tls-tunnel` (built-in, no external binary — each behind its same-named Cargo feature: all ship in `full`/default builds, `minimal` ships `ss-obfs` only; enable with `--features <name>`, see the [feature-flags table](https://github.com/madeye/meow-rs/blob/main/docs/specs/cargo-feature-flags.md). A name the build lacks still loads, but the node stays unavailable and every dial through it fails with "not compiled into this build") |
| `plugin-opts` | string \| map | | — | Plugin options |

```yaml
- name: ss-obfs
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  udp: true
  plugin: obfs
  plugin-opts:
    mode: http        # or tls
    host: bing.com
```

`gost-plugin` runs in-process too — a WebSocket transport with optional
TLS and smux. Upstream defaults apply: `host` defaults to `bing.com` and
`mux` to `true` (a fresh smux session per connection; the `gost-plugin`
feature pulls `mux` in, so that default always works).

```yaml
- name: ss-gost
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: gost-plugin
  plugin-opts:
    mode: websocket      # required
    host: cdn.example.com
    path: /ws
    tls: true
    mux: true            # default; smux session per connection
    # headers: {CF-Token: "…"}   # a Host entry also sets the TLS SNI
    # skip-cert-verify: false
    # name-cert-verify: real.example.com
    # fingerprint: "AA:BB:…"   # SHA-256 cert pin (SSL pinning), not uTLS
    # certificate: /path/client.pem   # mTLS — inline PEM or a file path
    # private-key: /path/client.key   # both or neither
```

`certificate`/`private-key` accept inline PEM or a filesystem path
(relative paths resolve against the config home, `-d`). When they name
files, meow re-stats them on every dial and hot-reloads the client
certificate when the contents change — matching upstream's fswatch
behaviour without a watcher. A corrupt or half-written reload is ignored
with a warning: the last known-good pair keeps serving, and the pair is
re-read as soon as either file changes again (any fix bumps mtime,
length, inode, or ctime). Inline PEM values are immutable, as they are
upstream.

`shadow-tls` runs in-process too — a cover-TLS record transport with all
three upstream protocol versions. `host` (cover SNI) and `version`
(1/2/3) are required; `strict-mode: true` refuses non-TLS-1.3 covers.

```yaml
- name: ss-stls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: shadow-tls
  plugin-opts:
    host: cover.example.com   # required — cover server name (TLS SNI)
    version: 3                # required — 1, 2 or 3
    password: "psk"
    # alpn: h2,http/1.1       # default; explicit `alpn:` suppresses the extension
    # strict-mode: false      # v3: fail unless the cover negotiates TLS 1.3
    # skip-cert-verify: false
    # fingerprint: "AA:BB:…"  # SHA-256 cert pin, not uTLS
```

`restls` authenticates the relay inside the TLS `session_id` — the cover
handshake itself is real TLS (tls12 or tls13):

```yaml
- name: ss-restls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: restls
  plugin-opts:
    host: cover.example.com    # required — cover server name (TLS SNI)
    password: "psk"            # required
    version-hint: tls13        # required — tls12 or tls13
    # restls-script: "150?0<1" # optional behavior script (validated at parse)
    # force-tls12: false       # upstream test knob — overrides version-hint to tls12
    # skip-cert-verify: false
    # name-cert-verify: ""     # verify the cert for this name instead of host
    # fingerprint: "AA:BB:…"   # SHA-256 cert pin, not uTLS
```

`jls` authenticates inside a real TLS 1.3 handshake — `ClientHello`/
`ServerHello` `random` carry an AES-256-GCM-sealed credential, so the auth
blob is part of the handshake transcript and no generic TLS stack can
speak it. Post-handshake is a plain TLS record stream (TLS 1.3 only):

```yaml
- name: ss-jls
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: jls
  plugin-opts:
    host: cover.example.com    # required — cover server name (TLS SNI)
    username: "user"           # required — keyed into the auth nonce
    password: "psk"            # required — keyed into the auth key
    # alpn: "h2,http/1.1"      # comma-separated, default shown
```

There is deliberately no `skip-cert-verify`: jls's random authentication
*is* the certificate check — an authenticated server random skips chain
verification (upstream `jlsAuthenticated()`), an unauthenticated one runs
full PKI and then rejects the connection.

`kcptun` tunnels the SS stream through KCP (ARQ over UDP) — crypt
envelope + optional Reed-Solomon FEC + snappy + smux v1, wire-compatible
with `xtaci/kcp-go` (which mihomo's plugin tracks). UDP is relayed via
legacy UDP-over-TCP (`uot`) on a multiplexed session, matching upstream's
forced `UDPOverTCP`:

```yaml
- name: ss-kcptun
  type: ss
  server: 1.2.3.4
  port: 8388
  cipher: aes-256-gcm
  password: "•••"
  plugin: kcptun
  plugin-opts:
    key: "session-key"      # PBKDF2 input — the crypt secret
    crypt: aes              # aes aes-128 aes-192 blowfish twofish cast5
                            # 3des xtea tea xor salsa20 aes-128-gcm none null
    mode: fast              # normal fast fast2 fast3 manual
    conn: 1                 # parallel KCP sessions (round-robin)
    datashard: 10           # FEC data shards (0 → default, as upstream)
    parityshard: 3          # FEC parity shards
    mtu: 1350
    nocomp: false           # true disables the snappy layer
    keepalive: 10           # smux NOP interval seconds
    autoexpire: 0           # session rotation seconds
    # sndwnd rcvwnd sockbuf smuxbuf framesize streambuf
    # nodelay interval resend nc ratelimit dscp scavengettl acknodelay
```

Divergences from upstream: `crypt=sm4` is a hard error (no stable Rust
SM4 crate — a silent AES fallback would never authenticate);
`smuxver != 1` errors (this build speaks smux v1 only);
`scavengettl` is advisory — dead sessions are re-dialed lazily instead
of a scavenge list; an `mtu` that leaves no segment room after envelope
overhead is a hard dial error (upstream ignores `SetMtu` failure and
silently keeps 1400). The KCP core is a vendored `kcp-go` v5.6.72 port —
`acknodelay` and every `nodelay`/`interval`/`resend`/`nc` value behave
exactly as upstream (upstream itself flattens `nodelay` to a bool).

---

## Trojan — `trojan`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | Disable cert validation |
| `udp` | bool | | `false` | Native UDP relay over the TLS tunnel |
| `network` | string | | `tcp` | `tcp` or `ws` |
| `ws-opts` | map | | — | WebSocket options (`network: ws` only) |

For `network: ws`, `ws-opts` supports `path` (default `/`), a string-valued
`headers` map, `max-early-data` (default `0`, capped at 2048), and
`early-data-header-name` (default `Sec-WebSocket-Protocol`). The HTTP `Host`
defaults to the explicit non-empty `sni`, then to `server`; set
`headers.Host` to override it. TLS ALPN defaults to `http/1.1` on this
transport.

```yaml
- name: trojan-wss
  type: trojan
  server: edge.example.com
  port: 443
  password: example-password
  sni: tls.example.com
  network: ws
  ws-opts:
    path: /trojan
    headers:
      Host: cdn.example.com
```

Early data stays disabled by default. Enabling it places Trojan bytes in an
HTTP upgrade header, where TLS-terminating intermediaries can log a password
digest. Stock mihomo inbound also omits the `Sec-WebSocket-Protocol` echo
required for the default early-data mode; use `max-early-data: 0` with that
combination. Trojan gRPC and the V2Ray HTTPUpgrade modes are not implemented.

---

## VLESS — `vless`

The most feature-rich protocol: TLS, REALITY, XTLS-Vision flow, and five transports.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `uuid` | string | ✓ | — | User UUID (dashed or hex) |
| `udp` | bool | | `false` | UDP relay |
| `tls` | bool | | `false` | Enable TLS |
| `servername` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `alpn` | list | | `[]` | e.g. `[h2, http/1.1]` |
| `network` | string | | `tcp` | `tcp` · `ws` · `grpc` · `h2` · `httpupgrade` |
| `client-fingerprint` | string | | — | uTLS profile (required for REALITY, where it shapes the ClientHello — see below). Omitted = inherit `global-client-fingerprint` |
| `flow` | string | | — | `xtls-rprx-vision` (needs `network: tcp` + TLS or REALITY, and the `vless-vision` feature) |
| `encryption` | string | | `none` | Must be `none`/empty |
| `reality-opts` | map | | — | REALITY config (see below) |
| `ech-opts` | map | | — | Encrypted Client Hello (see below) |

`mux` is parsed but not implemented (warn + ignore). The deprecated flows
`xtls-rprx-direct` / `xtls-rprx-splice` are a hard error.

**REALITY** (`reality-opts`):

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `public-key` | string | ✓ | Base64url X25519 public key (32 bytes) |
| `short-id` | string | | Hex, ≤ 8 bytes (zero-padded) |
| `support-x25519mlkem768` | bool | | Default `false`. Offer an X25519MLKEM768 key share ahead of X25519. **Required by Xray REALITY servers ≥ 26.9.8** (they divert a hello without it to `dest`) |

```yaml
- name: vless-reality
  type: vless
  server: 1.2.3.4
  port: 443
  uuid: 00000000-0000-0000-0000-000000000000
  tls: true
  flow: xtls-rprx-vision
  client-fingerprint: chrome
  reality-opts:
    public-key: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    short-id: "0123abcd"
```

meow reports a `ClientVer` tracking a current Xray release (26.10.31). A
server pinning `maxClientVer` below that — or `minClientVer` above it —
diverts the handshake to `dest`; the dial then fails with a REALITY
authentication error rather than silently connecting to the wrong target.

### Transport options

These sub-blocks apply to VLESS (and, where noted, VMess or Trojan) when `network` selects them:

- **`ws-opts`** — `path` (default `/`), `headers` map (`Host` defaults to server addr
  for VLESS/VMess, and to the effective SNI for Trojan), `max-early-data`,
  `early-data-header-name`.
- **`grpc-opts`** — `grpc-service-name` (default `GunService`).
- **`h2-opts`** — `path` (default `/`), `host` list (authorities, must be non-empty).
- **`http-upgrade-opts`** — `path` (default `/`), `host`, extra `headers`.

```yaml
- name: vless-ws-tls
  type: vless
  server: example.com
  port: 443
  uuid: 00000000-0000-0000-0000-000000000000
  tls: true
  network: ws
  ws-opts:
    path: /ray
    headers:
      Host: example.com
```

### ECH (`ech-opts`)

Encrypted Client Hello, available with the BoringSSL backend (`boring-tls` feature):

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enable` | bool | `false` | Turn ECH on |
| `config` | string | — | Base64 ECH config; auto-fetched from DNS HTTPS/SVCB records if omitted |

---

## VMess — `vmess`

AEAD VMess outbound (legacy `alterId` header mode is gone — `alterId` is coerced to 0).

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `uuid` | string | ✓ | — | |
| `cipher` | string | | `auto` | `auto` · `aes-128-gcm` · `chacha20-poly1305` · `none` (`zero` errors) |
| `udp` | bool | | `false` | |
| `tls` | bool | | `false` | |
| `servername` | string | | server addr | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `alpn` | list | | `[]` | |
| `network` | string | | `tcp` | `tcp` or `ws` |
| `client-fingerprint` | string | | — | uTLS profile |
| `ws-opts` | map | | — | Same as VLESS |

---

## Hysteria2 — `hysteria2`

QUIC-based, with Salamander or Gecko obfuscation and port hopping.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | — | TLS SNI |
| `skip-cert-verify` | bool | | `false` | |
| `udp` | bool | | `true` | |
| `up` / `down` | string \| u64 | | `0` | Bandwidth, e.g. `"30 Mbps"` |
| `obfs` | string | | — | `salamander` or `gecko` |
| `obfs-password` | string | | — | Required when `obfs` is set |
| `obfs-min-packet-size` | u16 | | `512` | Gecko only: smallest padded handshake datagram, in bytes |
| `obfs-max-packet-size` | u16 | | `1200` | Gecko only: largest padded handshake datagram, at most `2048` |
| `ports` | string | | — | Port-hop set, e.g. `443`, `443-445`, `all` |
| `hop-interval` | string \| u64 | | — | Seconds, e.g. `5` or `5-30` |
| `fingerprint` | string | | — | Pinned cert SHA-256 (hex or base64) |
| `fast-open` | bool | | `true` | |
| `alpn` | string \| list | | `[h3]` | Only `h3` |

Server-side / unsupported options (`certificate`, `private-key`, `ech-opts`, `cwnd`,
`udp-mtu`, …) are hard errors.

---

## Snell — `snell`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `psk` | string | ✓ | — | Pre-shared key |
| `version` | u64 \| string | | `4` | `3`, `4`, or `5` (`v3`/`v4`/`v5` accepted) |
| `udp` | bool | | `false` | UDP-over-TCP |
| `reuse` | bool | | `false` | Connection pool (v4/v5) |
| `obfs-opts` | map | | — | `mode`: `off`/`http`/`tls`; `host` (default server addr) |

---

## AnyTLS — `anytls`

Obfuscated-TLS outbound (requires the `anytls` feature).

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `password` | string | ✓ | — | |
| `sni` | string | | — | |
| `skip-cert-verify` | bool | | `false` | Ignored when `fingerprint` or `name-cert-verify` is set |
| `fingerprint` | string | | — | Pinned cert SHA-256 of the DER (hex, `:` separators and case optional). A leaf match is the identity; a CA match verifies the leaf under it plus the name |
| `name-cert-verify` | string | | — | Verify the certificate for this name instead of `sni` (SNI unchanged) |
| `client-fingerprint` | string | | — | uTLS profile shaping the ClientHello (`none` = default) |
| `alpn` | list | | — | ALPN protocols, offered in order |
| `udp` | bool | | `false` | Enable UDP relay (sing-box udp-over-tcp v2) |

Unsupported mihomo options: an enabled `ech-opts` and `certificate` /
`private-key` (client certificate) are refused at config load, since
ignoring them would send the SNI in the clear or skip client auth
(`ech-opts: {enable: false}` is accepted). `shadow-tls-opts`, `restls-opts`,
`jls-opts`, `client-metadata`, `idle-session-check-interval`,
`idle-session-timeout`, `min-idle-session` and `disable-reuse` are ignored
with a load-time warning naming them.

---

## HTTP — `http`

HTTP CONNECT outbound, optionally over TLS with basic auth.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `tls` | bool | | `false` | HTTPS (CONNECT over TLS) |
| `skip-cert-verify` | bool | | `false` | |
| `username` / `password` | string | | — | Basic auth (must be set together) |
| `headers` | map | | — | Extra headers on the CONNECT request |

---

## SOCKS5 — `socks5`

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `server` | string | ✓ | — | |
| `port` | u16 | ✓ | — | |
| `tls` | bool | | `false` | SOCKS5 over TLS |
| `skip-cert-verify` | bool | | `false` | |
| `username` / `password` | string | | — | Auth (must be set together) |
| `udp` | bool | | `false` | UDP ASSOCIATE (QUIC/HTTP3) |

---

## Direct — `direct`

A configurable direct outbound. Useful to pin specific DNS servers for a route.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `dns` | string \| list | | — | Per-proxy DNS servers as `IP:port`, e.g. `192.168.1.1:53` |

---

## Rematch — `rematch`

A control outbound, not a transport: it carries no `server`/`port` and never
opens a socket. When a [rule](./rules#rematch-routing) selects it, the flow
re-enters the rule scan with the named fields applied.

| Field | Type | Required | Default | Notes |
| --- | --- | --- | --- | --- |
| `target-rematch-name` | string | * | — | Stamps the flow's `rematchName` marker — what `REMATCH-NAME` rules compare. `""` clears the marker |
| `target-sub-rule` | string | * | — | Makes the named `sub-rules:` block the active list. `""` returns to the top-level rules |

\* At least one of the two is required. Omitted or `null` leaves the
corresponding field unchanged; strings are used verbatim (quote numbers).
`udp:` and socket options are ignored, and `dialer-proxy` is rejected — there
is no connection to carry it.

```yaml
- name: inspect
  type: rematch
  target-rematch-name: stage1
  target-sub-rule: second-pass
```

---

## Traffic masks — `finalmask`

`finalmask` is Xray's `streamSettings.finalmask` block: a stack of obfuscation
layers that sit directly on the socket (TCP) or on every QUIC datagram (UDP).
The block is copied from an Xray config as is. Keys *inside* `finalmask` keep
Xray's camelCase spelling (`quicParams`, `packetSize`, `allowedSourceIPs`);
only the proxy's own keys are kebab-case as in mihomo.

```yaml
proxies:
  - name: vless-masked
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
    tls: true
    finalmask:
      tcp:
        - type: fragment
          settings: { packets: tlshello, lengths: ["10-20"], delays: ["1-2"] }
        - type: sudoku
          settings: { password: "change-me" }
```

`tcp:` and `udp:` are lists of `{type, settings}` entries (`settings` is
optional). `quicParams:` is a mapping. These three are the only keys.
`type` is matched without regard to case, as in Xray (`noise`, `Noise` and `NOISE` are the same); padding spaces are an error.

### Which outbounds take it

| Outbound | `finalmask.tcp` | `finalmask.udp` | `quicParams` |
| --- | --- | --- | --- |
| `ss`, `http`, `socks5`, `direct` | yes | **error** (TCP only) | **error** |
| `vless` with `network: tcp`/`ws`/`grpc`/`h2`/`httpupgrade`, or `xhttp` over TCP | yes | **error** | **error** |
| `vless` with `network: xhttp` + `alpn: [h3]` + `tls: true`, no `reality-opts` (HTTP/3) | **error** | yes | yes |
| `hysteria2` | **error** (UDP only) | yes | yes |
| `xhttp-opts.download-settings` | by its own transport, same two rows as `vless` | | |

Every other type (`anytls`, `trusttunnel`, `snell`, `wireguard`, …) has no
`finalmask`; the key is reported as an unknown key. A mask the connection could
never use is an error, not a silent no-op: `finalmask.tcp` on Hysteria 2 or
`finalmask.udp` on a TCP-only VLESS is refused with a message that names the
fix. For `network: xhttp`, `alpn: [h3]` alone is not enough: without
`tls: true` or with `reality-opts` the connection stays on TCP and the UDP
masks would never run. The download connection of `xhttp-opts.download-settings`
(also inside `extra`) can carry its own `finalmask` and is checked the same way.

### Validation

A `finalmask` is checked when the proxy is loaded, before any adapter is
built. It follows the policy of every other bad proxy key: the proxy is kept
out of service (the name stays bound to an unavailable node, so a rule or group
naming it never silently falls through to `DIRECT`) and the reason is logged
as `proxies: '<name>' failed to parse (<proxy type>[<name>]: finalmask…)`.
With `strict: true` the same defect refuses the whole config.

Checked: the block is a mapping with only `tcp`/`udp`/`quicParams`; each list
holds objects with a string `type` that exists for that list and an object (or
absent) `settings`; each mask's own settings; the position rules below;
`quicParams` field by field (ranges, units, congestion rules); `udphop`
settings; a top-level `obfs:` on Hysteria 2 beside a `salamander` mask
(the mask would be ignored). Unknown keys *inside* `quicParams` are logged
and ignored, as Go Xray does.

### TCP masks

`finalmask.tcp` is a list; the **first** entry is innermost (next to the
payload), the **last** is next to the socket, as in Xray. `fragment` splits
what finally goes to the socket and is the same layer as the proxy-level
`tls-fragment:` key (a node may use either). On VLESS the masks sit under TLS
and REALITY, i.e. they wrap the raw TCP connection.

| `type` | Settings | What it does |
| --- | --- | --- |
| `fragment` | `packets` (`tlshello` or a range such as `1-3`), `lengths`/`length`, `delays`/`delay` (ms), `maxSplit` | Splits the first writes into small segments with pauses (anti-DPI). Accepted more than once, but only the first entry is applied. A proxy-level `tls-fragment:`/`fragment:` key wins over it |
| `header-custom` | `clients`, `servers`, `errors`: lists of item sequences (see below) | A scripted multi-round handshake before the payload: the client writes `clients[i]`, reads `servers[i]`, and so on |
| `proxy-protocol` | `version`: `1` or `2` (default `2`) | Writes one HAProxy PROXY header before the first payload byte. At most once, and it must be the **last** entry (it goes on the wire first and unmasked); `filter` may follow it |
| `noise` | `noise`: items `{type, packet, rand, randRange, delay}` | Raw bytes written before everything else, then the stream continues. TCP noise needs a **fixed length** (a `packet`, or `rand: N`) because the peer strips it by length |
| `header/http` | `host` (default `www.example.com`), `path` (`/`), `method` (`GET`) | A fake HTTP/1.1 request preamble; the server skips up to the blank line |
| `header/dns` | `domain` | A fake DNS query preamble (2-byte length prefix) |
| `filter` | `allowedSourceIPs`, `blockedSourceIPs` (lists of IPs/CIDRs) | Allow/deny by peer address. Only acts on inbounds, so it does nothing on a client outbound; accepted and harmless anywhere in the list |
| `sudoku` | `password`, `ascii` (`entropy` default, `ascii`), `customTable`/`customTables`, `paddingMin`, `paddingMax` | Sudoku-grid byte encoding of the stream |
| `realm` | `url` (`realm://token@host[:port]/id`, or `realm+http://`), `stunServers`, `ipMode` | Punch-packet preamble derived from the token and id |
| `xmc` | `hostname`, `password`, `profiles[]` (`username`, `uuid`, `texturesValue`, `texturesSignature`) | Minecraft login handshake, then AES-128-CFB8 framed data |

```yaml
finalmask:
  tcp:
    - type: fragment
      settings: { packets: tlshello, lengths: ["10-20", "100-200"], delays: ["1-2", "4-8"], maxSplit: 4 }
    - type: header-custom
      settings:
        clients:
          - - { type: str, packet: "HELLO" }
        servers:
          - - { type: str, packet: "WORLD" }
    - type: sudoku
      settings: { password: "change-me", ascii: ascii, paddingMin: 10, paddingMax: 30 }
```

Ordering for `header-custom`: what a `header-custom` at position *k* writes
goes through the codecs (`sudoku`, `realm`, `xmc`) at positions after *k* only,
so `[header-custom, sudoku]` sends the header sudoku-encoded and
`[sudoku, header-custom]` sends it raw. `noise`, `header/http`, `header/dns`
and `proxy-protocol` are always raw and first on the wire, wherever they are
listed.

#### `header-custom` items

A sequence is a list of items; each item sets exactly one of:

| Item key | Meaning |
| --- | --- |
| `packet` + `type` | Fixed bytes. `type`: `str`, `hex`, `base64`, or `array` (a list of byte values; also the default) |
| `rand: N` (+ `randRange: "0-255"`) | `N` random bytes, each within the byte range |
| `reuse: name` | Bytes saved earlier by an item with `capture: name` |
| `transform: {op, args}` | A computed value: `concat`, `slice`, `be16`/`be32`/`le16`/`le32`/`le64`, `xor16`/`xor32`, `pad`, `truncate`, `add`/`sub`/`and`/`or`/`shl`/`shr`. An argument is `{bytes, type}`, `{u64}`, `{reuse}`, `{metadata}` or a nested `{transform}` |
| `delay: "ms"` (TCP only) | Pause after the item |

`capture: name` stores the item's bytes (or what the peer sent in that slot)
for later `reuse`, which is how a DNS-like header echoes a random id. Values
and variables are bounded (1 MiB; 256 variables) and `transform` nests at
most 32 deep. UDP uses `client`/`server` item lists and `mode: prefix`
(default) or `standalone` (see UDP).

### UDP masks

`finalmask.udp` wraps every datagram of the QUIC connection (Hysteria 2, VLESS
xhttp over HTTP/3). **The last entry is closest to the wire.** Datagrams are
sealed first entry first and opened last entry first.

| `type` | Settings | What it does |
| --- | --- | --- |
| `header-custom` | `mode` (`prefix` default, or `standalone`), `client`, `server`: item lists (see above) | `prefix`: every datagram gets the client/server items in front, matched and stripped on read. `standalone`: one handshake per peer, then raw datagrams |
| `mkcp-legacy` | `header` (`srtp`, `utp`, `wechat`, `dtls`, `wireguard`, `dns`), `value` | Xray's mKCP header/obfuscation dispatcher: with `header` a fake-protocol header (`value` is the domain for `dns`); with only `value` AES-128-GCM keyed by it; with neither the FNV/XOR "original" scrambler |
| `mkcp-original` | none | The FNV-1a + length + XOR cascade scrambler (alias of an empty `mkcp-legacy`) |
| `mkcp-aes128gcm` | `password` | SHA-256 of the password keys AES-128-GCM per datagram (authenticated) |
| `header-srtp`, `header-utp`, `header-wechat`, `header-dtls`, `header-wireguard` | none | Fake RTP/uTP/WeChat/DTLS/WireGuard header in front of each datagram |
| `header-dns` | `domain` | Fake DNS message header |
| `noise` | `noise`: items, `reset` | Extra junk datagrams sent ahead of real ones, see below |
| `salamander` | `password` (at least 4 bytes), optional `packetSize` | Hysteria 2 Salamander obfuscation; `packetSize` (for example `"512-1200"`, max `2048`) switches to **Gecko** (handshake fragmentation and padding). Only on `hysteria2`; mutually exclusive with the top-level `obfs:` key |
| `sudoku` | as TCP | Per-datagram Sudoku encoding |
| `xdns` | `domains[]` (`names`, `lenLimit`, `labelLimit`, `types`, `edns0`), `extraPoll` | Each datagram framed as a DNS message with a base32 subdomain and TXT/A/AAAA/CNAME records |
| `xicmp` | `ips`, `dgram` | Each datagram framed as an ICMP echo with an RFC 1071 checksum. Must be the last entry |
| `realm` | as TCP | Punch-packet filter/generator |
| `xmc` | as TCP | AES-128-CFB8 over Minecraft-style framing |
| `udphop` | `mode`, `interval`, `remoteIPs`, `remotePorts` | Client-side port/IP hopping, see below. Must be the last entry |
| `filter` | `allowedSourceIPs`, `blockedSourceIPs` | As TCP |

Ordering rules enforced at load: `udphop` and `xicmp` must be the last entry
(`xicmp` and `udphop` cannot both be present); at most one `salamander` and one
`udphop`; after a `salamander` only `filter` and `udphop` may follow, so put
`salamander` last (or just before `udphop`); a Gecko `salamander` (with
`packetSize`) can only be combined with `filter` and `udphop`, no other layer.
`udphop` is client-only.

```yaml
- name: hy2-masked
  type: hysteria2
  server: example.com
  port: 443
  password: secret
  sni: example.com
  finalmask:
    udp:
      - type: noise
        settings:
          reset: "30-60"
          noise:
            - { type: str, packet: "GET / HTTP/1.1" }
            - { type: exp, packet: "<b 0d0a0d0a><t><r 24><rc 20-40><rd 8><c><n>" }
      - type: header-srtp
      - type: salamander
        settings: { password: "obfs-pass" }
    quicParams:
      congestion: bbr
      maxIdleTimeout: 60
```

#### UDP `noise`

`reset` (seconds, a number or `"min-max"`) is an idle timer per peer: the noise
goes out before the first datagram and again after the peer was quiet for
`reset`; without it the noise is sent once. Each item is one datagram:

- `{ type: str|hex|base64|array, packet: ... }`: fixed bytes;
- `{ rand: "50-100", randRange: "0-255" }`: random bytes of a random length;
- `{ type: exp, packet: "<expression>" }`: a new packet at every send;
- `delay: "ms"` pauses after the item. An item may not set both `packet` and `rand`.

`exp` expressions are a sequence of tags, whitespace allowed around and inside
tags, tags in lower case only:

| Tag | Expands to |
| --- | --- |
| `<b 0d0a0d0a>` | fixed bytes in hex (at least one byte; a `0x` prefix is allowed) |
| `<r 24>` / `<r 8-32>` | random bytes (size drawn at every send, `0..=65535`) |
| `<rc 20-40>` | random ASCII letters |
| `<rd 8>` | random ASCII digits |
| `<t>` | Unix time in seconds, 4 bytes big endian |
| `<c>` | counter, 4 bytes big endian, starts at 1 per mask |
| `<n>` | 8 random bytes |

Xray's Lua `noise.script` is **not** supported: a non-empty `script` is
refused at load.

#### `udphop`

```yaml
- type: udphop
  settings:
    mode: intervalLocal            # intervalLocal | intervalRemote | perConnRemote, comma separated
    interval: "10-30"              # seconds, at least 5, default 30
    remoteIPs: ["203.0.113.0/28"]  # used by the *Remote modes
    remotePorts: "20000-30000,443" # used by the *Remote modes
```

`intervalLocal` opens a new local UDP socket every interval, `intervalRemote`
also picks a new remote IP/port every interval, `perConnRemote` picks them once
per connection. The `*Remote` modes make the server see a different port, so
the server must listen on the whole `remotePorts` set and `remoteIPs`: that is
the operator's server-side setup, crust only ships the client. `udphop`
applies to the client only.

### `quicParams`

QUIC tuning for the connection under `hysteria2` and VLESS xhttp over HTTP/3.
Key names are Xray's. Every key is optional; unset means "the transport's
default".

| Key | Values and limits |
| --- | --- |
| `congestion` | `reno`, `bbr`, `brutal`, `force-brutal`. Default `brutal` on Hysteria 2 (the rate is negotiated with the server; BBR when there is none), `bbr` on xhttp. `brutal` is refused on xhttp/HTTP/3 (use `force-brutal`, `bbr` or `reno`); `force-brutal` needs `brutalUp` |
| `bbrProfile` | `conservative`, `standard` (default), `aggressive` |
| `brutalUp`, `brutalDown` | Bandwidth, number of bits per second or a string with a unit (`"100 mbps"`, `"20 mb"`, `"1g"`); units are decimal, `mb` means megabit like `mbps`. At least 65536 bytes/s (about 524 kbps) when set |
| `brutalDisableLossCompensation` | bool |
| `initStreamReceiveWindow`, `maxStreamReceiveWindow`, `initConnectionReceiveWindow`, `maxConnectionReceiveWindow` | Bytes, each at least `16384` when set |
| `maxIdleTimeout` | Seconds, `4`..`120` |
| `keepAlivePeriod` | Seconds, `2`..`60` |
| `maxIncomingStreams` | At least `8` |
| `disablePathMTUDiscovery`, `disableGSO`, `disableStatelessReset`, `disableChromeParrot`, `debug` | bool. The client mimics Chrome's QUIC ClientHello and transport parameters by default (which also pins the idle timeout, initial windows and stream limit to Chrome's values); `disableChromeParrot: true` turns that off |
| `udpHop` | `ports` (`"20000-50000,443"`), `interval` (seconds, at least 5, default 30). Documented by Xray but ignored by Xray's own loader; checked here for shape only |

```yaml
finalmask:
  quicParams:
    congestion: force-brutal
    brutalUp: "100 mbps"
    brutalDown: "200 mbps"
    maxIdleTimeout: 60
    keepAlivePeriod: 10
```

Key names inside `quicParams` match case-insensitively and an unknown key is
logged and ignored (as in Xray); a wrong *value* is an error.

### Interop with Xray

The masks come from the shared `xcommon` crate that xrust also uses. What was
checked against real Xray-core (differential tests in `crates/meow-abi`):

| Wire-compatible with Xray | Notes |
| --- | --- |
| TCP `fragment`, `sudoku`, single-round `header-custom`, `proxy-protocol` | `[sudoku, header-custom]` order only: in `[header-custom, sudoku]` Xray encodes the header with sudoku but crust writes it raw. `proxy-protocol` must be the last entry here (Xray also accepts it earlier, encoded by later masks) |
| UDP `mkcp-legacy` (all headers, AES), `header-custom` (prefix mode), `sudoku`, `noise`, `salamander`/Gecko | |
| `quicParams`, `udphop` settings validation | Same rules and messages as Xray's loader |

| xrust/crust only (Xray has no such mask) | |
| --- | --- |
| TCP `noise`, `header/http`, `header/dns`, TCP `realm` | Use them only against xrust or crust servers |
| UDP aliases `mkcp-original`, `mkcp-aes128gcm`, `header-srtp`/`-utp`/`-wechat`/`-dtls`/`-wireguard`/`-dns` | Same bytes as the matching `mkcp-legacy` form |

| Simplified, **not** wire-compatible with Xray | |
| --- | --- |
| `xmc` (TCP and UDP) | No padding presets or real key exchange |
| `xdns`, `xicmp` | One datagram per DNS/ICMP message, not Xray's full DNS/ICMP tunnel |
| `realm` | Only the punch packet matches Xray; there is no STUN or rendezvous |
| UDP `header-custom` `mode: standalone` | crust frames every datagram; Xray does a one-off handshake |
| Multi-round TCP `header-custom` | Works between crust/xrust; not tested against Xray |

Other differences from Xray: `"servers": null` in a TCP `header-custom` is an
error here; a `salamander` password under 4 bytes is refused at load (Xray
refuses it at dial time); an empty UDP `noise` item is not sent.

### Not supported

- Lua `noise.script` in UDP `noise` (refused at load).
- Server-side roles: `finalmask` is read from `proxies:` only. Listeners and
  inbounds take no `finalmask`, so `filter` has nothing to act on, and the
  server parts of `udphop` (`intervalRemote` / `perConnRemote` need a server
  that listens on the hop ports and addresses) must be provided by the
  server (xrust/Xray).
- `finalmask` on `trojan`, `vmess`, `anytls`, `trusttunnel`, `snell` and
  `wireguard` nodes.



## TLS & privacy features

Across the TLS-capable protocols meow-rs supports:

- **BoringSSL** is the TLS backend for every protocol.
- **uTLS fingerprinting** via `client-fingerprint` — Chrome, Firefox, Safari, iOS,
  Android, Edge — to evade TLS fingerprint detection.
- **REALITY** for VLESS (see above). Its ClientHello follows `client-fingerprint`
  too: `chrome` (Chrome 120), `firefox` (Firefox 120), `safari` (Safari 16),
  `ios` (iOS 14), `edge` (Edge 85) or `random` set the cipher list, extension
  set and order, GREASE and padding. REALITY is TLS 1.3-only, so `android`
  (OkHttp's TLS 1.2 hello) and any other name fall back to `chrome` with a
  warning.
- **ECH (Encrypted Client Hello)** with DNS-sourced configs (HTTPS/SVCB records).

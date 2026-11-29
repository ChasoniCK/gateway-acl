# Using this with sing-box

gateway-acl can either use a sing-box route managed elsewhere or build its
subscription-owned outbounds from the panel. The installer puts sing-box on the
host, 1.12 or newer. That is where `action: sniff`, the typed `dns.servers`
entries and `default_domain_resolver` arrived, and where the older forms stopped
working, and the distributions still ship 1.8 to 1.10. The running panel never
installs anything; it reports what is missing. This page records the things that
actually bite when the two run on the same host, learned from a working setup
rather than from documentation.

No credentials, server addresses or subscription links belong in this
repository, and none are here. Links and cached subscription bodies are
owner-only files in `/etc/gateway-acl/tunnels/`. The browser receives only
names, node counts and safe status codes.

## The shape of the setup

A Linux host on the LAN runs sing-box with a `tun` inbound and
`auto_route` / `auto_redirect` / `strict_route` enabled. Other devices set that
host as their default gateway by hand, and the router is not touched at all.
`net.ipv4.ip_forward` is 1.

```
router ──┬── gateway host (sing-box + gateway-acl)
         ├── phone      → gateway = this host
         ├── desktop    → gateway = this host
         └── everything else → straight through the router
```

The cost of this shape is worth stating: when the gateway host is off, the
switched devices have **no internet at all**, not merely no VPN.

## auto_redirect does intercept transit traffic

It is easy to assume the tunnel only captures traffic originating on the host.
It does not. With `auto_redirect`, TCP, UDP and DNS hijacking all apply to
forwarded traffic from other machines. The journal shows the full chain for one
session, correlated by the id in brackets:

```
[1673014949] inbound/tun[tun-in]: inbound redirect connection from 192.168.1.50:61843
[1673014949] inbound/tun[tun-in]: inbound connection to 17.188.180.147:443
[1673014949] outbound/vless[node]: outbound connection to 17.188.180.147:443
```

`inbound redirect connection` is TCP from a LAN client, `inbound packet
connection` is UDP.

The practical consequence for gateway-acl: because the redirect happens in
`prerouting`, an ACL in the `forward` chain would see almost nothing. Hence
priority `raw`, which runs first. See [design.md](design.md).

## Do not give clients the gateway's own IP as DNS

Point clients at a public resolver (`1.1.1.1`). Two separate reasons:

- sing-box on Linux does not intercept DNS addressed to the host's own
  interfaces, so it bypasses `hijack-dns`.
- DNS aimed at the router never passes through the gateway at all.

On Windows, leave DNS-over-HTTPS **off**. Otherwise the query leaves as ordinary
TCP to `1.1.1.1:443` and misses the hijack entirely.

## TUN address ranges

If you exclude private ranges from the tunnel via `route_exclude_address`, do not
include the range the TUN interface itself lives in. A TUN at `172.19.0.1/30`
falls inside `172.16.0.0/12`, and excluding that breaks the tunnel.

## Matching happens by IP, not only by name

Checking whether a domain is covered by a rule-set is not enough. Look at where
it resolves. Domains can be absent from every list while their addresses are
covered, so traffic is tunnelled anyway. Verify with the address, not the name:

```bash
sing-box rule-set match -f binary ruleset.srs 93.184.216.34
```

The `-f binary` flag is required for compiled `.srs` files; without it the
command fails with `invalid character 'S'`.

## A connection that opens quietly loses its domain

A routing rule that matches on domain needs one, and for a forwarded connection
the domain comes from sniffing the TLS ClientHello. The sniffer gives up after
**300 ms**. A client that opens the socket ahead of time and says nothing
therefore gets routed with no domain at all. Only the address is left to match
on, and a domain list, however correct, is inert for that connection.

The same destination, twice, one second apart:

```
[3950739284   0ms] inbound connection to 185.206.27.17:443
[3950739284 301ms] outbound/direct[direct]:  185.206.27.17:443   ← socket held silent
[1585253673   0ms] inbound connection to 185.206.27.17:443
[1585253673   0ms] outbound/vless[node]:     185.206.27.17:443   ← ClientHello at once
```

The duration on the `outbound` line is the tell. A little over 300 ms means the
sniffer timed out, not that the route was slow.

This is not exotic. Any client that keeps a pool of pre-opened connections
behaves this way. MEGA raises about ten sockets to its storage nodes before it
has even resolved them, so a download runs outside the tunnel while the API,
opened on demand, runs inside it. The service then sees one session arriving
from two different addresses and stalls.

Route such a service by address. Raising the global sniff timeout also works and
is one line, but every silent connection on the host pays it, SSH included.

## A direct outbound with no interface loops UDP against the tun

Symptom: sing-box at 300–400 % CPU on an idle gateway, no warning in the
journal, and traffic that works normally the whole time. Nothing about it is
visible from the outside, because none of that load reaches the wire.

```
tun0  tx  355 000 pkt/s   22 MB/s     ← the kernel handing them to sing-box
eno1  tx       39 pkt/s   14 kB/s     ← nothing leaves the host
Udp:OutDatagrams  335 471/s           ← all of it generated locally, 66 B per packet
```

A UDP session routed to a `direct` outbound gets an unbound socket. Its packets
match the tun's own route table (`0.0.0.0/5 … 224.0.0.0/3 via tun0 table 2022`),
so they go back into `tun0`, where sing-box reads them and hands them to the same
session again. No new connection is ever opened, so nothing is logged and the
loop is silent. The aggregate settles at whatever a single tun reader can manage
and stays there until the process is restarted.

Two commands separate this from real traffic:

```bash
grep -c . /proc/net/udp        # ≈ one socket per live direct UDP session
awk '/tun0|eno1/' /proc/net/dev
```

A tun transmitting hundreds of thousands of packets a second while the uplink is
idle is the whole diagnosis. To confirm which outbound is at fault, send one
datagram to an address that routes `direct` and watch the socket count: it goes
up by one and stays. The same test against a proxied address adds no socket at
all, because UDP through `vless` never touches a local socket. That is why only
`direct` loops.

The fix is to bind the direct outbound to the uplink, so its packets leave by the
interface instead of by the route table:

```json
{ "type": "direct", "tag": "direct", "bind_interface": "eno1" }
```

`"route": { "auto_detect_interface": true }` does the same without naming the
interface and survives a move to another uplink. Upstream report, closed as stale:
[#4086](https://github.com/SagerNet/sing-box/issues/4086).

## Measurement traps

Each of these produced a confidently wrong conclusion at some point:

- **`curl` proves nothing about an application's connections.** It sends the
  ClientHello immediately, so it is always sniffed and always routed by domain.
  The application next to it may be taking the opposite route for the same host.

- **`connect()` through a TUN always succeeds in a few milliseconds**, even when
  the upstream is unreachable, because the local handshake completes
  immediately. Measure with real transfer: `curl --max-time`.
- **`/tmp` is cleared on reboot.** A check that greps the output of a command
  reading a vanished file sees "no match" and reports "everything goes direct".
  Always assert the input exists, and keep one control case with a known result.
- **`journalctl -f` redirected to a file in the background does not flush** and
  yields zero lines. Record a timestamp, run the test, then use
  `journalctl --since`.
- **Measurement window boundaries.** `--since "-5min"` can reach back past a
  service restart. Use
  `systemctl show sing-box -p ActiveEnterTimestamp --value`.

## Sending one device past the tunnel

A device can be let through the gateway without being let into the VPN, with the
`no VPN` button on its row. gateway-acl stamps its packets with an fwmark in
`prerouting` and stops there. Everything after that is sing-box's own doing.

`auto_route` installs a policy rule that sends everything to the tun's table, and
one exception above it for the mark it uses for its own packets. Without that
exception the tunnel's output would be routed back into the tunnel. The same
mark makes its `prerouting` chain return instead of queueing. So a packet
carrying it is routed by `main` and leaves by the uplink. gateway-acl
masquerades it on the way out, so the router answers the gateway and the
download comes back through the counters, rather than straight to the device.

The panel's own node check needs the same mark, for the opposite reason.
`auto_redirect` also takes every connect the host itself makes and accepts it
locally, at once, so an unmarked knock reads 1 ms for every node and finds a
dead one alive. Anything else on the host that has to see the real network
needs it too, or sing-box's `exclude_uid`: a binding to an interface is not
enough, because the redirect does not look at it.

### There are three marks, and two of them are not the one you want

This cost a release to learn. sing-box uses a small block of adjacent numbers,
and the neighbour of the one you want does the exact opposite:

| mark | `ip rule` | in the chain | means |
|---|---|---|---|
| `0x2023` | `fwmark 0x2023 lookup 2022` | — | **into** the tun |
| `0x2024` | `fwmark 0x2024 goto` → `nop` → `main` | `meta mark 0x2024 … return` | **past** the tun |
| `0x2025` | — | `reject with tcp reset` | refused |

`0x2023` is `AutoRedirectInputMark`, and `0x2024` is `AutoRedirectOutputMark`,
the one sing-box puts on its own output. Setting `0x2023` as `vpn_mark` does not
fail loudly: the device is forced *into* the tunnel, past whatever routing rules
would have sent some of its traffic direct, and the panel goes on saying it is
out. The symptom is a device that looks more tunnelled than before.

**So read the mark off the host rather than trusting a number in a document**,
this one included. The block has moved between versions:

```bash
ip rule
```

```bash
nft list table inet sing-box | grep -i 'meta mark'
```

Look for the rule that leads to `main` (wg-quick writes it inverted, as
`not fwmark 51820 lookup 51820`, which comes to the same thing), *not* for the
one naming the tun's own table. Put that number in `config.json` as
`"vpn_mark"`. JSON has no hex, so `0x2024` is written `8228`. `0` removes the
button.

Verify from the device itself, not from the gateway. The panel cannot tell
whether the tunnel honoured the mark, only that it set one. Check **both
protocols, separately**, and this is not a formality: a browser on a dual-stack
network prefers IPv6, so a v6 leak is what every site will report, whatever v4
does.

```bash
curl -4 -s https://api.ipify.org; curl -6 -s https://api6.ipify.org
```

The gateway marks by hardware address exactly so that one rule covers both. If
`-6` still answers with the exit node while `-4` is your own address, the mark
is not reaching the v6 packets. Check that the rule sits above
`meta nfproto != ipv4 accept` in `nft list table inet gwacl`, and that
`ip -6 rule` has the same fwmark exception as `ip rule` does.

Note what this does **not** do: sniffing, DNS hijacking and routing rules inside
sing-box are untouched. A device sent past the tunnel resolves and connects on
its own, so a domain rule-set that was doing the deciding for it no longer
applies to anything it does.

## Subscriptions managed by the panel

Each source added under **Settings → Tunnels** has its own HTTPS link, exclusion
expression and cached body. Several sources may be enabled together.
`singbox_sub.py` converts each with a `sub-<profile-id>-` prefix, and the panel
checks one merged candidate before restarting sing-box. The link and body never
enter catalog JSON or an HTTP response.

Subscription bodies are bounded at 2 MiB. Besides plain/base64 share links,
the converter accepts a single Xray JSON config or an array of configs. It
extracts independent remote outbounds (VLESS, VMess, Trojan, Shadowsocks or
Hysteria) and hands them to Xray without rebuilding their transport settings.
Each becomes a node named by the profile's remarks, with the outbound tag added
when the profile contains several nodes. Provider inbounds, DNS, routing and
logs are never merged into the gateway. Direct, block and DNS outbounds are
ignored; local-file references, Unix socket transports and chained outbounds
are rejected. Socket options, including nested download transports, use the
gateway's own bypass mark and domain resolver strategy.
The panel's reachability probe uses TCP; it does not establish the health of
UDP-only Hysteria connections.

Manual node choices are stored as labels in the private subscription file.
A refresh first matches connection settings without the tag, then falls back
to labels for unmatched nodes. Renaming or inserting a namesake therefore
keeps the old node's choice, while new nodes start enabled. The refreshed
labels are saved through the same commit and rollback path as the body.

The tool owns exactly two things in an existing config: outbounds whose tag
starts with `sub-`, and the member list of the `proxy` group. Everything else,
including `route`, `dns`, `inbounds`, `experimental` and any outbound you wrote
yourself, is copied through unchanged. That is the only reason a config tuned by
hand over months can survive a subscription refresh. Hand-written outbounds are
dropped from the group but never deleted from the file: a route rule may still
name one, and sing-box would refuse to start if it disappeared.

The outer `sub-` prefix is the whole basis of that ownership. Rename such an
outbound and the next refresh will treat it as yours and leave it alone. That is
the supported way to keep a node the subscription has stopped listing.

The VLESS nodes among them are Xray's, behind ports on `127.0.0.1`, wherever
Xray is installed; see "VLESS goes through Xray" below.

The installer only copies and self-tests the converter. It does not fetch a
source, rewrite `/etc/sing-box/config.json` or restart sing-box during an update.
On the first v1.5 start, old `sub.url` and `sub.exclude` files are moved into one
enabled `legacy/no-cache` profile without touching the working config or
service. Its first successful refresh creates the cache and begins panel
ownership.

### Pinning a device to a server

Expand a device row and choose **Device server**. Only enabled, selected nodes
of enabled subscriptions are offered. The device's MAC must be known; the panel
learns it from the same neighbour data used for DHCP tracking. **Automatic**
removes the assignment. VPN bypass is unavailable while an assignment is set.

`devices.json` stores the profile id, a SHA-256 digest of connection parameters
excluding its display tag, and the browser-safe node name. Renaming a node or
inserting a namesake therefore cannot redirect the device to a different server.
Changing connection parameters makes it unavailable until explicitly selected
again. Names, opaque ids and profile names are the only server data sent to the
browser.

The panel owns inline route rule sets tagged `gwacl-device-*` and their route
rules. Their tags include a digest of the saved assignment, so the firewall
can distinguish a committed route from a stale interrupted switch. These source
IPv4 routes precede DNS hijacking, private/direct rules and
the common urltest, except for explicitly configured direct-domain exceptions. An unavailable assignment produces a terminal `reject`;
it never falls through to the shared group. Client DNS packets also follow the
pinned outbound rather than the gateway's common DNS hijack. Server reachability
is not implied by its presence in the picker.

An optional inline rule set `gwacl-direct-domains` contains a single
`domain_suffix` rule for explicit site exceptions. With this set configured,
the panel puts sniffing and a route to the existing `direct` outbound before
source pins. It preserves the set and rebuilds the ordering on every profile
change. The firewall recognises only this exact validated prefix when checking
that the source pin is present. No destination IP bypass is added: unrelated
sites may share the same anti-DDoS address. The ggsel installation also adds a
DNS rule for this set using a dedicated resolver with a direct detour; client
DNS packets otherwise retain their existing routing policy. Safari may need
the tab reloaded to create a new connection after installation.

A separate nftables forward guard permits a pinned client's IPv4 transit only
into explicitly named sing-box TUN interfaces. This remains in force when
sing-box removes its own rules, a subscription is disabled/deleted or a quick
profile replaces it. Forwarded direct traffic is dropped. Pinned MACs also
have IPv6 transit blocked before sing-box interception, and cannot send another
source IPv4 address past the old assignment while DHCP tracking catches up.
Protection is installed before startup reconciliation waits for a backend.
With pinned devices, startup rebuilds and restarts both sing-box and Xray from
saved assignments even when the services report healthy. This also repairs a
torn two-file write or a live Xray SOCKS mapping left from another candidate.
Mismatched routes and in-progress switches block pinned IPv4
in prerouting, before TCP interception as well as before forwarding.
There is still no firewall guarantee before the gateway-acl service starts.
Access addressed to the gateway itself stays available. Traffic sent directly
to the LAN router instead of this gateway remains outside this program's control.

Assignment changes, removal and DHCP moves rebuild the config through the
existing validated backend-switch transaction. A failed candidate restores the
old device file and configs. Restarting the shared backend interrupts existing
connections, including other clients' connections; clients reconnect under the
new assignment. A rename or timer change does not restart it.

### A urltest group always picks the node nearest home

The group is a `urltest`: it fetches `generate_204` through every member and
keeps the quickest. That is the right rule for choosing between two foreign
nodes, and exactly the wrong one the moment the subscription contains a node in
your own country. It is nearest, so it wins every election, and the tunnel exits
where it started. The journal names the winner on every connection, which is the
fastest way to see it:

```
outbound/vless[sub-RU node]: outbound connection to 160.79.104.10:443
```

Nothing in the config can tell where a node is; only the name the provider gave
it can. So every source has an exclusion regular expression, and
`singbox_sub.py --exclude` leaves the matching nodes out of the file altogether,
not merely out of the group, since an outbound nothing points at is one a
hand-written rule can still fall onto.

Two symptoms of a domestic exit, both easy to misread as something else: sites
report the home country while the tunnel is plainly up, and everything blocked
from there stays blocked. A site being *slow* is a node problem; a site being
*geographically wrong* is this.

The expression is worth reading the node list for first. A provider names a node
by where it is **entered**, not by where it leaves. `Россия (Reality)` exits in
Russia, while `Россия через Финляндию` enters in Russia and exits in Finland.
The second kind exists precisely because the direct foreign addresses are what
the ISP blocks, so it is frequently the only kind that connects at all. An
expression matching plain `Росс` takes both and leaves a group whose every
member times out:

```
ERROR outbound/urltest[proxy]: dial tcp 144.31.232.142:443: i/o timeout
```

That line is the tell, and sing-box only ever writes it about its own dial to a
node's server. It is the tunnel reaching outwards, not a client reaching through
it.

Testing this from the gateway is harder than it looks. `auto_route` catches the
host's own traffic too, so `curl` to a node's address is answered by the tunnel
in a fraction of a millisecond and proves nothing about the wire. `--interface`
does not save you either, because `auto_redirect`'s nft rules run before the
routing decision. The journal is the only honest witness.

Do not use a public IP-echo to check where you come out, either. In a config
with split routing it is very likely to be a `direct` destination, and it then
reports the home address no matter how well the tunnel works.

```
INFO outbound/direct[direct]: outbound connection to 34.117.59.81:443   ← ipinfo.io, not proxied
```

### VLESS goes through Xray

```
ERROR outbound/urltest[proxy]: reality verification failed
```

That line, on every connection to every node of a subscription that works in
Happ or v2rayN, is sing-box's Reality client being turned away. Each Reality
handshake carries the client's version in its session id. sing-box writes 1.8.1
there and always has (`common/tls/reality_client.go`, `SessionId[0..2] = 1, 8,
1`, unchanged on the development branch). An Xray server configured with a
`minClientVer` above that does not recognise the client, and answers the way
Reality answers a stranger: it relays the handshake to the site it impersonates,
and sing-box gets that site's real certificate. No other setting changes it. On
the gateway this was found on, 588 connections out of 588 failed that way over
three hours, on both nodes, through the home ISP and through two mobile
operators, with nine uTLS fingerprints. Xray 26.3.27 on the same host, in the
same minute, with the same parameters, connected through all four nodes of the
subscription at 79–120 Mbit/s.

xhttp is the other half. It is Xray's transport and sing-box does not have it,
not in 1.13 and not in the 1.14 betas either: `constant/v2ray.go` lists five
transports (`http`, `ws`, `quic`, `grpc`, `httpupgrade`), and the two pull
requests that added XHTTP were closed unmerged.

So on a host with `xray` on its PATH the panel hands every VLESS node to Xray,
and only VLESS; Shadowsocks stays sing-box's. sing-box keeps everything else it
did: the tun, `auto_redirect`, routing, DNS and the `proxy` group. In the group
each VLESS node keeps its tag, but the outbound behind the tag is now a `socks`
client of one port on `127.0.0.1`, from `20800` up, one per node in config order.
Xray listens there and dials the node. The tags staying put is what keeps the
group, the hand-picked node selection and every route rule naming a node valid.
The same nodes always land on the same ports, so a refresh that changed nothing
writes nothing new.

Xray's config is `/etc/gateway-acl/xray.json`, mode 0600, and entirely the
panel's. It runs as `gateway-acl-xray.service`, which the installer writes and
enables with `ConditionPathExists` on that file. The file exists exactly while
the running sing-box has VLESS nodes, and the panel deletes it when the tunnel
goes off, so it is also the off switch. Every candidate is checked with
`xray run -test` next to `sing-box check` before anything is restarted, and the
tunnel counts as up only while both units are active. A switch that fails rolls
both files back together.

Every socket Xray opens carries the mark sing-box's `auto_redirect` steps aside
for, read off the config it is about to run: the tun's
`auto_redirect_output_mark`, `0x2024` when the tun does not set one. Without it
the tun takes Xray's connection to the node straight back into sing-box. Xray
also resolves a node's domain with its own DNS (`1.1.1.1`, out past the tun with
the same mark), because the system resolver asks sing-box, and sing-box may send
the question into the group, which is Xray waiting for the answer. A tun without
`auto_redirect` gets no mark, and then Xray's traffic is routed like anything
else the host sends. The panel never writes such a config, but it will not stop
you from writing one.

To check a node by hand without the panel or the tun in the way:

```bash
curl --socks5-hostname 127.0.0.1:20800 -sS -o /dev/null -w '%{http_code}\n' https://www.gstatic.com/generate_204
```

`204` is a working node, and unlike most tests on the gateway this one is
honest from the gateway itself: `curl`'s connection is to `127.0.0.1`, which the
tun leaves alone, and the one Xray makes to the node carries the mark.

The installer fetches Xray as root, and the tun takes root's traffic like
anyone else's. On a gateway whose tunnel is down for exactly the reason above,
and whose rules send GitHub into it, the download is the one thing that cannot
work: the first install this was tried on failed at
`dns: exchange failed for api.github.com: reality verification failed`. The
installer then says so and carries on without Xray. Fetch the release as a user
sing-box excludes (`exclude_uid`), or on another machine, check it against the
`.dgst` beside it, put `xray` into `/usr/local/bin` and run the installer again.

A host upgraded with a tunnel already running would otherwise stay on sing-box's
own VLESS for good: a refresh only commits when the nodes change, and an upgrade
does not change them. So on its start the panel moves a running sing-box onto
Xray once, as an ordinary switch: if the new pair does not come up, the old
config is put back and goes on running.

Without Xray nothing changes from 1.6. VLESS stays sing-box's, an xhttp node is
reported by protocol and host and skipped, and nothing this sing-box would
refuse to load is ever written, because a config that will not parse is a
gateway that does not come up:

```
FATAL decode config: outbounds[1].transport: unknown transport type: xhttp
```

### What a 1.13 refuses to start on

Each of these was found by running `sing-box check` against a generated config,
one FATAL at a time, and each is asserted in `singbox_sub.py --selftest` so the
template cannot quietly regress to the older shape:

- The pre-1.12 DNS format (`{"address": "https://1.1.1.1/dns-query"}`):
  *legacy DNS servers is deprecated ... set ENABLE_DEPRECATED_LEGACY_DNS_SERVERS*.
  The shape that works is `{"type": "https", "server": "1.1.1.1"}`.
- No `route.default_domain_resolver`: *missing `route.default_domain_resolver`
  or `domain_resolver` in dial fields*. It names the server that resolves an
  outbound's domain when a connection is dialled.
- `sniff` as an inbound field. Since 1.12 it is a route action, and it is the
  first rule: `{"action": "sniff", "timeout": "300ms"}`. The timeout is not
  decoration; see "A connection that opens quietly loses its domain" above.

A generated fresh config is otherwise the shape at the top of this page: `tun`
with `auto_route`, `auto_redirect` and `strict_route`, DNS hijacked into the
tunnel, `ip_is_private` sent out `direct`, and `direct` bound to the panel's LAN
interface, the `bind_interface` whose absence loops UDP against the tun.

## Where gateway-acl fits

It does not care which tunnel you use. sing-box, WireGuard or plain NAT: as long
as the host forwards traffic, the allowlist works the same way, because it acts
before any of them.

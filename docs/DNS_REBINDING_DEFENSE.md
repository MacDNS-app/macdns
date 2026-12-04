# DNS Rebinding Defense

**Status:** on by default (configurable in Advanced) · **Owner:** Marcus Grando

MacDNS strips private-space addresses out of answers that came from the public resolver path. This
document states what is filtered, how users configure ranges and domain exceptions, how blocked
answers appear in the App, and which internal paths stay strictly fail-closed.

Source of truth:
- Policy metadata and defaults: `rust-resolver/crates/macdns-config/src/policy_metadata.rs`,
  `normalization.rs`
- Runtime filter: `rust-resolver/crates/macdns-resolver/src/rebinding.rs`, driven by
  `ResolverOptions.rebinding` (`config.rs`)

---

## The attack being prevented

A hostile (or hijacked) public authoritative server answers a public name with an address inside the
user's LAN — `192.168.1.1`, `127.0.0.1`, `10.x`. The browser then treats that name as same-origin
with the router admin page, the local Kubernetes API, a printer, or any service that trusts "requests
from the LAN". Same-origin policy protects origins, not IP ranges, so the DNS answer is the whole
exploit. Filtering the answer at the resolver is the standard mitigation (`dnsmasq --stop-dns-rebind`,
Unbound `private-address`, Pi-hole).

## Configurable ranges and domain exceptions

DNS rebinding protection defaults to **on** with **all 8 address ranges blocked** (fail-closed) and
no domain exceptions. The settings live in `state.json` and are edited in **Settings → Advanced**:

- `rebindingProtectionEnabled` (`bool`, default `true`): master toggle for public upstream answers.
- `rebindingBlockedRanges` (`[String]`, default all 8 range IDs in canonical order):
  - `rfc1918_10` — `10.0.0.0/8`
  - `rfc1918_172` — `172.16.0.0/12`
  - `rfc1918_192` — `192.168.0.0/16`
  - `cgnat` — `100.64.0.0/10` (RFC 6598 carrier-grade NAT / Tailscale)
  - `loopback` — `127.0.0.0/8`, `::1`
  - `link_local` — `169.254.0.0/16`, `fe80::/10`
  - `ipv6_ula` — `fc00::/7` (RFC 4193 IPv6 unique-local)
  - `special_use` — `0.0.0.0`, `::`, `255.255.255.255`, RFC 5737 documentation (`192.0.2/24`,
    `198.51.100/24`, `203.0.113/24`), RFC 2544 benchmarking (`198.18/15`), and reserved `240/4`
  - IPv4-mapped (`::ffff:0:0/96`), 6to4 (`2002::/16`), and NAT64 (`64:ff9b::/96`) addresses inherit
    the rule of their embedded IPv4 address.
- `rebindingAllowedDomains` (`[{id, domain, enabled}]`, default `[]`): domains allowed to resolve to
  private addresses over public DNS. Exact entries (`corp.example`) match the domain and all of its
  subdomains. Wildcard entries (`*.plex.direct`) match strict subdomains. Bare public TLDs are
  rejected by validation and ignored fail-closed by the resolver.

Changing any rebinding setting flushes the live DNS cache and removes the persisted cache dump so
newly allowed answers resolve fresh and newly blocked private addresses are evicted immediately.

Anything outside these ranges — including multicast and unusual-but-routable public space — passes.

## How filtering behaves

`filter_rebindable_records_with_policy` applies the active `RebindingPolicy` in the **answer,
authority and additional** sections:

- Blocked A and AAAA records are dropped whole.
- HTTPS and SVCB records lose blocked addresses from `ipv4hint` and `ipv6hint`. An emptied hint key
  is removed. If that key is listed in `mandatory`, the whole record is dropped to preserve the
  record's required parameters.
- Other records are untouched. A CNAME pointing at a private-resolving name survives by design
  (`filter_keeps_cname_untouched`): the client re-queries the target and the filter runs again on
  that answer.
- If anything was stripped, `AD` (authentic data) is cleared.
- If every *useful* answer record was stripped, the response is rebuilt as NODATA (NOERROR + empty
  answer), tagged with EDE 17 (`private-address filter`), **not** cached, and recorded in lookup
  history under route `rebinding` with `block_category = "rebinding"` and `block_rule` naming the
  first stripped address and range (for example `10.0.0.1 (10.0.0.0/8)`).
- A partially filtered answer (at least one useful answer record survived) *is* cached, together with
  its EDE 17 marker.

### Where the filter runs — and where it does not

Applied with user `RebindingPolicy` (public / upstream path):

| Site | File |
| --- | --- |
| Hedge fast path (the normal DoH answer) | `query.rs` `process_hedge_outcome` |
| Background refine winner | `query.rs` |
| Prefetch refill | `query.rs` |
| Cache-dump restore | `cache_persist.rs` `filter_rebinding_for_restore` |

Always strict (ignores user exceptions so internal mechanisms never probe or synthesize private
space):

| Site | File |
| --- | --- |
| Latency-probe candidate list | `probe.rs` (`ip_is_rebindable`) |
| DNS64 AAAA synthesis | `dns64.rs` (`ip_is_rebindable`) |

Not applied — these routes are operator-configured and resolve before the public path:

- **Local Records / DNS overrides** (exact and wildcard), answered locally from `state.json`
- **Forward zones**, resolved through the zone's own resolver
- **Captive-portal forwarding**, while the portal route is active
- **User local zones** and built-in RFC 6303/6761/6762 special-use handling

## Visibility in the App

When all useful answers are stripped by rebinding protection, the lookup is recorded in
`query-history.sqlite` with `route = "rebinding"`, `block_category = "rebinding"`, and `block_rule`
describing the blocked IP and range:

- **Queries → Summary & Log**: counted under **Blocked**, shown with a `Blocked` outcome pill,
  `Rebinding` as the source, tooltip/detail showing the blocked IP and range, and a quick **Allow
  Private IPs** action that adds the domain to `rebindingAllowedDomains`.
- **Blocked tab (`ActivitySection`)**: listed alongside blocklist categories, filterable under
  **Rebinding Protection**, displaying the blocked IP and range inline, with an **Allow** button that
  adds the domain to `rebindingAllowedDomains`.
- **Agent log & wire EDE**: emits `rebinding: stripped N private address records for <domain> <qtype>`
  and attaches EDE 17 (`private-address filter`) for EDNS clients.

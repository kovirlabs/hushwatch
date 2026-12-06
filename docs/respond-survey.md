# tw-respond survey: UniFi Network API and CrowdSec

Checked 2026-12-06 (D0). **Documentation only: no call was made to any
UniFi controller, gateway or CrowdSec instance.** Official OpenAPI and
swagger files were downloaded from the vendors' public sites and read
locally. "Official" means a Ubiquiti or CrowdSec source; "community"
means third-party documentation or code; "unverified" means no official
source confirmed it.

## Summary

- **The official UniFi Network API (integration v1) has no client block,
  no client-to-VLAN move and no expiry on any firewall object.** What it
  does have (since about Network 10.x) is zone-based firewall policies with
  action `BLOCK`, traffic matching lists (IP lists), ACL rules and network
  listing. Expiry, logging of what was done and undo must therefore live in
  `tw-respond` itself (its own ledger and reaper), not in UniFi.
- **CrowdSec's Local API does have expiring decisions** (`duration`), with
  delete by ID, and bouncers drop expired decisions on their own. It is the
  natural first adapter for tier 1 (block an external address).
- No CrowdSec bouncer for UniFi is published by CrowdSec; there are
  community bouncers that write decisions into UniFi through the
  controller API.
- **Conservative first path (recommended, Evan decides):**
  1. Tier 1 external block: `tw-respond` posts a decision to CrowdSec LAPI
     with an explicit `duration`, as its own machine identity, records the
     decision ID, undoes by ID. Enforcement on the UniFi gateway through
     one pinned, off-gateway bouncer (candidates below), after its code is
     read and it is tested on a lab site.
  2. If `tw-respond` writes to UniFi directly: official API only. One
     pre-created, operator-reviewed BLOCK policy that references a
     traffic matching list owned by `tw-respond`; `tw-respond` adds and
     removes entries and keeps its own expiry ledger.
  3. Client block by MAC: official firewall policy with a MAC source
     filter (`BLOCK`), deleted on undo; expiry held by `tw-respond`. The
     legacy `block-sta` command is undocumented and is avoided unless Evan
     accepts that.
  4. VLAN quarantine: **not automated in the first version** (no official
     endpoint). A human-approved runbook (RADIUS MAC-based VLAN or Virtual
     Network Override, then reconnect).
  5. Nothing is installed on the gateway itself.

## UniFi Network API (official, integration v1)

- Base: `https://<console>/proxy/network/integration/v1/...`, also via the
  cloud connector `https://api.ui.com/v1/connector/consoles/{consoleId}/proxy/network/integration`
  (both in the `servers` block of spec v11.1.61).
- Current version: Network API v11.1.61 (developer.ui.com/llms.txt).
- Client and site IDs are UUIDs, not MACs; a client's ID comes from
  `GET /v1/sites/{siteId}/clients?filter=macAddress.eq('..')`.
- "Since" below is the first sampled spec that contains the endpoint
  (sampled: 9.1.120, 9.5.21, 10.0.162, 10.1.84, 10.3.58, 10.6.109, 11.0.97,
  11.1.61), not an official changelog.

| Action | Official endpoint | Legacy endpoint (undocumented, community) | Expiry | Notes |
| --- | --- | --- | --- | --- |
| List clients | `GET /v1/sites/{siteId}/clients`, `GET .../clients/{clientId}` (since 9.1.120); filters `macAddress`, `ipAddress`, `type`, `access.type` | `GET /api/s/{site}/stat/sta`, `GET /api/s/{site}/rest/user` | n/a | Connected clients only |
| List networks | `GET /v1/sites/{siteId}/networks[/{networkId}]` (since 10.0.162; create, update, delete too) | `GET /api/s/{site}/rest/networkconf` | n/a | |
| Block a client (MAC) | **None.** Client actions are only `AUTHORIZE_GUEST_ACCESS` / `UNAUTHORIZE_GUEST_ACCESS` (9.1.120 to 11.1.61). Indirect: a firewall policy, action `BLOCK`, source filter `MAC_ADDRESS` (since 10.1.84) | `POST /api/s/{site}/cmd/stamgr` `{"cmd":"block-sta","mac":..}` | No | A policy blocks routed / inter-zone traffic at the gateway, not L2. ACL rules (type MAC) are enforced on switches |
| Unblock a client | **None.** Delete or disable the policy: `DELETE /v1/sites/{siteId}/firewall/policies/{id}` or `PUT` with `enabled:false` | `cmd/stamgr` `unblock-sta` | — | |
| Kick / reconnect | None | `cmd/stamgr` `kick-sta` | — | Forces re-auth after a VLAN change |
| Guest authorise / unauthorise | `POST /v1/sites/{siteId}/clients/{clientId}/actions` with `AUTHORIZE_GUEST_ACCESS` (`timeLimitMinutes` 1 to 1,000,000) or `UNAUTHORIZE_GUEST_ACCESS` (since 9.1.120) | `cmd/stamgr` `authorize-guest` / `unauthorize-guest` | **Yes, guest authorisation only** (`expiresAt`) | Guests (hotspot) only; does not block a non-guest |
| Block an external IP | `POST /v1/sites/{siteId}/firewall/policies` (since 10.1.84), `action.type: BLOCK`, source zone External, IP filter `IP_ADDRESSES` or `TRAFFIC_MATCHING_LIST`; `PUT/DELETE .../{id}`; `GET/PUT .../firewall/policies/ordering` | `/api/s/{site}/rest/firewallgroup`, `/rest/firewallrule` (pre-zone firewall) | **No TTL.** Only a `schedule` (`ONE_TIME_ONLY` date with start/stop time, or daily/weekly); the policy is not deleted afterwards | Needs the zone-based firewall (Network 9.0+). New policies go after other custom policies |
| IP lists | `GET/POST /v1/sites/{siteId}/traffic-matching-lists`, `GET/PUT/DELETE .../{id}` (since 10.0.162); types `IPV4_ADDRESSES`, `IPV6_ADDRESSES`, `PORTS` | `rest/firewallgroup` (address groups) | No | `items` has `minItems: 1`: a list cannot be emptied, so keep a placeholder entry |
| Zones | `GET/POST /v1/sites/{siteId}/firewall/zones`, `PUT/DELETE .../{id}` (since 10.0.162) | — | No | Max 30 zones; deleting a zone deletes its policies |
| ACL rules (switch) | `GET/POST /v1/sites/{siteId}/acl-rules`, `PUT/DELETE .../{id}`, `.../ordering` (since 10.0.162); IPV4 or MAC, ALLOW or BLOCK | — | No | Enforced on switches |
| Move client to another VLAN | **None.** No client update endpoint | `PUT /api/s/{site}/rest/user/{_id}` (`use_fixedip`, `network_id`, `fixed_ip`); a Virtual Network Override field exists in the legacy client object (name unverified) | No | See below |

Moving a client to another VLAN is documented only as configuration:
MAC-based VLAN through RADIUS (802.1X MAC authentication, Tunnel-Type 13,
Medium 6; wired and wireless; takes effect at the next authentication) and
Virtual Network Override (MAC-based VLAN at the gateway; community reports
it is unreliable with some switches).

Community claims not confirmed by Ubiquiti: UniFi Network 11 applies only
the zone-based firewall, so the legacy `/rest/firewallrule` path no longer
matters; frequent IP-list writes through the controller grow its MongoDB
audit log and load the controller's CPU.

### Auth

- Official API: header `X-API-KEY`. Keys are created in the UI (Network >
  Integrations locally, or unifi.ui.com). **Key scope is not documented;
  treat a key as full Network admin** (unverified). Keys do not expire on
  their own (community). The Site Manager API at `api.ui.com` is
  officially read-only; whether a Site Manager key can write through the
  cloud connector is unverified.
- TLS: consoles serve a self-signed certificate (community). Pin it; do
  not turn verification off.
- Legacy API: `POST https://<console>/api/auth/login` with a local admin
  user and password, a `TOKEN` cookie (JWT), and `x-csrf-token` taken from
  the JWT's `csrfToken` on non-GET calls; paths prefixed `/proxy/network`
  (Art-of-WiFi client, ubntwiki; both say it is reverse engineered).
- Rate limits: none documented for the Network API. Site Manager API: 100
  req/min (EA) or 10,000 req/min (v1), 429 with `Retry-After`.

## CrowdSec

LAPI swagger: `pkg/models/localapi_swagger.yaml` in crowdsecurity/crowdsec;
base path `/v1`. crowdsec is MIT, latest release v1.8.2 (2026-10-26);
cs-firewall-bouncer is MIT.

| Action | CLI | HTTP | Auth | Expiry |
| --- | --- | --- | --- | --- |
| Ban an IP or range | `cscli decisions add --ip 1.2.3.4 --duration 4h --reason ..` (`--range` for CIDR; default 4h, type ban, scope Ip) | `POST /v1/alerts` with an alert carrying `decisions[]` (`origin`, `type`, `scope`, `value`, `duration`); 201 | Machine (watcher): `POST /v1/watchers/login` `{machine_id, password}` gives a JWT (`Authorization: Bearer`); or a TLS client certificate in the agent OU | `duration` / `until` |
| Delete by ID | `cscli decisions delete --id N` | `DELETE /v1/decisions/{decision_id}` | Machine JWT | — |
| Delete by IP / filter | `cscli decisions delete -i ..`, `-r`, `--origin`, `--scenario`, `--all` | `DELETE /v1/decisions?ip=..` (also `range`, `scope`/`value`, `type`, `scenario`) | Machine JWT | — |
| Read decisions | `cscli decisions list` | `GET /v1/decisions`, `GET /v1/decisions/stream?startup=true` (`new` and `deleted`) | Bouncer API key (`X-Api-Key`); bouncers are read-only | Stream returns expired decisions under `deleted` |

The swagger describes delete as "only from cscli", but the endpoint
accepts any authenticated machine JWT (community confirmation). Expired
decisions are dropped by bouncers through the stream; how long expired
rows stay in the database is configurable and under work upstream
(issue #4703). Console enrolment is optional; a local-only deployment
works for local decisions. `tw-respond` gets its own machine credential
(`cscli machines add tw-respond`) or a TLS client certificate.

### Bouncers for a UniFi gateway (all community, none from CrowdSec)

| Project | Mechanism | Licence | Status | Notes |
| --- | --- | --- | --- | --- |
| Teifun2/cs-unifi-bouncer | Container; writes decisions into UniFi firewall address lists or zone policies through the controller API | Apache-2.0 | v1.5.0 (2026-11-02), 127 stars; on the CrowdSec Hub | README warns of controller MongoDB audit-log load; its fix needs root SSH to the gateway |
| developingchet/cs-unifi-bouncer-pro | Container; zone policies and traffic matching lists (sharded), own state with expiry and reconcile | MIT | v2.4.1 (2026-11-13), 4 stars | Young, small user base |
| wolffcatskyy/crowdsec-unifi-bouncer | Installs cs-firewall-bouncer (ipset) **on the gateway** over SSH | MIT | v2.5.4 (2026-09-24), 63 stars | On-gateway; firmware updates reset it. Not advised |

Running CrowdSec or a bouncer on the gateway itself is not documented as
supported by CrowdSec or Ubiquiti; it is excluded.

## Risks and gaps

- No official client block, VLAN move or TTL on UniFi: `tw-respond` must
  own expiry and undo, and must survive its own restart without losing the
  ledger (a D4 requirement).
- The UniFi API key is effectively admin-level (unverified): a compromised
  `tw-respond` is a compromised network configuration. This is why it is a
  separate process with its own credentials and the smallest possible set
  of objects it may touch (one policy, one list).
- The legacy API can change in any Network release.
- Frequent controller writes may load the controller (community report);
  D4 measures this in a lab site before live use.

## Sources

Ubiquiti (official): developer.ui.com/llms.txt;
developer.ui.com/network/v11.1.61/openapi.json, /gettingstarted;
apidoc-cdn.ui.com/network/{v9.1.120,v9.5.21,v10.0.162,v10.1.84,v10.3.58,v10.6.109,v11.0.97}/integration.json;
developer.ui.com/site-manager (getting started);
help.ui.com articles 30076656117655 (Official UniFi API), 115003173168
(Zone-Based Firewalls), 9761080275607 (Virtual Networks), 115004589707
(MAC-based VLAN with 802.1X).

UniFi (community): github.com/Art-of-WiFi/UniFi-API-client (MIT);
ubntwiki.com/products/software/unifi-controller/api;
artofwifi.net/blog/unifi-api-authentication-local-admin-vs-api-key-vs-site-manager;
opastorello.github.io/unifi-api-docs (version list);
github.com/filipowm/terraform-provider-unifi (docs/resources/user.md).

CrowdSec (official): raw.githubusercontent.com/crowdsecurity/crowdsec/master/pkg/models/localapi_swagger.yaml;
docs.crowdsec.net: cscli_decisions_add, cscli_decisions_delete,
local_api/authentication, local_api/tls_auth, user_guides/lapi_mgmt,
user_guides/decisions_mgmt, console blocklists subscription,
central_api/community_blocklist; github.com/crowdsecurity/crowdsec/issues/4703.

CrowdSec (community): discourse.crowdsec.net/t/resolved-remove-decisions-programmatic/488;
github.com/Teifun2/cs-unifi-bouncer; github.com/developingchet/cs-unifi-bouncer-pro;
github.com/wolffcatskyy/crowdsec-unifi-bouncer.

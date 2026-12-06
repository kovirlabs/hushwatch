# Per-profile resource budget

D0, 2026-12-06. **Every figure here is an estimate from documentation**,
with its source; none is measured. Measured figures replace them, with a
run file, from D1 onward. Where a project publishes no figure, the cell
says "not documented" rather than guessing. Nothing here is a figure for
hushwatch's own crates: none exists yet.

## Profiles (from CLAUDE.md)

| Profile | Hardware (documented) | Source |
| --- | --- | --- |
| `pi` | Raspberry Pi 5 16 GB: BCM2712, 4x Cortex-A76 at 2.4 GHz, LPDDR4X-4267, one Gigabit Ethernet port, 2x USB 3.0, PCIe 2.0 x1 (NVMe through an M.2 HAT; "500 MB/s peak", Gen 3 possible but "not certified"). Boots a 16K-page kernel by default | raspberrypi.com/products/raspberry-pi-5; documentation/accessories/m2-hat-plus; documentation/linux/kernel |
| `mini` | NUC or mini PC, x86-64 (no specific model yet) | — |
| `1u` | Dell PowerEdge R440: up to 2x 2nd-gen Xeon Scalable (up to 24 cores each), 16 DDR4 slots, up to 512 GB RDIMM, up to 4 NVMe bays. Evan's machine: 2x Xeon Silver 4214 (stagelanes README), 64 GB RAM (up to 96 GB through Proxmox), 1.5 TB NVMe plus about 2 TB on the host (Evan, 2026-12-06) | dell.com PowerEdge R440 page |

## Documented requirements per service

| Service | Documented minimum | Documented recommended / sizing | ARM64 | Source |
| --- | --- | --- | --- | --- |
| Wazuh indexer 4.14 (Java, OpenSearch) | 2 cores, 4 GB | 8 cores, 16 GB; heap "half of the system RAM". Disk for 90 days: 3.7 GB per server, 1.5 GB per workstation, 7.4 GB per network device | Yes: arm64 .deb/.rpm; Docker images amd64 + arm64 | documentation.wazuh.com/current/installation-guide/wazuh-indexer; user-manual/wazuh-indexer/wazuh-indexer-tuning |
| Wazuh indexer 5.0 (beta docs) | 4 cores, 8 GB | **8 cores, 32 GB** | Same wording | documentation.wazuh.com/5.0-beta/installation-guide/wazuh-indexer (the 5.0 GA URL returned 404) |
| Wazuh manager 4.14 | 2 cores, 2 GB | 8 cores, 4 GB; vulnerability database about 11 GB unpacked, at least 20 GB free on /var/ossec | Yes (packages, Docker) | documentation.wazuh.com/current/installation-guide/wazuh-server |
| Wazuh dashboard 4.14 | 2 cores, 4 GB | 4 cores, 8 GB | Yes (packages, Docker) | documentation.wazuh.com/current/installation-guide/wazuh-dashboard |
| Wazuh all-in-one (quickstart) | 1 to 25 agents: 4 vCPU, 8 GiB, 50 GB (90 days) | 26 to 100 agents: 8 vCPU, 8 GiB, 100 to 200 GB | x86-64 or ARM64 | documentation.wazuh.com/current/quickstart |
| Wazuh Docker single-node | 4 cores, 8 GB host, 50 GB | — | Host AMD64 or ARM64 | documentation.wazuh.com/current/deployment-options/docker/wazuh-container |
| Zeek | not documented | "fastest memory and CPU core speed you can afford"; workers "one or two less than the number of CPU cores". Third party (CERN WLCG SOC): one core per 0.8 to 1 Gbps, about 6 GB per worker | Docker `zeek/zeek` amd64 + arm64; OBS arm64 packages | docs.zeek.org cluster-setup, install; wlcg-soc-wg-doc.web.cern.ch (third party) |
| Suricata 8.0 | not documented | "as many worker threads as cpu cores"; memcaps configurable (sample suricata.yaml: flow 32 MiB, stream 64 MB, reassembly 256 MB) | Docker `jasonish/suricata` amd64 + arm64 | docs.suricata.io performance/high-performance-config, tuning-considerations |
| Zeek + Suricata per link rate | — | Security Onion: "a very rough ballpark" of 200 Mbps per Suricata or Zeek worker; a saturated 1 Gbps needs at least 5 + 5 workers | — | docs.securityonion.net/en/2.4/hardware |
| Zabbix 7.0 / 8.0 server + DB | Small (1,000 metrics): 2 cores, 8 GiB | Medium (10k): 4 cores, 16 GiB; DB about 90 B per numeric history value | Official arm64 and Raspberry Pi OS repos; Docker arm64 | zabbix.com/documentation/7.0/en/manual/installation/requirements |
| CrowdSec | 1 core, 100 MB RAM, 1 GB disk | "lightweight" | amd64, arm64, armhf; Docker multi-arch | docs.crowdsec.net/u/getting_started/intro |
| Velociraptor server | — | "a t2.large (8 GB, 2 core VM) to support up to 10k endpoints"; under 400 MB idle at about 2.5k endpoints | arm64 binary; no official Docker image found | docs.velociraptor.app/docs/deployment/resources |
| OpenCanary | not documented | "extremely low resource requirements"; "can be deployed happily on a Raspberry Pi" | amd64 + arm64 Docker | github.com/thinkst/opencanary |
| Security Onion (reference only) | Standalone: 4 cores, 24 GB, 200 GB | up to 1 Gbps: 16 to 128 GB | **x86-64 only** | docs.securityonion.net/en/3/main/hardware |

## Budgets

"Sum of documented minimums" adds the minimum rows above for the services
in that profile. Rows without a documented figure are marked and not
added. These are planning estimates, not measurements.

### `1u` (Dell R440: 64 GB RAM, up to 96 GB provisionable through Proxmox; 1.5 TB NVMe plus about 2 TB more on the host; Evan, 2026-12-06)

On `1u` hushwatch runs as Proxmox VMs or containers with a **64 to 96 GB
budget**. The spec's table (20 to 24 cores, 48 to 64 GB) fits inside it:
full service set, stock Wazuh indexer until `hushwatch-index` (D9) replaces it.
Documented recommended figures alone: indexer 16 GB (4.14) or 32 GB (5.0),
manager 4 GB, dashboard 8 GB, Zabbix Small 8 GiB = 36 to 52 GB before Zeek,
Suricata, hushwatch-engine, the Proxmox host and headroom. With Wazuh 4.14 the
64 GB base is enough by documentation; **if Wazuh 5.0's 32 GB indexer
recommendation applies, plan on the 96 GB ceiling** until hushwatch-index removes the
Java indexer. Storage: Wazuh's own estimate is 1.5 to 7.4 GB per
monitored device for 90 days of alerts; 1.5 TB NVMe covers the spec's
"2 TB for 30 to 90 days" claim only in part, so the extra 2 TB on the host
is the archive tier (Zeek logs dominate; to be measured in D1). Correction
to the spec: its 16 GB indexer row is the 4.14 recommendation; the 32 GB
figure it cites is from the 5.0 page.

### `mini` (x86-64, size TBD)

Full service set fits only with the documented minimums: indexer 4 +
manager 2 + dashboard 4 + Zabbix Small 8 + CrowdSec 0.1 = **about 18 GB**
before Zeek, Suricata (not documented), hushwatch-engine (not measured) and the
OS. Planning estimate: **32 GB for the full set with the stock indexer; 16
GB only with a reduced set** (no Zabbix server, or `hushwatch-index` in place of the
indexer and dashboard). Zeek + Suricata at 1 Gbps want about 10 workers by
the Security Onion rule of thumb, more cores than most mini PCs have; at
home link rates (a few hundred Mbps) the same rule gives 1 to 2 workers
each.

### `pi` (Raspberry Pi 5, 16 GB, ARM64)

**The full stock set does not fit.** Documented minimums alone (indexer 4,
manager 2, dashboard 4, Zabbix Small 8, CrowdSec 0.1) sum to about 18 GB,
more than the Pi's 16 GB, before Zeek, Suricata, hushwatch-engine and the OS. The
documented recommended indexer alone is 16 GB (4.14) or 32 GB (5.0).

What does not fit on `pi`, and what that implies:

| Does not fit | Why (documented) | Implication |
| --- | --- | --- |
| Wazuh indexer (Java) at its recommended size | 16 GB (4.14) / 32 GB (5.0) recommended; heap half of RAM | **`hushwatch-index` (D9) is the `pi` profile's store.** It moves up in priority if `pi` is the first target. Until then, `pi` runs without the indexer and dashboard: hushwatch-engine keeps its own short window, and alerts are forwarded to a store elsewhere or read through the console. Wazuh's all-in-one at 8 GiB (1 to 25 agents) is the only documented Wazuh layout that fits, and it leaves about 8 GB for everything else |
| Wazuh dashboard | 4 GB minimum, 8 GB recommended | Replaced on `pi` by the hushwatch console (D10), which talks to hushwatch-engine, not to an indexer |
| Zabbix server + database | Small profile 8 GiB | Not on `pi`. Sensor health comes from hushwatch-engine's absence detection (S2) and a Zabbix agent reporting to a Zabbix server elsewhere, if one exists |
| Velociraptor server | 8 GB VM in its example | Not on `pi`; optional elsewhere |
| Zeek + Suricata at 1 Gbps | 200 Mbps per worker (Security Onion rule); the Pi has 4 cores | `pi` is for home link rates. Line-rate IDS at 1 Gbps on a Pi is unproven; a third-party Pi 5 Suricata figure (about 150 Mbps, vendor blog) is not evidence. D1/D3 measure it on the Pi |
| A second NIC for the mirror port | One onboard Gigabit port; the single PCIe lane carries the NVMe | The mirror port needs a USB 3.0 Gigabit adapter, or the Pi sees only its own traffic. To be tested |

**Reduced `pi` service set (proposed, Evan decides):** Zeek (1 worker),
Suricata (1 to 2 workers), Wazuh manager (no indexer), CrowdSec,
OpenCanary, hushwatch-engine, tw-respond, and hushwatch-index once D9 exists. Documented
minimums for the stock parts: manager 2 GB + CrowdSec 0.1 GB; Zeek,
Suricata, OpenCanary not documented; hushwatch-engine and hushwatch-index not measured.

Other `pi` risks from documentation: the Pi 5 boots a 16K-page kernel by
default, and no Wazuh or OpenSearch document covers 16K pages (a
non-Wazuh Discourse thread reports a bundled jemalloc failing on 16K
pages); the fallback is `kernel=kernel8.img` (4K pages). Wazuh does not
list Raspberry Pi OS among its supported systems (Ubuntu 16.04 to 24.04
is listed).

## Sources

documentation.wazuh.com: current/quickstart.html,
current/installation-guide/wazuh-indexer/index.html,
current/installation-guide/wazuh-server/index.html,
current/installation-guide/wazuh-dashboard/index.html,
current/installation-guide/packages-list.html,
current/deployment-options/docker/wazuh-container.html,
current/user-manual/wazuh-indexer/wazuh-indexer-tuning.html,
5.0-beta/installation-guide/wazuh-indexer/index.html;
docs.securityonion.net/en/2.4/hardware.html, /en/3/main/hardware/;
docs.zeek.org/en/master/cluster-setup.html, /install.html;
wlcg-soc-wg-doc.web.cern.ch/data_sources/zeek/hardware_requirements.html (third party);
docs.suricata.io/en/latest/performance/high-performance-config.html,
/tuning-considerations.html, /configuration/suricata-yaml.html;
zabbix.com/documentation/7.0/en/manual/installation/requirements;
docs.crowdsec.net/u/getting_started/intro/;
docs.velociraptor.app/docs/deployment/resources/;
github.com/thinkst/opencanary;
docs.opensearch.org/latest/install-and-configure/install-opensearch/index/;
raspberrypi.com/products/raspberry-pi-5/,
raspberrypi.com/documentation/accessories/m2-hat-plus.html,
raspberrypi.com/documentation/linux/kernel/index.html;
dell.com/en-au/shop/ipovw/poweredge-r440;
Docker Hub tag APIs for wazuh/*, zeek/zeek, jasonish/suricata,
zabbix/zabbix-server-pgsql, crowdsecurity/crowdsec, thinkst/opencanary;
meta.discourse.org/t/arm64-and-jemalloc/297721 (community, non-Wazuh).

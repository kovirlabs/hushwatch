# Lab setup on the R440 (Proxmox)

Date: 2026-12-06. Status: steps for Evan to carry out. Nothing here has been
run yet. UniFi and OPNsense menu names were written from memory and move
between versions; where a label differs, look for the nearest equivalent.

What this builds (see CLAUDE.md, "Lab topology"):

```
                 UniFi switch
   uplink port ──(mirrored)──► mirror port ──► R440 port 2 ──► vmbr1 ──► sensor VM
   trunk port  ◄──────────────────────────────► R440 port 1 ──► vmbr0
                  native: your LAN (untagged)                     ├─ Proxmox management, existing VMs
                  tagged: lab VLAN                                ├─ OPNsense WAN   (untagged, your LAN)
                                                                  ├─ OPNsense LAN   (tag = lab VLAN)
                                                                  ├─ lab test VMs   (tag = lab VLAN)
                                                                  └─ dev VM         (untagged, your LAN)
```

Placeholders used below; pick your own and write them down:

| Placeholder | Meaning | Suggestion |
| --- | --- | --- |
| `<LAB_VLAN>` | Lab VLAN ID | 99 (any ID not already in use) |
| `<LAB_NET>` | Lab subnet, behind OPNsense | 10.99.0.0/24, OPNsense at 10.99.0.1 (must not overlap your LAN) |
| `<P1>`, `<P2>` | R440 port 1 and port 2 names in Proxmox | Usually `eno1`, `eno2`; check with `ip -br link` |
| `<UPLINK>` | The UniFi switch port that carries all LAN traffic to the gateway | The switch's uplink to the UniFi gateway |

Do the steps in order. Keep the iDRAC console open during steps 2 and 3:
a mistake there can cut off the Proxmox management address, and iDRAC
lets you fix it without going to the server.

## 1. UniFi: lab VLAN (VLAN only, not routed)

1. Settings → Networks → New Virtual Network.
2. Name `hushwatch-lab`, VLAN ID `<LAB_VLAN>`.
3. Choose the option that makes it **VLAN only / third-party gateway**,
   so the UniFi gateway gets **no IP address and does not route it**. OPNsense
   will be its only gateway. If UniFi routes this VLAN, the lab is not
   isolated.
4. DHCP on this network: off (OPNsense serves DHCP for the lab).

## 2. UniFi: switch ports

**R440 port 1 (trunk):**

1. Ports (Port Manager) → the switch port cabled to R440 port 1.
2. Native VLAN / network: your current LAN. **Do not change this.**
3. Tagged VLAN management: Custom, allow `hushwatch-lab` (add others only
   if you already use them on this server).
4. Apply. Proxmox management and existing VMs should stay reachable,
   because their traffic is still untagged on the native VLAN.

**R440 port 2 (mirror destination):**

1. Cable a free switch port to R440 port 2.
2. On that free port, set the operation to **Mirroring**, with `<UPLINK>`
   as the source.
3. Note: a 1 GbE mirror carries at most 1 Gbps. A busy full-duplex uplink
   can exceed that; the sensor's drop counters will show it.

## 3. Proxmox: bridges

Check the port names first:

```bash
ip -br link          # find <P1> and <P2>; <P1> is the one vmbr0 uses today
cat /etc/network/interfaces
```

Edit `/etc/network/interfaces` (keep your existing address, gateway and
DNS lines exactly as they are; only the marked lines are new). Example:

```
auto lo
iface lo inet loopback

iface <P1> inet manual

auto vmbr0
iface vmbr0 inet static
        address <your existing Proxmox IP/prefix>
        gateway <your existing gateway>
        bridge-ports <P1>
        bridge-stp off
        bridge-fd 0
        bridge-vlan-aware yes          # NEW
        bridge-vids 2-4094             # NEW

iface <P2> inet manual                 # NEW: mirror port, no IP
        post-up ethtool -K <P2> gro off lro off tso off gso off rx off tx off || true
        post-up ip link set <P2> promisc on

auto vmbr1                             # NEW: mirror bridge, no IP
iface vmbr1 inet manual
        bridge-ports <P2>
        bridge-stp off
        bridge-fd 0
        bridge-ageing 0                # flood every frame to the sensor VM
```

Apply and check:

```bash
apt install -y ethtool
ifreload -a
ip -br addr                    # vmbr0 still has your management IP
bridge vlan show               # vmbr0 is VLAN aware
tcpdump -ni vmbr1 -c 50        # frames between OTHER hosts appear: the mirror works
```

If management drops, use the iDRAC console to restore the previous
`/etc/network/interfaces` (copy it first: `cp /etc/network/interfaces /root/interfaces.bak`).

The same can be done in the GUI (Node → System → Network): tick
"VLAN aware" on `vmbr0`; create `vmbr1` on `<P2>` with no IP. The
`bridge-ageing 0` and the ethtool lines still need the file.

## 4. OPNsense VM (lab firewall)

**Create the VM:** OPNsense amd64 DVD ISO from opnsense.org (check the
checksum). OS type "Other", 2 vCPU (CPU type `host`), 4 GB RAM, 32 GB disk
(VirtIO SCSI), two VirtIO network devices with the Proxmox firewall box
unticked:

| VM NIC | Bridge | VLAN tag | OPNsense role |
| --- | --- | --- | --- |
| net0 | vmbr0 | none | WAN (on your LAN) |
| net1 | vmbr0 | `<LAB_VLAN>` | LAN (the lab) |

**Install:** boot, log in as `installer` / `opnsense`, install to disk,
set the root password, reboot. At the console, assign interfaces:
`vtnet0` = WAN, `vtnet1` = LAN. Set the LAN address to the `.1` of
`<LAB_NET>` and enable DHCP on LAN. WAN: DHCP from your LAN, or a static
address you reserve in UniFi.

**First settings (web GUI, from a lab VM or temporarily from WAN):**

1. Interfaces → Settings: **disable hardware checksum offload**, hardware
   TSO and hardware LRO (needed with VirtIO NICs). Reboot.
2. Interfaces → WAN: **untick "Block private networks"** (the WAN sits on
   your private LAN). Keep "Block bogon networks".
3. Management access from your LAN: Firewall → Rules → WAN, allow TCP 443
   from your admin PC's address only, to "This Firewall". Nothing else
   inbound on WAN.

**Isolation (the spec requires the lab to have no route out):**

Firewall → Rules → LAN, in this order, replacing the default "allow LAN to
any" rules:

1. Pass: LAN net → "This Firewall", UDP 53 and 67 (DNS, DHCP for lab hosts).
2. Pass: LAN net → LAN net, any (lab hosts can attack each other).
3. **Block and log: LAN net → any.** No route to your LAN or the internet.

If a lab task ever needs internet (updating a lab VM), add a temporary
pass rule above rule 3, with a description and an expiry date, and
remove it afterwards. Never during an attack replay.

**For hushwatch's response engine (D4) later; can wait:**

- System → Firmware → Plugins: install `os-crowdsec`.
- Services → Intrusion Detection: Suricata inline (IPS) on LAN.
- System → Access → Users: a user `hushwatch-respond` with only the
  firewall alias privileges, and an API key for it. Store the key in a
  secrets file on the machine that runs `tw-respond`, never in the repo.

## 5. Sensor VM (Zeek and Suricata, detect only)

**Create the VM:** Ubuntu Server 24.04 LTS, 4 vCPU (`host`), 8 GB RAM,
100 GB disk, two VirtIO NICs, Proxmox firewall unticked on both:

| VM NIC | Bridge | Purpose |
| --- | --- | --- |
| net0 | vmbr0, no tag | Management and log shipping |
| net1 | vmbr1 | Mirror feed; no IP |

Inside the VM (`ens19` here stands for net1; check with `ip -br link`):

```bash
sudo apt install -y ethtool tcpdump
# Mirror NIC: up, no IP, promiscuous, offloads off. Make persistent with a
# netplan entry (dhcp4: false) plus a systemd unit or networkd-dispatcher hook.
sudo ip link set ens19 up promisc on
sudo ethtool -K ens19 gro off lro off tso off gso off rx off tx off
sudo tcpdump -ni ens19 -c 50     # traffic of other hosts appears
```

Run Zeek and Suricata as containers, pinned to the same images the D2
gate used (digests in `testdata/d2/README.md`), with host networking:

- Zeek: `zeek -i ens19` with JSON logs (`LogAscii::use_json=T`) and the
  scripts `policy/protocols/conn/community-id-logging` and
  `policy/protocols/ssl/ssl-log-ext`. Add `hassh` if the D1 task adopts it.
- Suricata: AF_PACKET on `ens19`, IDS mode (no inline), EVE JSON with
  `community-id: true`, JA4 enabled.
- Logs to a directory on the VM's disk, rotated; nothing from this
  network is ever committed to the repo.

The exact compose file is D1's job (`deploy/`), written and tested by the
D1 task on this VM. The checks above are enough to know the VM is ready.

## 6. Dev VM (where Claude Code works)

Ubuntu Server 24.04 LTS, 8 vCPU (`host`), 16 GB RAM, 150 GB disk, one
VirtIO NIC on vmbr0 with no tag (your LAN).

```bash
sudo apt install -y build-essential git curl pkg-config docker.io
sudo usermod -aG docker $USER            # log out and in again
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup target add aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu
# Install Claude Code (see the Claude Code docs for the current method).

mkdir -p ~/github && cd ~/github
for r in stagelanes bytelanes paralanes rulelanes flowlanes diagsteno; do
  git clone https://github.com/kovirlabs/$r.git
done
git clone https://github.com/evangress/wazuh-unifi-decoder.git
git clone https://github.com/evangress/wazuh-unifi-rules.git
# hushwatch itself: from its remote once one exists, or from a git bundle
# made on the Windows PC (see "Moving hushwatch" below).
```

The sibling repos must sit next to `hushwatch` (`~/github/<name>`),
because the workspace uses `../stagelanes` and the others as path
dependencies.

Check the workspace builds:

```bash
cd ~/github/hushwatch
cargo test --workspace                       # includes the Docker replay of the D2 gate
cargo clippy --workspace --all-targets -- -D warnings
```

## Moving hushwatch off the Windows PC

hushwatch has no remote yet. Either:

- **A remote (recommended):** create a private repo (e.g.
  `kovirlabs/hushwatch`), then on the Windows PC
  `git remote add origin <url>` and `git push -u origin --all`. Then clone
  it on the dev VM like the others. This also settles the open "GitHub
  owner" decision.
- **A bundle:** on the Windows PC,
  `git bundle create hushwatch.bundle --all`, copy the file to the dev VM,
  then `git clone hushwatch.bundle ~/github/hushwatch`.

Uncommitted or ignored files do not travel either way. The only ignored
files worth anything are lab outputs (`lab/out/`, `lab/capture/lab.env`),
which hold lab passwords and need not move.

## Ready checks

| Check | How | Expect |
| --- | --- | --- |
| Management unaffected | Open the Proxmox GUI from your PC | Works as before |
| Existing VMs unaffected | Reach each from your LAN | Works as before |
| Mirror reaches the sensor | `tcpdump -ni ens19` in the sensor VM | Traffic between other hosts |
| Lab isolated | From a lab VM: ping 1.1.1.1, and ping a host on your LAN | Both fail; OPNsense logs the blocks |
| Lab works inside | From a lab VM: ping 10.99.0.1, get a DHCP lease | Both work |
| UniFi does not route the lab | UniFi shows no gateway IP on `hushwatch-lab` | None |
| Dev VM builds | `cargo test --workspace` | All tests pass |

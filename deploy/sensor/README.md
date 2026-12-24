# Sensor: Zeek and Suricata on a mirror port

Listens to a copy of the traffic and writes logs. It has no address on the
mirror port, sends nothing there, and cannot block anything. It runs in a VM of
its own because it reads whatever crosses the network, hostile or not.

The logs show which sites and services every device uses. Keep them on the
sensor; never commit them.

## Host (Proxmox)

A second network port on a bridge without an address, in
`/etc/network/interfaces`; then a VM with its second network device on it:

```
auto vmbr1
iface vmbr1 inet manual
    bridge-ports <PORT2>
    bridge-stp off
    bridge-fd 0
    bridge-ageing 0
    bridge-mcsnoop 0
    post-up ip link set vmbr1 arp off
    post-up ip link set <PORT2> up
    post-up sysctl -qw net.ipv6.conf.vmbr1.disable_ipv6=1
    post-up ethtool -K <PORT2> gro off gso off tso off
```

`bridge-ageing 0` and `bridge-mcsnoop 0` make the bridge pass every frame on.
Without `arp off` the host could answer for its own address on this port. The
port did not come up by itself without its `up` line. `ifreload -a -s` warns
about `bridge-fd 0`; it does so for Proxmox's own bridge too.

## Sensor VM

Ubuntu 24.04 with Docker. `mirror-port.service` brings the port up, listening
only; change `ens19` in it, and set `MIRROR`, if the name differs. The port also
needs a netplan entry with `dhcp4: false`, `dhcp6: false`, `accept-ra: false`
and `link-local: []`.

```
sudo mkdir -p logs/zeek logs/suricata && sudo chmod -R 750 logs
sudo docker compose up -d
sudo cp mirror-port.service clean-logs.service clean-logs.timer /etc/systemd/system/
sudo cp clean-logs.sh /usr/local/sbin/hushwatch-clean-logs
sudo systemctl daemon-reload
sudo systemctl enable --now mirror-port.service clean-logs.timer
```

Signatures: Emerging Threats Open, fetched on the sensor and never kept in this
repo. Suricata does not start without them, so fetch them before the first `up`:

```
sudo docker compose run --rm suricata-rules
sudo cp rules.sh /usr/local/sbin/hushwatch-rules
sudo cp rules.service /etc/systemd/system/hushwatch-rules.service
sudo cp rules.timer /etc/systemd/system/hushwatch-rules.timer
sudo systemctl daemon-reload && sudo systemctl enable --now hushwatch-rules.timer
```

The timer updates them every day; a set that Suricata refuses is not used. Our
own go in `suricata.rules`, unwanted numbers with a reason in `disable.conf`.

The log folders belong to root: the containers run as root without the right
to write to other users' folders.

`clean-logs.service` expects the logs in `/home/sensor/hushwatch/logs`. It
keeps 72 hours and at most 40,000 MB. `bash test-clean-logs.sh` tests it on
dummy files.

## Account for fetching the logs

hushwatch's machine fetches the logs over SSH (`deploy/README.md`, Sensor). It
gets an account that can start one program, which reads the logs and writes
nothing. Build the program on that machine, in the folder above `deploy`, and
copy it over:

```
docker build -f deploy/Dockerfile --target sensor-feed --output out .
scp out/hushwatch-feed deploy/sensor/feed-sshd.conf SENSOR:
```

On the sensor:

```
sudo install -m 755 hushwatch-feed /usr/local/bin/hushwatch-feed
sudo useradd --system --shell /bin/sh --home-dir /nonexistent hushwatch-feed
sudo chgrp hushwatch-feed logs logs/zeek logs/suricata
sudo chmod o+x /home/sensor
sudo install -m 644 feed-sshd.conf /etc/ssh/sshd_config.d/hushwatch-feed.conf
echo 'from="HUSHWATCH-ADDRESS",restrict PUBLIC-KEY' | sudo tee /etc/ssh/hushwatch-feed.keys
sudo chmod 644 /etc/ssh/hushwatch-feed.keys
sudo sshd -t && sudo systemctl reload ssh
```

`PUBLIC-KEY` is the line that `deploy/start.sh` prints, `HUSHWATCH-ADDRESS` the
address that machine connects from. The logs are expected in
`/home/sensor/hushwatch/logs`; otherwise change the path in `feed-sshd.conf` and
the folders that must be passable. If a firewall is on, allow port 22 from
that address only.

After a change of `hushwatch.zeek`: `sudo docker compose up -d --force-recreate zeek`.

## Checks

```
cat /sys/class/net/ens19/statistics/tx_packets        # 0: it sends nothing
sudo tail -n1 logs/zeek/capture_loss.log              # percent_lost
sudo sh -c 'cat logs/suricata/eve*.json' | grep -o '"kernel_drops":[0-9]*' | tail -n1
```

To see an alert, run this on a device whose internet traffic crosses the
mirrored port: `curl -A BlackSun http://example.com/` (signature 2008983).

## What the mirror does not show

- Devices whose cable does not lead through the mirrored port, such as those
  plugged into the gateway or another switch. Test each network once.
- Two devices that talk directly on the same network.
- The content of encrypted traffic.

The gateway's own flow records cover the first case in part.

## Not here yet

- HASSH in Zeek (Suricata writes it).

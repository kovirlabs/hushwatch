# A stand-in for the sensor: sshd set up as deploy/sensor/README.md says, and
# a program that writes logs the way Zeek and Suricata do.
FROM hushwatch-r1-e2e/sensor-feed AS feed
FROM ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssh-sftp-server python3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=feed /hushwatch-feed /usr/local/bin/hushwatch-feed
COPY deploy/sensor/feed-sshd.conf /etc/ssh/sshd_config.d/hushwatch-feed.conf
COPY lab/sensor-feed/write_logs.py /write_logs.py
RUN useradd --system --shell /bin/sh --home-dir /nonexistent hushwatch-feed \
 && install -d -m 755 /run/sshd \
 && install -d -m 750 /home/sensor \
 && install -d /home/sensor/hushwatch \
 && install -d -g hushwatch-feed -m 750 /home/sensor/hushwatch/logs /home/sensor/hushwatch/logs/zeek /home/sensor/hushwatch/logs/suricata \
 && chmod o+x /home/sensor \
 && sshd -t
CMD ["/usr/sbin/sshd", "-D", "-e"]

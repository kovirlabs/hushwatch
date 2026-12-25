# The lab's firewall: CrowdSec's own firewall bouncer (MIT) with nftables. It
# enforces in its own network namespace and nowhere else.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG TARGETARCH=amd64
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
RUN case "$TARGETARCH" in \
      amd64) sum=3cb7ca302438ede690849218d585dee6cbba7915982f79f3dd45024a9eced31e ;; \
      arm64) sum=5da2f17c05d042748fbc8eed9b8c3dfaeeac571c81b087a600fa2ba226c2116c ;; \
    esac \
 && curl -fsSL -o /b.tgz "https://github.com/crowdsecurity/cs-firewall-bouncer/releases/download/v0.0.38/crowdsec-firewall-bouncer-linux-$TARGETARCH.tgz" \
 && echo "$sum  /b.tgz" | sha256sum -c - \
 && mkdir /b && tar -xzf /b.tgz -C /b && rm /b.tgz \
 && install -m 755 "$(find /b -type f -name crowdsec-firewall-bouncer | head -n 1)" /usr/local/bin/ \
 && rm -r /b
# It ends when CrowdSec is away at its start. The container stays, because others
# share its network.
CMD ["sh", "-c", "while :; do crowdsec-firewall-bouncer -c /etc/bouncer.yaml; sleep 1; done"]

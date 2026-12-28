# hushwatch-index, hushwatch-engine, hushwatch-feed, hushwatch-lists and flowlanes,
# one image each, and hushwatch-feed as a file for the sensor.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -j "$JOBS" -p hushwatch-index-server -p hushwatch-engine -p hushwatch-feed

FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-flowlanes
ARG JOBS=8
# flowlanes expects stagelanes next to it.
COPY --from=stagelanes-src / /src/stagelanes
COPY --from=flowlanes-src / /src/flowlanes
WORKDIR /src/flowlanes
RUN cargo build --release --locked -j "$JOBS" -p flowlanes

# Without a C library, so that it runs on the sensor whatever that has:
#   docker build -f deploy/Dockerfile --target sensor-feed --output DIR .
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-sensor-feed
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN t="$(uname -m)-unknown-linux-musl" \
 && rustup target add "$t" \
 && cargo build --release --locked -j "$JOBS" --target "$t" -p hushwatch-feed \
 && cp "target/$t/release/hushwatch-feed" /hushwatch-feed

FROM scratch AS sensor-feed
COPY --from=build-sensor-feed /hushwatch-feed /

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS base
RUN useradd --system --uid 10001 --user-group hushwatch \
 && install -d -o hushwatch -g hushwatch -m 750 /data /flows /demo /sensor /respond /lists

FROM base AS index
COPY --from=build /src/target/release/hushwatch-index /usr/local/bin/
USER hushwatch
VOLUME /data
CMD ["hushwatch-index"]

FROM base AS engine
COPY --from=build /src/target/release/hushwatch-engine /usr/local/bin/
USER hushwatch
VOLUME /data
CMD ["hushwatch-engine", "run", "/etc/hushwatch/engine.toml"]

FROM base AS flowlanes
COPY --from=build-flowlanes /src/flowlanes/target/release/flowlanes /usr/local/bin/
USER hushwatch
VOLUME /flows
CMD ["flowlanes", "collect", "--listen", "0.0.0.0:2055", "--out", "/flows/flowlanes.json", "--no-pin", "--stats-secs", "600"]

FROM base AS feed
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/hushwatch-feed /usr/local/bin/
USER hushwatch
VOLUME /sensor
CMD ["hushwatch-feed", "pull"]

# Fetches lists of known bad marks. Built apart, so that the others do not change with it.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-lists
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -j "$JOBS" -p hushwatch-lists

FROM base AS lists
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build-lists /src/target/release/hushwatch-lists /usr/local/bin/
USER hushwatch
VOLUME /lists
CMD ["hushwatch-lists", "run"]

# tw-respond is built apart, so that the others do not change with it.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-respond
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -j "$JOBS" -p tw-respond

# /data holds its record, /respond the socket it shares with the engine.
FROM base AS respond
COPY --from=build-respond /src/target/release/tw-respond /usr/local/bin/
USER hushwatch
VOLUME /data
CMD ["tw-respond", "run"]

# Also apart. It reads the index and is started by hand; see scorecard.sh.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-scorecard
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -j "$JOBS" -p hushwatch-scorecard

FROM base AS scorecard
COPY --from=build-scorecard /src/target/release/hushwatch-scorecard /usr/local/bin/
USER hushwatch
WORKDIR /scorecard
ENTRYPOINT ["hushwatch-scorecard"]
CMD ["help"]

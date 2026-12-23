# hushwatch-index, hushwatch-engine and flowlanes, one image each.
FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build
WORKDIR /src
ARG JOBS=8
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -j "$JOBS" -p hushwatch-index-server -p hushwatch-engine

FROM rust:1.100.0@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build-flowlanes
ARG JOBS=8
# flowlanes expects stagelanes next to it.
COPY --from=stagelanes-src / /src/stagelanes
COPY --from=flowlanes-src / /src/flowlanes
WORKDIR /src/flowlanes
RUN cargo build --release --locked -j "$JOBS" -p flowlanes

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS base
RUN useradd --system --uid 10001 --user-group hushwatch \
 && install -d -o hushwatch -g hushwatch -m 750 /data /flows /demo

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

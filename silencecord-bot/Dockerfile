FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY silencecord-client ./silencecord-client
COPY silencecord-bot ./silencecord-bot

RUN cargo build --release -p silencecord-bot

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data --create-home silencecord

COPY --from=builder /src/target/release/silencecord-bot /usr/local/bin/silencecord-bot

VOLUME ["/data"]
USER silencecord
WORKDIR /data

ENTRYPOINT ["silencecord-bot", "--data-dir", "/data"]

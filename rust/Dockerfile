# Used by python/experiments/wan/docker-compose.yml (Table 12).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --bin hbhc-server --bin hbhc-load

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/hbhc-server /src/target/release/hbhc-load /app/

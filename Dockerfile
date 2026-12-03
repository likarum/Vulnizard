# syntax=docker/dockerfile:1
# Vulnizard: one binary, one SQLite file.
#   docker build -t vulnizard .
#   docker run -d --name vulnizard -p 127.0.0.1:8000:8000 -v vulnizard-data:/data vulnizard
#   (published on this machine only: put a reverse proxy with HTTPS in front to serve others)
#   docker exec -it vulnizard vulnizard user create admin --admin
# The base images are pinned to what their tag named on 2026-12-01: a tag can be moved, a
# digest cannot. Refresh both now and then to take their fixes:
#   docker buildx imagetools inspect rust:1-bookworm      (then debian:bookworm-slim)
FROM rust:1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
# The image is built without the repository: docker build --build-arg VULNIZARD_COMMIT=$(git rev-parse --short=7 HEAD)
ARG VULNIZARD_COMMIT=
ENV VULNIZARD_COMMIT=$VULNIZARD_COMMIT
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY collector ./collector
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --workspace --bins \
    && install -Dt /out target/release/vulnizard target/release/vulnizard-collector

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin vulnizard \
    && install -d -o vulnizard -g vulnizard /data /keys
COPY --from=build /out/vulnizard /out/vulnizard-collector /usr/local/bin/
COPY docker/container.toml /etc/vulnizard/config.toml
USER vulnizard
WORKDIR /data
VOLUME /data
EXPOSE 8000
# The configuration file sets the defaults; the Admin pages override them and are stored in the database
ENTRYPOINT ["vulnizard", "--config", "/etc/vulnizard/config.toml"]
CMD ["serve"]

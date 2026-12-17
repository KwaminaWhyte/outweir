FROM rust:1-bookworm
RUN rustup component add clippy
RUN apt-get update && apt-get install -y --no-install-recommends clang libbpf-dev linux-libc-dev python3 && rm -rf /var/lib/apt/lists/*
WORKDIR /src

# Builds and tests the desktop app for Linux. Ubuntu 22.04 has the oldest C library the app supports.
FROM ubuntu:22.04
COPY --from=rust:1-bookworm /usr/local/rustup /usr/local/rustup
COPY --from=rust:1-bookworm /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN rustup toolchain install 1.100.1 --profile minimal -c rustfmt -c clippy
# The second line is for looking at the real window: a software graphics driver and virtual screens.
RUN apt-get update && apt-get install -y --no-install-recommends \
  build-essential pkg-config ca-certificates libfontconfig-dev libwayland-dev libxkbcommon-x11-dev libx11-xcb-dev libxcb1-dev libssl-dev \
  fonts-dejavu-core mesa-vulkan-drivers libvulkan1 xvfb openbox weston xdotool imagemagick dbus dbus-x11 python3 \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /src/app

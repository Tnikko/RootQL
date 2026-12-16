FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Minimal runtime image for RootQL offline CodeQL query cells and isolated sanitizer binaries.
# CodeQL binaries/packs and compiled witness binaries are bind-mounted read-only at runtime.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    coreutils \
    libgcc-s1 \
    libstdc++6 \
    zlib1g \
 && rm -rf /var/lib/apt/lists/*

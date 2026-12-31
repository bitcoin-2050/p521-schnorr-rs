# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# What ../reproduce.sh runs in: the image of Rust 1.100.1 fixed by its digest, the packages Debian had on one
# day, and two more versions of Rust: the oldest one the crate announces, and the nightly one the fuzzer needs.
# OpenSSL is there for the tests, which compare the crate with it. Once the image is built, nothing more is
# downloaded.

FROM rust:1.100.1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e

# The archive of Debian, as it was on that day.
ARG DEBIAN_DAY=20261220T000000Z
RUN for suite in "debian trixie" "debian trixie-updates" "debian-security trixie-security"; do \
        echo "deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg]" \
            "http://snapshot.debian.org/archive/${suite% *}/$DEBIAN_DAY ${suite#* } main"; \
    done > /etc/apt/sources.list \
    && rm /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install --yes --no-install-recommends \
        clang cmake curl g++ libssl-dev make pkg-config python3 \
    && rm -rf /var/lib/apt/lists/*

# Two processors without an operating system, of 64 and 32 bits: the crate must compile for them.
ENV OLDEST_RUST=1.89.0 NIGHTLY_RUST=nightly-2026-12-20
RUN rustup component add clippy rustfmt \
    && rustup target add aarch64-unknown-none thumbv7em-none-eabi \
    && rustup toolchain install "$OLDEST_RUST" "$NIGHTLY_RUST" --profile minimal --no-self-update \
    && cargo install cargo-fuzz --version 0.13.2 --locked

COPY reproduce/fetch.sh /fetch/reproduce/
COPY tests/draft_vectors/fetch.sh /fetch/tests/draft_vectors/
RUN /fetch/reproduce/fetch.sh /reference

COPY . /crate
WORKDIR /crate
RUN for folder in . fuzz; do (cd "$folder" && cargo fetch --locked) || exit 1; done \
    && mkdir /results /work /c-library
ENV CARGO_NET_OFFLINE=true CARGO_TERM_COLOR=never PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python3", "reproduce/checks.py", "--results", "/results", "--work", "/work", "--reference", "/reference", \
    "--known-compilers"]

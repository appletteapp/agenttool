# Builds one workspace binary: docker build --build-arg BIN=api -f deploy/rust.Dockerfile .
FROM rust:1.100.1-bookworm AS build
ARG BIN
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml ./
COPY crates crates
COPY fixtures fixtures
RUN cargo build --locked --release -p "${BIN}" && cp "target/release/${BIN}" /app

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /app /app
USER nonroot
ENTRYPOINT ["/app"]

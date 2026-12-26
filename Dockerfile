FROM rust:1.99-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && cp target/release/rustytun /rustytun

FROM build AS check
# For the tests, such as --skip=NAME.
ARG TEST_ARGS=
RUN rustup component add clippy rustfmt
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo fmt --check \
    && cargo clippy --all-targets --locked -- -D warnings \
    && cargo test --locked -- $TEST_ARGS

FROM scratch
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
COPY --from=build /rustytun /rustytun
ENTRYPOINT ["/rustytun"]

# The goosecoin-3 Rust node (goosenode) for the public Rust test network (goosecoin-3-test). Not for
# goosecoin-2. No mining happens here: blocks come from pool members and miners elsewhere.
# Build from the repository root:  docker build -f node/deploy/Dockerfile .
FROM rust:1.97-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ make git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY node node
# the vendored C sources (RandomX, mldsa-native) at exactly the commits in node/vendor/PINS
RUN cd node/vendor \
    && rm -rf randomx mldsa-native \
    && git clone -q https://github.com/tevador/RandomX randomx \
    && git -C randomx checkout -q "$(awk '$1 == "randomx" { print $2 }' PINS)" \
    && git clone -q https://github.com/pq-code-package/mldsa-native mldsa-native \
    && git -C mldsa-native checkout -q "$(awk '$1 == "mldsa-native" { print $2 }' PINS)" \
    && ./check-pins.sh
RUN cd node && cargo build --release --locked -p goose-node && strip target/release/goosenode

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/node/target/release/goosenode /usr/local/bin/goosenode
COPY node/deploy/start.sh /start.sh
CMD ["sh", "/start.sh"]

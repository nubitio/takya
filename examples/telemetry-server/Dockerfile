FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build -p takya-telemetry-server --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/takya-telemetry-server /usr/local/bin/takya-telemetry-server
ENV TAKYA_TELEMETRY_BIND=0.0.0.0:8090
ENV TAKYA_TELEMETRY_DB=/data/takya-telemetry.sqlite
EXPOSE 8090
VOLUME ["/data"]
ENTRYPOINT ["takya-telemetry-server"]

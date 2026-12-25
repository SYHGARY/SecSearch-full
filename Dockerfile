FROM ubuntu:24.04 AS builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libmysqlclient-dev libssl-dev zlib1g-dev libzstd-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY include/ include/
COPY src/ src/
COPY lib/ lib/
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
    && cmake --build build --target SecSearch -j2 \
    && strip build/bin/SecSearch

FROM ubuntu:24.04 AS runtime
ENV DEBIAN_FRONTEND=noninteractive TZ=Asia/Shanghai
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmysqlclient21 libssl3t64 zlib1g libzstd1 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 secsearch \
    && useradd -u 1000 -g secsearch -m secsearch \
    && mkdir -p /app/state /etc/secsearch \
    && chown -R secsearch:secsearch /app
COPY --from=builder /src/build/bin/SecSearch /app/SecSearch
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod 755 /app/entrypoint.sh
WORKDIR /app
USER secsearch
ENV KEK_FILE=/etc/secsearch/kek.key SECSEARCH_STATE_DIR=/app/state
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["/app/SecSearch"]

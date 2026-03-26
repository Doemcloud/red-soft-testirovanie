FROM debian:12-slim AS builder

RUN apt-get update && apt-get install -y \
    cmake g++ gcc make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .

# Собираем aleksey CLI (TCG plugin требует QEMU headers — собирается отдельно)
RUN cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build

FROM debian:12-slim
COPY --from=builder /build/build/aleksey /usr/local/bin/aleksey
ENTRYPOINT ["aleksey"]

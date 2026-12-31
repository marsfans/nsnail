# nsnali 容器镜像：静态编译 + 最小运行环境
# 构建: docker build -t nsnali .
# 运行: docker run --rm --cap-add=NET_RAW nsnali -report example.com
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG MIRROR=""
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.selfMirror=${MIRROR}" \
    -o /out/nsnali .

FROM alpine:3.20
# ca-certificates 用于 HTTPS/DoH/RDAP，iputils 提供系统 ping（ICMP 降级引擎与 MTU 探测需要）
RUN apk add --no-cache ca-certificates iputils
COPY --from=build /out/nsnali /usr/local/bin/nsnali
ENV NSNALI_MIRROR=""
ENTRYPOINT ["nsnali"]

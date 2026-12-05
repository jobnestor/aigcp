FROM golang:1.22 AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -o /bin/server ./cmd/server
RUN CGO_ENABLED=1 GOOS=linux go build -o /bin/cli ./cmd/cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /bin/server /usr/local/bin/server
COPY --from=builder /bin/cli /usr/local/bin/aigcp-cli
COPY --from=builder /src/policies /etc/aigcp/policies

ENV DATABASE_URL=/data/aigcp.db
ENV POLICIES_DIR=/etc/aigcp/policies
VOLUME /data

EXPOSE 8080 80 443
ENTRYPOINT ["server"]

# --- build ---------------------------------------------------------------
FROM golang:1.26-bookworm AS build

RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler \
 && rm -rf /var/lib/apt/lists/*
RUN go install google.golang.org/protobuf/cmd/protoc-gen-go@latest \
 && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest

WORKDIR /src
COPY . .

# Generate the gRPC code, resolve modules if go.sum was not committed yet,
# and build. CGO is off: both the gRPC stack and the Postgres driver (pgx)
# are pure Go, so the binary is fully static.
RUN protoc -I proto \
      --go_out=. --go_opt=module=github.com/Neko-Nik-Org/N-Ops-Push-API \
      --go-grpc_out=. --go-grpc_opt=module=github.com/Neko-Nik-Org/N-Ops-Push-API \
      nops/push/v1/push.proto \
 && { [ -f go.sum ] || go mod tidy; } \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nops-push ./cmd/nops-push

# --- run -----------------------------------------------------------------
# distroless/static has no libc at all, no shell, and runs as uid 65532 -
# the smallest base that fits a fully static Go binary.
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/nops-push /nops-push
USER nonroot:nonroot
VOLUME ["/data"]
EXPOSE 50051

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["/nops-push", "healthcheck"]

ENTRYPOINT ["/nops-push"]

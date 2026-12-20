# The npadvisor image: used as the node agent by `record --source conntrack`.
# Cross-compiles on the build host instead of emulating the target arch.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/kevinfinalboss/npadvisor/internal/cli.version=${VERSION}" \
      -o /out/npadvisor ./cmd/npadvisor

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/npadvisor /usr/local/bin/npadvisor
ENTRYPOINT ["/usr/local/bin/npadvisor"]

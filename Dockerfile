# syntax=docker/dockerfile:1

# Build stage: := pinned to the Go version in go.mod.
FROM golang:1.27.5-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
ARG TARGETOS=linux
ARG TARGETARCH

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
      -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
      -o /out/gorp ./cmd/gorp

# Runtime: distroless static — CA certificates for HTTPS JWKS/upstream
# verification, nonroot user (UID/GID 65532), no shell or package manager.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gorp /gorp

EXPOSE 8080 9090
USER nonroot:nonroot
ENTRYPOINT ["/gorp"]
CMD ["--config=/etc/gorp/gorp.yaml"]

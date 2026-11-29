# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG GIT_SHA=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X github.com/KimoonTheCreator/exportyaks-core/internal/app.Version=${GIT_SHA}" \
    -o /out/exportyaks ./cmd/exportyaks

FROM alpine:3
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 app \
 && mkdir /data && chown app:app /data
COPY --from=build /out/exportyaks /app/exportyaks
USER app
ENV HTTP_ADDR=:8080 DB_PATH=/data/app.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["/app/exportyaks", "healthcheck"]
ENTRYPOINT ["/app/exportyaks", "serve"]

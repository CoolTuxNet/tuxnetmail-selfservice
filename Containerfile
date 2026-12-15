ARG VERSION="0.14.0"

FROM docker.io/library/golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi

COPY . .
RUN if [ ! -f go.sum ]; then go mod tidy; fi

RUN export CGO_ENABLED=0 GOOS="${TARGETOS}" && \
    if [ -n "${TARGETARCH}" ]; then export GOARCH="${TARGETARCH}"; fi && \
    go build -trimpath -ldflags="-s -w -X tuxnet-mail/internal/version.Version=${VERSION}" -o /out/tuxnet-mail ./cmd/tuxnet-mail

FROM builder AS test
RUN CGO_ENABLED=0 go test -v ./...

FROM scratch

ARG VERSION

LABEL org.opencontainers.image.title="TuxNet-Mail Self-Service Portal" \
      org.opencontainers.image.description="Web portal for TuxNet-Mail users to change passwords and create prefixed mail aliases in PostgreSQL vmail." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /out/tuxnet-mail /tuxnet-mail

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/tuxnet-mail"]

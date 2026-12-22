ARG VERSION="0.17.0"
ARG PROGRAM="TuxNet-Mail Self-Service Portal"
ARG DESCRIPTION_DE="Minimalistisches, sicherheitsgehärtetes Go-Webportal zur Verwaltung von E-Mail-Postfächern, Passwörtern, Präfix-Aliasen, Zwei-Faktor-Authentifizierung (2FA), Domains, TLS-Policies und verschlüsselten Datenbank-Backups für PostgreSQL-basierte Mailserver."
ARG DESCRIPTION_EN="Minimal, security-hardened Go web portal for managing mail accounts, passwords, prefixed aliases, two-factor authentication (2FA), domains, TLS policies, and encrypted database backups for PostgreSQL-backed mail servers."
ARG AUTHOR="Marko Oldenburg"
ARG CONTACT="development@cooltux.net"
ARG REPOSITORY="https://git.cooltux.net/marko/tuxnetmail-selfservice"
ARG GITHUB="https://github.com/CoolTuxNet/tuxnetmail-selfservice"
ARG LICENSE="GNU General Public License v3.0 (GPL-3.0-or-later)"
ARG LICENSE_SPDX="GPL-3.0-or-later"

FROM docker.io/library/golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi

COPY . .
RUN if [ ! -f go.sum ]; then go mod tidy; fi

ARG VERSION
ARG PROGRAM
ARG DESCRIPTION_DE
ARG DESCRIPTION_EN
ARG AUTHOR
ARG CONTACT
ARG REPOSITORY
ARG GITHUB
ARG LICENSE

RUN CGO_ENABLED=0 \
    PROGRAM="${PROGRAM}" \
    DESCRIPTION_DE="${DESCRIPTION_DE}" \
    DESCRIPTION_EN="${DESCRIPTION_EN}" \
    AUTHOR="${AUTHOR}" \
    CONTACT="${CONTACT}" \
    REPOSITORY="${REPOSITORY}" \
    GITHUB="${GITHUB}" \
    LICENSE="${LICENSE}" \
    go run ./cmd/gen-about \
      -containerfile Containerfile \
      -in internal/web/templates/static/about.json \
      -out internal/web/templates/static/about.json

RUN export CGO_ENABLED=0 GOOS="${TARGETOS}" && \
    if [ -n "${TARGETARCH}" ]; then export GOARCH="${TARGETARCH}"; fi && \
    go build -trimpath -ldflags="-s -w -X tuxnet-mail/internal/version.Version=${VERSION}" -o /out/tuxnet-mail ./cmd/tuxnet-mail

FROM builder AS test
RUN CONTAINER_BUILD=1 CGO_ENABLED=0 go test -v ./...

FROM scratch AS runtime

ARG VERSION
ARG PROGRAM
ARG DESCRIPTION_EN
ARG AUTHOR
ARG CONTACT
ARG REPOSITORY
ARG GITHUB
ARG LICENSE_SPDX

LABEL org.opencontainers.image.title="${PROGRAM}" \
      org.opencontainers.image.description="${DESCRIPTION_EN}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.authors="${AUTHOR} <${CONTACT}>" \
      org.opencontainers.image.vendor="${AUTHOR}" \
      org.opencontainers.image.url="${REPOSITORY}" \
      org.opencontainers.image.source="${GITHUB}" \
      org.opencontainers.image.licenses="${LICENSE_SPDX}"

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /out/tuxnet-mail /tuxnet-mail

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/tuxnet-mail"]

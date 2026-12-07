# syntax=docker/dockerfile:1

# Builder and runtime share the Debian release so the glibc and libpcap that
# NetMore links against are the ones it runs with.
ARG GO_VERSION=1.27
ARG DEBIAN=trixie

FROM golang:${GO_VERSION}-${DEBIAN} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=1 go build -trimpath -buildmode=pie -ldflags "-s -w -X main.version=${VERSION}" -o /out/netmore ./cmd/netmore

# netmore-web, the optional read-only web view of the event store
# (docker-compose.frontend.yml; build it with --target web). It is pure Go, so
# it runs from an image with nothing else in it: no shell, libraries or
# package manager. Not PIE: without cgo a PIE needs the dynamic loader, which
# the image does not have, and the binary links no C code.
FROM golang:${GO_VERSION}-${DEBIAN} AS web-build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/netmore-web ./cmd/netmore-web

FROM scratch AS web
COPY --from=web-build /out/netmore-web /netmore-web
ARG VERSION=dev
LABEL org.opencontainers.image.title="netmore-web" \
      org.opencontainers.image.description="Read-only web view of NetMore's events" \
      org.opencontainers.image.version="${VERSION}"
USER 65532:65532
EXPOSE 9180
ENTRYPOINT ["/netmore-web"]
CMD ["-listen", ":9180"]

# The NetMore image, the default target: last.
FROM debian:${DEBIAN}-slim
# libpcap: live capture. systemd: only for journalctl, to read sshd messages
# from the host's journal on systems without /var/log/auth.log. tini: reaps
# journalctl, fail2ban and `command` notifier children. tzdata: auth.log and
# the ban log use local time.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libpcap0.8t64 systemd tini tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 0750 /var/lib/netmore /var/log/netmore \
 # The systemd package generated a machine ID; containers must not share one.
 # journalctl finds the host's journal through the host's ID, mounted here.
 && : > /etc/machine-id
COPY --from=build /out/netmore /usr/local/bin/netmore
COPY contrib/docker/netmore.yaml /etc/netmore/netmore.yaml
COPY README.md netmore.example.yaml /usr/share/doc/netmore/

ARG VERSION=dev
LABEL org.opencontainers.image.title="netmore" \
      org.opencontainers.image.description="Scan reconstruction, SSH monitoring and fail2ban blocking" \
      org.opencontainers.image.version="${VERSION}"

VOLUME ["/var/lib/netmore"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/netmore"]
CMD ["run"]

VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
PREFIX  ?= /usr/local
GO_IMAGE ?= golang:1.27-alpine
IMAGE    ?= netmore

.PHONY: build test install install-fail2ban dist docker clean

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o netmore ./cmd/netmore

test:
	go test ./...

install: build
	install -m 0755 netmore $(PREFIX)/bin/netmore
	install -d -m 0750 /etc/netmore /var/lib/netmore /var/log/netmore
	[ -f /etc/netmore/netmore.yaml ] || install -m 0640 netmore.example.yaml /etc/netmore/netmore.yaml
	install -m 0644 contrib/systemd/netmore.service /etc/systemd/system/netmore.service
	touch /var/log/netmore/bans.log

install-fail2ban:
	install -m 0644 contrib/fail2ban/filter.d/netmore.conf /etc/fail2ban/filter.d/netmore.conf
	install -m 0644 contrib/fail2ban/jail.d/netmore.local /etc/fail2ban/jail.d/netmore.local
	install -d -m 0750 /var/log/netmore
	touch /var/log/netmore/bans.log

# Linux binaries built in a container (musl, dynamically linked to libpcap).
dist:
	mkdir -p dist
	for arch in amd64 arm64; do \
		docker run --rm --platform linux/$$arch -v "$(CURDIR)":/src -w /src $(GO_IMAGE) sh -c \
			"apk add --no-cache gcc musl-dev libpcap-dev >/dev/null && go build -trimpath -ldflags '$(LDFLAGS)' -o dist/netmore-linux-$$arch ./cmd/netmore"; \
	done

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

clean:
	rm -rf netmore dist

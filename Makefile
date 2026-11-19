VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GO_IMAGE ?= golang:1.27-alpine
IMAGE    ?= netmore

# Install layout. DESTDIR stages a package root; nothing outside it is touched.
DESTDIR    ?=
PREFIX     ?= /usr/local
BINDIR     ?= $(PREFIX)/bin
DOCDIR     ?= $(PREFIX)/share/doc/netmore
DATADIR    ?= $(PREFIX)/share/netmore
SYSCONFDIR ?= /etc
# systemd reads vendor units, tmpfiles.d and sysusers.d from /usr/lib and
# /usr/local/lib only; other prefixes install them under /etc.
ifneq ($(filter /usr /usr/local,$(PREFIX)),)
SYSTEMDDIR  ?= $(PREFIX)/lib/systemd/system
TMPFILESDIR ?= $(PREFIX)/lib/tmpfiles.d
SYSUSERSDIR ?= $(PREFIX)/lib/sysusers.d
else
SYSTEMDDIR  ?= $(SYSCONFDIR)/systemd/system
TMPFILESDIR ?= $(SYSCONFDIR)/tmpfiles.d
SYSUSERSDIR ?= $(SYSCONFDIR)/sysusers.d
endif
ETCUNITDIR  = $(SYSCONFDIR)/systemd/system
F2BDIR      = $(SYSCONFDIR)/fail2ban

# Every installed file goes through contrib/install/conffile.sh: it is
# replaced only if unchanged since NetMore installed it, and a copy of what
# was installed is kept under $(DATADIR)/dist to tell.
CONFFILE = sh contrib/install/conffile.sh
VENDOR   = $(DESTDIR)$(DATADIR)/dist
# conf SRC DEST [LEGACY_SHA256...]
conf = $(CONFFILE) install $(1) $(DESTDIR)$(2) $(VENDOR)$(2) $(3)
unconf = $(CONFFILE) remove $(DESTDIR)$(1) $(VENDOR)$(1) $(2)

# sha256 of files earlier versions installed, so those installs upgrade
# without being mistaken for local changes.
LEGACY_UNIT      = a126352124d3465795927f7f94c1c0bb66725fd38de118d98fda448a2069885c 4c177e0b76dbca5c60d6d71f9011483dc15b4f18cd3d0809198b0419d51c555d
LEGACY_JAIL      = a24b5e88c26528718a4d6976d7273b29971be26cd85b47b21081a9391dce4a2b
LEGACY_FILTER    = af956ec1890b17881661c070818975f5a1405d555bd787955885b4a5029b6786
LEGACY_LOGROTATE = 6618d15e796b2b21135d9d47a0567e9da5a9136f4968a52accd19e60d8802fbb
LEGACY_DROPIN    = d276434bb1bc48b9a571a5cc9e18ebea241fa0d87a8e833aced91a196290c4ce
LEGACY_SYSUSERS  = 3598cee13c7df90015cb3d3fb6ed9004d7a4b65af4726b99c2f9e9fbdfb9bce9

# systemctl only on a system booted with systemd, never when staging into DESTDIR.
SYSTEMCTL = $(if $(DESTDIR),true,$(shell [ -d /run/systemd/system ] && command -v systemctl || echo true))
TMPFILES  = $(if $(DESTDIR),true,$(shell [ -d /run/systemd/system ] && command -v systemd-tmpfiles || echo true))
LIVE      = $(if $(DESTDIR),false,true)

# The shipped units use the default layout; rewrite paths for this one.
UNIT_SED = sed -e 's|/usr/local/bin/netmore|$(BINDIR)/netmore|' \
               -e 's|/usr/local/share/doc/netmore|$(DOCDIR)|' \
               -e 's|/etc/netmore|$(SYSCONFDIR)/netmore|g'

DOCS = contrib/logging contrib/kubernetes contrib/podman

# After the last install target on the command line, check how NetMore fits
# with the software on this host (earlier ones would report what a later
# target is about to install).
LAST_INSTALL = $(or $(lastword $(filter install install-fail2ban install-unprivileged,$(MAKECMDGOALS))),install)
define doctor
	@if [ "$(LAST_INSTALL)" = "$(1)" ] && $(LIVE) && [ -x $(DESTDIR)$(BINDIR)/netmore ] && [ -r $(SYSCONFDIR)/netmore/netmore.yaml ]; then \
		echo "Checking how NetMore fits with the software on this host (netmore doctor):"; \
		$(BINDIR)/netmore doctor -c $(SYSCONFDIR)/netmore/netmore.yaml || true; \
	fi
endef

.PHONY: build test install install-unprivileged install-fail2ban uninstall uninstall-fail2ban dist docker clean

build:
	go build -trimpath -ldflags '$(LDFLAGS)' -o netmore ./cmd/netmore

test:
	go test ./...
	sh contrib/install/test.sh

build/netmore.service: contrib/systemd/netmore.service
	@mkdir -p build
	$(UNIT_SED) $< > $@

build/unprivileged.conf: contrib/systemd/unprivileged.conf
	@mkdir -p build
	$(UNIT_SED) $< > $@

install: build build/netmore.service
	install -d -m 0755 $(DESTDIR)$(BINDIR) $(DESTDIR)$(DOCDIR)
	install -d -m 0750 $(DESTDIR)$(SYSCONFDIR)/netmore $(DESTDIR)/var/lib/netmore $(DESTDIR)/var/log/netmore
	install -m 0755 netmore $(DESTDIR)$(BINDIR)/netmore
	[ -f $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.yaml ] || install -m 0640 netmore.example.yaml $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.yaml
	install -m 0644 README.md netmore.example.yaml $(DESTDIR)$(DOCDIR)/
	for d in $(DOCS); do \
		install -d -m 0755 $(DESTDIR)$(DOCDIR)/$${d#contrib/} || exit 1; \
		for f in $$d/*; do [ ! -f "$$f" ] || install -m 0644 "$$f" $(DESTDIR)$(DOCDIR)/$${d#contrib/}/ || exit 1; done; \
	done
	$(call conf,build/netmore.service,$(SYSTEMDDIR)/netmore.service)
	$(call conf,contrib/systemd/netmore.tmpfiles,$(TMPFILESDIR)/netmore.conf)
	$(call conf,contrib/logrotate/netmore,$(SYSCONFDIR)/logrotate.d/netmore,$(LEGACY_LOGROTATE))
	@# Older versions put the unit in /etc, where it would shadow the new one.
	@if [ "$(SYSTEMDDIR)" != "$(ETCUNITDIR)" ]; then \
		MIGRATE_NOTE="it overrides $(SYSTEMDDIR)/netmore.service; move your changes into a drop-in (systemctl edit netmore) and delete it" \
		$(CONFFILE) migrate $(DESTDIR)$(ETCUNITDIR)/netmore.service $(LEGACY_UNIT); \
	fi
	touch $(DESTDIR)/var/log/netmore/bans.log
	$(SYSTEMCTL) daemon-reload
	@# `systemctl enable` linked the old /etc unit; point the link at the new one.
	@if [ -L $(DESTDIR)$(ETCUNITDIR)/multi-user.target.wants/netmore.service ] && \
	    [ ! -e $(DESTDIR)$(ETCUNITDIR)/multi-user.target.wants/netmore.service ]; then \
		$(SYSTEMCTL) reenable netmore; \
	fi
	$(call doctor,install)

# Run the service as the `netmore` user instead of root (set
# fail2ban.mode: log). Delete the drop-in to go back to root.
install-unprivileged: build/unprivileged.conf
	$(call conf,contrib/systemd/netmore.sysusers,$(SYSUSERSDIR)/netmore.conf)
	$(call conf,build/unprivileged.conf,$(ETCUNITDIR)/netmore.service.d/unprivileged.conf,$(LEGACY_DROPIN))
	$(call conf,contrib/systemd/netmore-unprivileged.tmpfiles,$(SYSCONFDIR)/tmpfiles.d/netmore.conf)
	@if [ "$(SYSUSERSDIR)" != "$(SYSCONFDIR)/sysusers.d" ]; then \
		$(CONFFILE) migrate $(DESTDIR)$(SYSCONFDIR)/sysusers.d/netmore.conf $(LEGACY_SYSUSERS); \
	fi
	if $(LIVE); then \
		systemd-sysusers $(SYSUSERSDIR)/netmore.conf && \
		chgrp netmore $(SYSCONFDIR)/netmore $(SYSCONFDIR)/netmore/netmore.yaml && \
		$(TMPFILES) --create $(SYSCONFDIR)/tmpfiles.d/netmore.conf; \
		case "$$(stat -c %a $(SYSCONFDIR)/netmore/netmore.yaml)" in \
		?[4-7]?) ;; \
		*) echo "netmore install: $(SYSCONFDIR)/netmore/netmore.yaml is not group-readable; the netmore user cannot read it (chmod g+r)" >&2 ;; \
		esac; \
	fi
	$(SYSTEMCTL) daemon-reload
	$(call doctor,install-unprivileged)

install-fail2ban:
	$(call conf,contrib/fail2ban/filter.d/netmore.conf,$(F2BDIR)/filter.d/netmore.conf,$(LEGACY_FILTER))
	$(call conf,contrib/fail2ban/action.d/netmore-iptables-raw.conf,$(F2BDIR)/action.d/netmore-iptables-raw.conf)
	$(call conf,contrib/fail2ban/jail.d/netmore.conf,$(F2BDIR)/jail.d/netmore.conf)
	@# Older versions shipped the jail as netmore.local, the admin's file.
	MIGRATE_NOTE="fail2ban now reads it as your overrides of jail.d/netmore.conf" \
		$(CONFFILE) migrate $(DESTDIR)$(F2BDIR)/jail.d/netmore.local $(LEGACY_JAIL)
	$(call conf,contrib/systemd/netmore.tmpfiles,$(TMPFILESDIR)/netmore.conf)
	install -d -m 0750 $(DESTDIR)/var/log/netmore
	touch $(DESTDIR)/var/log/netmore/bans.log
	@echo "Now reload fail2ban: sudo fail2ban-client reload"
	$(call doctor,install-fail2ban)

# Keeps the configuration, the event store, the ban log, the netmore user,
# every file you changed, and the fail2ban integration (uninstall-fail2ban).
uninstall:
	-$(SYSTEMCTL) disable --now netmore 2>/dev/null
	rm -f $(DESTDIR)$(BINDIR)/netmore
	$(call unconf,$(SYSTEMDDIR)/netmore.service,$(LEGACY_UNIT))
	$(call unconf,$(SYSCONFDIR)/logrotate.d/netmore,$(LEGACY_LOGROTATE))
	$(call unconf,$(ETCUNITDIR)/netmore.service.d/unprivileged.conf,$(LEGACY_DROPIN))
	$(call unconf,$(SYSUSERSDIR)/netmore.conf,$(LEGACY_SYSUSERS))
	$(call unconf,$(SYSCONFDIR)/tmpfiles.d/netmore.conf)
	@if [ -e $(DESTDIR)$(F2BDIR)/jail.d/netmore.conf ] || [ -e $(DESTDIR)$(F2BDIR)/jail.d/netmore.local ]; then \
		echo "netmore install: kept $(TMPFILESDIR)/netmore.conf: the netmore fail2ban jail needs its log file (make uninstall-fail2ban removes both)" >&2; \
	else \
		$(CONFFILE) remove $(DESTDIR)$(TMPFILESDIR)/netmore.conf $(VENDOR)$(TMPFILESDIR)/netmore.conf; \
	fi
	rm -f $(DESTDIR)$(DOCDIR)/README.md $(DESTDIR)$(DOCDIR)/netmore.example.yaml
	for d in $(DOCS); do rm -rf $(DESTDIR)$(DOCDIR)/$${d#contrib/}; done
	-rmdir $(DESTDIR)$(ETCUNITDIR)/netmore.service.d $(DESTDIR)$(DOCDIR) 2>/dev/null
	-[ ! -d $(VENDOR) ] || find $(VENDOR) -depth -type d -empty -delete
	$(SYSTEMCTL) daemon-reload

# Removes the jail, filter and action unless you added overrides in
# jail.d/netmore.local (fail2ban would then fail to load the jail's filter).
uninstall-fail2ban:
	@if [ -e $(DESTDIR)$(F2BDIR)/jail.d/netmore.local ]; then \
		echo "netmore install: kept the netmore jail, filter and action: $(F2BDIR)/jail.d/netmore.local still configures the jail; remove it first" >&2; \
	else \
		$(CONFFILE) remove $(DESTDIR)$(F2BDIR)/jail.d/netmore.conf $(VENDOR)$(F2BDIR)/jail.d/netmore.conf && \
		$(CONFFILE) remove $(DESTDIR)$(F2BDIR)/filter.d/netmore.conf $(VENDOR)$(F2BDIR)/filter.d/netmore.conf $(LEGACY_FILTER) && \
		$(CONFFILE) remove $(DESTDIR)$(F2BDIR)/action.d/netmore-iptables-raw.conf $(VENDOR)$(F2BDIR)/action.d/netmore-iptables-raw.conf; \
		if [ ! -e $(DESTDIR)$(F2BDIR)/jail.d/netmore.conf ] && [ ! -e $(DESTDIR)$(BINDIR)/netmore ]; then \
			$(CONFFILE) remove $(DESTDIR)$(TMPFILESDIR)/netmore.conf $(VENDOR)$(TMPFILESDIR)/netmore.conf; \
		fi; \
	fi
	-@[ ! -d $(VENDOR) ] || find $(VENDOR) -depth -type d -empty -delete
	@if $(LIVE) && command -v fail2ban-client >/dev/null; then \
		fail2ban-client -t >/dev/null 2>&1 && echo "fail2ban configuration OK; reload it: sudo fail2ban-client reload" || \
		{ echo "netmore install: fail2ban's configuration no longer loads:" >&2; fail2ban-client -t >&2; }; \
	fi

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
	rm -rf netmore dist build

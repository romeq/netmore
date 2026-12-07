# sudo make install in a checkout someone else owns: git's ownership check
# would hide the version from root, and NetMore does not use Go's own VCS
# stamping (-buildvcs=false), which fails there.
VERSION ?= $(shell git -c safe.directory='$(CURDIR)' describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
# Position-independent, so ASLR also moves NetMore's own code: it runs as root
# and links libpcap, C that handles every packet. Go defaults to non-PIE on
# Linux.
BUILDFLAGS := -buildvcs=false -trimpath -buildmode=pie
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
UNITDIR  = $(SYSCONFDIR)/systemd/system
FAIL2BAN = $(SYSCONFDIR)/fail2ban
DOCS     = logging kubernetes podman
export DESTDIR BINDIR DOCDIR DATADIR SYSCONFDIR SYSUSERSDIR TMPFILESDIR
# The layout as make arguments. make upgrade, and the netmore-upgrade that
# make install leaves, install new versions with the same layout.
LAYOUT = PREFIX=$(PREFIX) BINDIR=$(BINDIR) DOCDIR=$(DOCDIR) DATADIR=$(DATADIR) SYSCONFDIR=$(SYSCONFDIR) \
	SYSTEMDDIR=$(SYSTEMDDIR) TMPFILESDIR=$(TMPFILESDIR) SYSUSERSDIR=$(SYSUSERSDIR)

# Installs, removes and migrates configuration files without overwriting
# local changes; the top of the script explains how.
CONFFILE = sh contrib/install/conffile.sh
# systemctl, netmore doctor and other steps on the running system. They do
# nothing while staging into DESTDIR.
HOST = sh contrib/install/host.sh

# netmore doctor runs after the last install target on the command line only:
# after an earlier one it would report what a later one is about to install.
LAST_INSTALL = $(lastword $(filter install install-unprivileged install-fail2ban install-web,$(MAKECMDGOALS)))
DOCTOR       = $(if $(filter $@,$(LAST_INSTALL)),$(HOST) doctor)

# The fail2ban jail. Its filter, action and ban log stay while it is installed.
JAIL = $(FAIL2BAN)/jail.d/netmore.conf $(FAIL2BAN)/jail.d/netmore.local

# make install-web enables and (re)starts the frontend; make upgrade sets
# this empty, so a socket the admin disabled stays disabled.
WEB_START = $(HOST) web-start
# Only make install-web writes this, and make upgrade reinstalls the
# frontend only where it exists: nothing else installs it, not even a
# netmore-web binary that is already in BINDIR.
WEB_MARK = $(DATADIR)/web-installed

.PHONY: build build-web test install install-docs install-unprivileged install-fail2ban install-web upgrade uninstall uninstall-fail2ban uninstall-web dist docker clean

build:
	go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o netmore ./cmd/netmore

# The web frontend needs no C: without cgo it runs wherever the build does.
build-web:
	CGO_ENABLED=0 go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o netmore-web ./cmd/netmore-web

test:
	go test ./...
	sh contrib/install/test.sh
	sh contrib/install/upgrade-test.sh

install: build install-docs
	install -d -m 0755 $(DESTDIR)$(BINDIR)
	install -d -m 0750 $(DESTDIR)$(SYSCONFDIR)/netmore $(DESTDIR)/var/lib/netmore $(DESTDIR)/var/log/netmore
	install -m 0755 netmore $(DESTDIR)$(BINDIR)/netmore
	@# netmore-upgrade: make upgrade with this checkout and layout filled in.
	sed -e "s|^checkout=\$$|checkout='$(CURDIR)'|" -e "s|^layout=\$$|layout='$(LAYOUT)'|" \
		contrib/install/upgrade.sh >$(DESTDIR)$(BINDIR)/netmore-upgrade
	chmod 0755 $(DESTDIR)$(BINDIR)/netmore-upgrade
	[ -e $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.yaml ] || install -m 0640 netmore.example.yaml $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.yaml
	@# Secrets the config refers to; systemd reads it as root, nobody else needs to.
	[ -e $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.env ] || install -m 0600 /dev/null $(DESTDIR)$(SYSCONFDIR)/netmore/netmore.env
	$(CONFFILE) install contrib/systemd/netmore.service $(SYSTEMDDIR)/netmore.service
	$(CONFFILE) install contrib/systemd/netmore.tmpfiles $(TMPFILESDIR)/netmore.conf
	$(CONFFILE) install contrib/logrotate/netmore $(SYSCONFDIR)/logrotate.d/netmore
	$(CONFFILE) install contrib/systemd/netmore-upgrade.service $(SYSTEMDDIR)/netmore-upgrade.service
	$(CONFFILE) install contrib/systemd/netmore-upgrade.timer $(SYSTEMDDIR)/netmore-upgrade.timer
	@# What is installed, for make upgrade (empty outside a git checkout).
	install -d -m 0755 $(DESTDIR)$(DATADIR)
	git -c safe.directory='$(CURDIR)' rev-parse HEAD >$(DESTDIR)$(DATADIR)/installed-commit 2>/dev/null || \
		rm -f $(DESTDIR)$(DATADIR)/installed-commit
	@# Not touch: the netmore user owns this directory when the service runs
	@# unprivileged, and touch creates the file a symlink left there points to.
	[ -e $(DESTDIR)/var/log/netmore/bans.log ] || install -m 0640 /dev/null $(DESTDIR)/var/log/netmore/bans.log
ifneq ($(SYSTEMDDIR),$(UNITDIR))
	@# Older versions installed the unit in /etc, where it overrides this one.
	$(CONFFILE) migrate contrib/systemd/netmore.service $(UNITDIR)/netmore.service \
		"it overrides $(SYSTEMDDIR)/netmore.service; move your changes into a drop-in (systemctl edit netmore) and delete it"
endif
	$(HOST) reload
	$(HOST) relink
	$(DOCTOR)

install-docs:
	install -d -m 0755 $(DESTDIR)$(DOCDIR) $(addprefix $(DESTDIR)$(DOCDIR)/,$(DOCS))
	install -m 0644 README.md netmore.example.yaml $(DESTDIR)$(DOCDIR)
	for d in $(DOCS); do install -m 0644 contrib/$$d/* $(DESTDIR)$(DOCDIR)/$$d || exit 1; done

# Run the service as the `netmore` user instead of root (set
# fail2ban.mode: log). Delete the drop-in to go back to root.
install-unprivileged:
	$(CONFFILE) install contrib/systemd/netmore.sysusers $(SYSUSERSDIR)/netmore.conf
	$(CONFFILE) install contrib/systemd/unprivileged.conf $(UNITDIR)/netmore.service.d/unprivileged.conf
	$(CONFFILE) install contrib/systemd/netmore-unprivileged.tmpfiles $(SYSCONFDIR)/tmpfiles.d/netmore.conf
	$(HOST) add-user
	$(HOST) reload
	$(DOCTOR)

install-fail2ban:
	$(CONFFILE) install contrib/fail2ban/filter.d/netmore.conf $(FAIL2BAN)/filter.d/netmore.conf
	$(CONFFILE) install contrib/fail2ban/action.d/netmore-iptables-raw.conf $(FAIL2BAN)/action.d/netmore-iptables-raw.conf
	$(CONFFILE) install contrib/fail2ban/jail.d/netmore.conf $(FAIL2BAN)/jail.d/netmore.conf
	@# Older versions shipped the jail as netmore.local, the name for the admin's overrides.
	$(CONFFILE) migrate contrib/fail2ban/jail.d/netmore.local $(FAIL2BAN)/jail.d/netmore.local \
		"fail2ban now reads it as your overrides of jail.d/netmore.conf"
	$(CONFFILE) install contrib/systemd/netmore.tmpfiles $(TMPFILESDIR)/netmore.conf
	install -d -m 0750 $(DESTDIR)/var/log/netmore
	[ -e $(DESTDIR)/var/log/netmore/bans.log ] || install -m 0640 /dev/null $(DESTDIR)/var/log/netmore/bans.log
	@echo "Now reload fail2ban: sudo fail2ban-client reload"
	$(DOCTOR)

# The optional web frontend: a read-only view of the event store on
# 127.0.0.1:9180, started by systemd socket activation as a throwaway user
# that can read the store and nothing else (contrib/systemd/netmore-web.*).
# The password is generated into $(SYSCONFDIR)/netmore/web-password. No
# other target installs it: make install leaves it out, and make upgrade
# keeps it at NetMore's version only once this has run ($(WEB_MARK));
# make uninstall-web removes it.
install-web: build-web
	install -d -m 0755 $(DESTDIR)$(BINDIR)
	install -m 0755 netmore-web $(DESTDIR)$(BINDIR)/netmore-web
	$(CONFFILE) install contrib/systemd/netmore-web.sysusers $(SYSUSERSDIR)/netmore-web.conf
	$(CONFFILE) install contrib/systemd/netmore-web.tmpfiles $(TMPFILESDIR)/netmore-web.conf
	$(CONFFILE) install contrib/systemd/netmore-web.service $(SYSTEMDDIR)/netmore-web.service
	$(CONFFILE) install contrib/systemd/netmore-web.socket $(SYSTEMDDIR)/netmore-web.socket
	install -d -m 0755 $(DESTDIR)$(DATADIR)
	echo "make install-web installed netmore-web; make upgrade reinstalls it while this file exists" >$(DESTDIR)$(WEB_MARK)
	$(HOST) reload
	$(HOST) web-setup
	$(WEB_START)
	$(DOCTOR)

# Upgrades to the newest commit of the branch this checkout follows, checks
# and restarts it, and rolls back a version that does not start. TO=BRANCH
# follows another branch; TO=COMMIT or TO=TAG installs that version and pins
# the checkout there. contrib/install/upgrade.sh explains the rest.
upgrade:
	NETMORE_CHECKOUT='$(CURDIR)' NETMORE_LAYOUT='$(LAYOUT)' sh contrib/install/upgrade.sh $(TO)

# Keeps the configuration, the event store, the ban log, the netmore user,
# every file you changed, and the fail2ban integration (uninstall-fail2ban).
uninstall: uninstall-web
	$(HOST) stop
	rm -f $(DESTDIR)$(BINDIR)/netmore $(DESTDIR)$(BINDIR)/netmore-upgrade $(DESTDIR)$(DATADIR)/installed-commit
	$(CONFFILE) remove contrib/systemd/netmore-upgrade.service $(SYSTEMDDIR)/netmore-upgrade.service
	$(CONFFILE) remove contrib/systemd/netmore-upgrade.timer $(SYSTEMDDIR)/netmore-upgrade.timer
	$(CONFFILE) remove contrib/systemd/netmore.service $(SYSTEMDDIR)/netmore.service
	$(CONFFILE) remove contrib/systemd/netmore.tmpfiles $(TMPFILESDIR)/netmore.conf $(JAIL)
	$(CONFFILE) remove contrib/logrotate/netmore $(SYSCONFDIR)/logrotate.d/netmore
	$(CONFFILE) remove contrib/systemd/netmore.sysusers $(SYSUSERSDIR)/netmore.conf
	$(CONFFILE) remove contrib/systemd/unprivileged.conf $(UNITDIR)/netmore.service.d/unprivileged.conf
	$(CONFFILE) remove contrib/systemd/netmore-unprivileged.tmpfiles $(SYSCONFDIR)/tmpfiles.d/netmore.conf
	rm -rf $(DESTDIR)$(DOCDIR)/README.md $(DESTDIR)$(DOCDIR)/netmore.example.yaml $(addprefix $(DESTDIR)$(DOCDIR)/,$(DOCS))
	-rmdir $(DESTDIR)$(UNITDIR)/netmore.service.d $(DESTDIR)$(DOCDIR) 2>/dev/null
	$(HOST) reload

# Keeps the password and the netmore-readers group; the group's read access
# to the event store goes (with setfacl, from the acl package).
uninstall-web:
	$(HOST) web-stop
	rm -f $(DESTDIR)$(BINDIR)/netmore-web $(DESTDIR)$(WEB_MARK)
	$(CONFFILE) remove contrib/systemd/netmore-web.socket $(SYSTEMDDIR)/netmore-web.socket
	$(CONFFILE) remove contrib/systemd/netmore-web.service $(SYSTEMDDIR)/netmore-web.service
	$(CONFFILE) remove contrib/systemd/netmore-web.tmpfiles $(TMPFILESDIR)/netmore-web.conf
	$(CONFFILE) remove contrib/systemd/netmore-web.sysusers $(SYSUSERSDIR)/netmore-web.conf
	$(HOST) reload
	$(HOST) web-unacl

# Removes the jail, filter and action, but keeps all three while
# jail.d/netmore.local configures the jail (fail2ban would fail to load it).
uninstall-fail2ban:
	$(CONFFILE) remove contrib/fail2ban/jail.d/netmore.conf $(FAIL2BAN)/jail.d/netmore.conf $(FAIL2BAN)/jail.d/netmore.local
	$(CONFFILE) remove contrib/fail2ban/filter.d/netmore.conf $(FAIL2BAN)/filter.d/netmore.conf $(JAIL)
	$(CONFFILE) remove contrib/fail2ban/action.d/netmore-iptables-raw.conf $(FAIL2BAN)/action.d/netmore-iptables-raw.conf $(JAIL)
	$(CONFFILE) remove contrib/systemd/netmore.tmpfiles $(TMPFILESDIR)/netmore.conf $(JAIL) $(BINDIR)/netmore
	$(HOST) check-fail2ban

# Linux binaries built in a container (musl, dynamically linked to libpcap).
dist:
	mkdir -p dist
	for arch in amd64 arm64; do \
		docker run --rm --platform linux/$$arch -v "$(CURDIR)":/src -w /src $(GO_IMAGE) sh -c \
			"apk add --no-cache gcc musl-dev libpcap-dev >/dev/null && go build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o dist/netmore-linux-$$arch ./cmd/netmore"; \
	done

docker:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

clean:
	rm -rf netmore netmore-web dist build

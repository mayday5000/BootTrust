# BootTrust Toolkit — Distro Packaging Makefile
# Installs read-only toolkit tree to $(DESTDIR)$(PREFIX)/share/boottrust-toolkit
# and exposes a single clean CLI entrypoint at $(DESTDIR)$(PREFIX)/bin/boottrust
# plus bash/zsh completions and manpage (Debian / Kali / BlackArch standard layout).

PREFIX      ?= /usr
BINDIR      ?= $(PREFIX)/bin
DATADIR     ?= $(PREFIX)/share/boottrust-toolkit
MANDIR      ?= $(PREFIX)/share/man/man1
BASHCOMPDIR ?= $(PREFIX)/share/bash-completion/completions
ZSHCOMPDIR  ?= $(PREFIX)/share/zsh/vendor-completions

ROOT        := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)

.PHONY: install uninstall check-layout

install:
	install -d "$(DESTDIR)$(BINDIR)"
	install -d "$(DESTDIR)$(DATADIR)"
	install -d "$(DESTDIR)$(DATADIR)/scripts/lib"
	install -d "$(DESTDIR)$(DATADIR)/profiles"
	install -d "$(DESTDIR)$(DATADIR)/labs"
	install -d "$(DESTDIR)$(DATADIR)/release/uefi"
	install -d "$(DESTDIR)$(DATADIR)/release/win32"
	install -d "$(DESTDIR)$(MANDIR)"
	install -d "$(DESTDIR)$(BASHCOMPDIR)"
	install -d "$(DESTDIR)$(ZSHCOMPDIR)"
	install -m 0755 "$(ROOT)/boottrust" "$(DESTDIR)$(DATADIR)/boottrust"
	for f in "$(ROOT)"/*.sh; do \
		[ -f "$$f" ] && install -m 0755 "$$f" "$(DESTDIR)$(DATADIR)/$$(basename "$$f")"; \
	done
	install -m 0644 "$(ROOT)/scripts/qemu_common.sh" "$(DESTDIR)$(DATADIR)/scripts/qemu_common.sh"
	install -m 0644 "$(ROOT)/scripts/collect_windows_telemetry.ps1" "$(DESTDIR)$(DATADIR)/scripts/collect_windows_telemetry.ps1"
	for f in "$(ROOT)"/scripts/lib/*.py "$(ROOT)"/scripts/lib/*.sh; do \
		[ -f "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DATADIR)/scripts/lib/$$(basename "$$f")"; \
	done
	for f in "$(ROOT)"/profiles/*; do \
		[ -f "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DATADIR)/profiles/$$(basename "$$f")"; \
	done
	install -m 0644 "$(ROOT)/autounattend.xml" "$(DESTDIR)$(DATADIR)/autounattend.xml"
	install -m 0644 "$(ROOT)/winpeshl.ini" "$(DESTDIR)$(DATADIR)/winpeshl.ini"
	install -m 0644 "$(ROOT)/LICENSE" "$(DESTDIR)$(DATADIR)/LICENSE"
	install -m 0644 "$(ROOT)/THIRD_PARTY_NOTICES.md" "$(DESTDIR)$(DATADIR)/THIRD_PARTY_NOTICES.md"
	cp -a "$(ROOT)/labs/." "$(DESTDIR)$(DATADIR)/labs/"
	for f in "$(ROOT)"/release/uefi/*.efi; do \
		[ -f "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DATADIR)/release/uefi/$$(basename "$$f")"; \
	done
	for f in "$(ROOT)"/release/win32/*.exe; do \
		[ -f "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DATADIR)/release/win32/$$(basename "$$f")"; \
	done
	ln -sf "$(DATADIR)/boottrust" "$(DESTDIR)$(BINDIR)/boottrust"
	install -m 0644 "$(ROOT)/packaging/boottrust.1" "$(DESTDIR)$(MANDIR)/boottrust.1"
	install -m 0644 "$(ROOT)/packaging/completions/boottrust.bash" "$(DESTDIR)$(BASHCOMPDIR)/boottrust"
	install -m 0644 "$(ROOT)/packaging/completions/_boottrust" "$(DESTDIR)$(ZSHCOMPDIR)/_boottrust"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/boottrust"
	rm -f "$(DESTDIR)$(MANDIR)/boottrust.1"
	rm -f "$(DESTDIR)$(BASHCOMPDIR)/boottrust"
	rm -f "$(DESTDIR)$(ZSHCOMPDIR)/_boottrust"
	rm -rf "$(DESTDIR)$(DATADIR)"

check-layout:
	@test -x "$(DESTDIR)$(BINDIR)/boottrust"
	@test -f "$(DESTDIR)$(DATADIR)/boottrust"
	@test -f "$(DESTDIR)$(MANDIR)/boottrust.1"
	@test -f "$(DESTDIR)$(BASHCOMPDIR)/boottrust"
	@test -f "$(DESTDIR)$(ZSHCOMPDIR)/_boottrust"
	@echo "[+] BootTrust Toolkit distro package layout verified under $(DESTDIR)$(PREFIX)"

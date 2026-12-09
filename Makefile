# AirPlay 2 for hassmic: one static Rust program for the Echos (32-bit ARM, musl) in a package (.hmp), and the same
# receiver as a plain Linux program (`standalone`) to try it from a Mac against a Raspberry Pi.  docs/DESIGN.md.
#
#   make                 build/<id>-<version>.hmp: the plugin, signed with your author key (KEY): what a release publishes
#   make standalone      build/standalone-aarch64: the receiver on plain Linux (a Raspberry Pi 4 or 5, 64-bit OS);
#                        build/standalone-x86_64 the same for a 64-bit PC (CI builds both)
#   make unit            the workspace's tests on this machine (the protocol's vectors run anywhere; the client's
#                        socket tests, ap-hassmic's, on Linux only: a Raspberry Pi runs them all)
#   make arm-unit        ap-hassmic's tests for the Echo's armv7 target, under qemu-arm (Linux, qemu-user)
#   make notices         the third-party notices at the end of LICENSE, from rust/Cargo.lock (notices-check: current?)
#   make key             your author key: secrets/author.key (never in git, keep it) and keys/author.pub
#   make rustup          rustup into toolchain/ (git-ignored), its installer's published checksum checked
#   make index-check     the plugin index's checks on the package (INDEX: a checkout of hassmic-plugins; RELEASED=<the
#                        release's asset>)
#   make release-test    the release's packing (tools/release.sh, as release.yml runs it) with a throwaway key, the
#                        workflows read as data, and index-check's own test (the tools' tests, as CI runs them)
#   make sync | drift    take the SDK from HASSMIC | say where sdk/ differs from it (tools/sync.sh)
#   make clean
#
# The plugin's id, name and version are manifest.json's, and everything here reads them from there.  Rust: rustup's
# toolchain in toolchain/ when `make rustup` put it there, else cargo from PATH; rust/rust-toolchain.toml names the
# version and the targets, and rustup installs them on the first build.  No C compiler is needed: Rust's musl
# targets link statically with their own musl and rust-lld (rust/.cargo/config.toml).
HASSMIC ?= ../echo-dot-assist
INDEX ?= ../hassmic-plugins
manifest = $(shell python3 -c 'import json; print(json.load(open("manifest.json"))["$(1)"])')
ID := $(call manifest,id)
VERSION := $(call manifest,version)
KEY ?= secrets/author.key

TC := $(abspath toolchain)
RUSTENV := $(if $(wildcard toolchain/cargo/bin/cargo),RUSTUP_HOME=$(TC)/rustup CARGO_HOME=$(TC)/cargo PATH=$(TC)/cargo/bin:$$PATH,)
CARGO := $(RUSTENV) cargo
ARM := armv7-unknown-linux-musleabihf
RSSRC := $(shell find rust/src rust/crates \( -name '*.rs' -o -name Cargo.toml \) -not -path '*/target/*' 2>/dev/null) \
         rust/Cargo.toml rust/Cargo.lock rust/rust-toolchain.toml rust/.cargo/config.toml
PKG := build/$(ID)-$(VERSION).hmp

all: $(PKG)

# the plugin: the workspace's `plugin` program for the Echo, checked for the rules a file shows (static, no
# interpreter, a stack not executable, no segment both writable and executable)
build/$(ID): $(RSSRC)
	@mkdir -p build
	cd rust && $(CARGO) build --release --locked --target $(ARM) --bin plugin
	cp rust/target/$(ARM)/release/plugin $@
	python3 sdk/plugcheck.py elf $@

# Your signature only: a package that installs from a file as a sideload.  What lists it is the plugin index, which
# adds its own signature (listing.sig) to the release asset it fetches (README.md "Getting listed")
$(PKG): build/$(ID) manifest.json LICENSE sdk/plugcheck.py
	$(if $(wildcard $(KEY)),,$(error $(KEY): no author key (make key, or KEY=<file>)))
	python3 sdk/plugcheck.py pack manifest.json build/$(ID) $(KEY) $@ --license LICENSE

# the receiver as a plain Linux program, static, for a Raspberry Pi (or any 64-bit ARM Linux): copy it over and run
# it there (`./standalone-aarch64 --help`); build/standalone-x86_64 for a 64-bit PC (rust-toolchain.toml's targets)
standalone: build/standalone-aarch64
build/standalone-aarch64 build/standalone-x86_64: build/standalone-%: $(RSSRC)
	@mkdir -p build
	cd rust && $(CARGO) build --release --locked --target $*-unknown-linux-musl --bin standalone
	cp rust/target/$*-unknown-linux-musl/release/standalone $@

unit:
	cd rust && $(CARGO) test --locked --workspace

# the hassmic client's tests built for the Echo's target and run under qemu-arm (on Linux: qemu-user), so its 32-bit
# paths run (the ARM system call numbers, the 32-bit timespec, the control-message and siginfo layouts); QEMU_ARM
# names another emulator
QEMU_ARM ?= qemu-arm
arm-unit:
	cd rust && CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_RUNNER=$(QEMU_ARM) $(CARGO) test --locked --target $(ARM) -p ap-hassmic

# the third-party notices at the end of LICENSE, which the package carries: written from rust/Cargo.lock for the
# plugin's crates (tools/notices.py); notices-check fails when they are not current (CI, after the build)
notices:
	PATH="$(TC)/cargo/bin:$$PATH" python3 tools/notices.py
notices-check:
	PATH="$(TC)/cargo/bin:$$PATH" python3 tools/notices.py --check

rustup:
	tools/rustup.sh

# RELEASED: the release's own asset, downloaded (gh release download v<version> -p '<id>-<version>.hmp'): the entry
# names its bytes, and its attestation is checked where gh is there.  Without it: this tree's build, a preview
index-check: $(if $(RELEASED),,$(PKG))
	python3 tools/indexcheck.py $(INDEX) $(or $(RELEASED),$(PKG)) $(if $(RELEASED),--released)

# tools/release.sh as the release workflow runs it, with a throwaway key, and its refusals (tools/release_test.py);
# the workflows read as data (tools/workflow_test.py) and that test against broken copies of them; index-check's own
# words against a stand-in index (tools/indexcheck_test.py)
release-test:
	python3 tools/workflow_test.py
	python3 tools/workflow_breaks.py
	python3 tools/indexcheck_test.py
	python3 tools/release_test.py

# ---- your key, the SDK

key:
	$(if $(wildcard secrets/author.key),$(error secrets/author.key is there already: an Echo takes updates of an installed plugin only from the key it was installed with (README.md "Your key")))
	@mkdir -p secrets keys
	python3 sdk/plugcheck.py keygen secrets/author.key keys/author.pub

sync:
	tools/sync.sh $(HASSMIC)
drift:
	tools/sync.sh --check $(HASSMIC)

clean:
	rm -rf build rust/target

.PHONY: all standalone unit arm-unit notices notices-check rustup index-check release-test key sync drift clean

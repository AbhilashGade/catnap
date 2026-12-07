CARGO ?= cargo
BIN_DIR := target/release
ENTITLEMENTS := src/runtime-rs/crates/shim/entitlements.plist
ROOTFS ?= $(HOME)/.microvm/rootfs/alpine
UBUNTU_ROOTFS ?= $(HOME)/.microvm/rootfs/ubuntu-26.04

.PHONY: all build check rootfs rootfs-ubuntu clean

all: build

# Hypervisor.framework refuses to run unless the process carries the
# com.apple.security.hypervisor entitlement, so the shim is re-signed after every build.
build:
	$(CARGO) build --release --workspace
	cd src/agent && $(CARGO) build --release
	cp src/agent/target/aarch64-unknown-linux-musl/release/microvm-agent $(BIN_DIR)/microvm-agent
	codesign --force --sign - --entitlements $(ENTITLEMENTS) $(BIN_DIR)/microvm-shim

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) test --workspace
	cd src/agent && $(CARGO) fmt -- --check && $(CARGO) clippy --release -- -D warnings

rootfs:
	src/tools/osbuilder/alpine-rootfs.sh $(ROOTFS)

rootfs-ubuntu:
	src/tools/osbuilder/ubuntu-rootfs.sh $(UBUNTU_ROOTFS)

clean:
	$(CARGO) clean

CARGO ?= cargo
BIN_DIR := target/release
ENTITLEMENTS := src/runtime-rs/crates/shim/entitlements.plist
ROOTFS ?= $(HOME)/.catnap/rootfs/alpine
UBUNTU_ROOTFS ?= $(HOME)/.catnap/rootfs/ubuntu-26.04

.PHONY: all build check rootfs rootfs-ubuntu rclone clean

all: build

# Verified rclone for `nap mount --remote`, shared read-only into every guest.
rclone:
	src/tools/osbuilder/fetch-rclone.sh $(BIN_DIR)/guest-tools

# Hypervisor.framework refuses to run unless the process carries the
# com.apple.security.hypervisor entitlement, so the shim is re-signed after every build.
build:
	$(CARGO) build --release --workspace
	cd src/agent && $(CARGO) build --release
	cp src/agent/target/aarch64-unknown-linux-musl/release/catnap-agent $(BIN_DIR)/catnap-agent
	$(CARGO) build --release -p catnap-index --target aarch64-unknown-linux-musl
	mkdir -p $(BIN_DIR)/guest-tools
	cp target/aarch64-unknown-linux-musl/release/catnap-index $(BIN_DIR)/guest-tools/catnap-index
	codesign --force --sign - --entitlements $(ENTITLEMENTS) $(BIN_DIR)/catnap-shim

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

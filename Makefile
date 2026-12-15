CARGO ?= cargo
BIN_DIR := target/release
ENTITLEMENTS := src/runtime-rs/crates/shim/entitlements.plist
ROOTFS ?= $(HOME)/.catnap/rootfs/alpine
UBUNTU_ROOTFS ?= $(HOME)/.catnap/rootfs/ubuntu-26.04
HOST_ARCH ?= $(shell uname -m | sed 's/^arm64$$/aarch64/')
HOST_OS ?= $(shell uname -s)
GUEST_BUILDS := aarch64-unknown-linux-musl:aarch64 x86_64-unknown-linux-musl:x86_64 riscv64gc-unknown-linux-musl:riscv64

# Pinned: the unkernel SDK's API is still changing between releases.
UNKERNEL_VERSION ?= 0.3.0-261208-e33fa0c
NODE_VERSION ?= 24
WEBGPU_VERSION ?= 0.6.2

.PHONY: all build check wasm-kernel rootfs rootfs-x86_64 rootfs-riscv64 rootfs-ubuntu rclone clean

all: build

# Verified rclone for `nap mount --remote`, shared read-only into every guest.
rclone:
	src/tools/osbuilder/fetch-rclone.sh $(BIN_DIR)/guest-tools/$(HOST_ARCH) $(HOST_ARCH)

# Hypervisor.framework refuses to run unless the process carries the
# com.apple.security.hypervisor entitlement, so the shim is re-signed after every build.
build:
	$(CARGO) build --release --workspace
	for guest in $(GUEST_BUILDS); do \
		target=$${guest%%:*}; arch=$${guest##*:}; \
		(cd src/agent && $(CARGO) build --release --target $$target); \
		cp src/agent/target/$$target/release/catnap-agent $(BIN_DIR)/catnap-agent-$$arch; \
		$(CARGO) build --release -p catnap-index --target $$target; \
		mkdir -p $(BIN_DIR)/guest-tools/$$arch; \
		cp target/$$target/release/catnap-index $(BIN_DIR)/guest-tools/$$arch/catnap-index; \
	done
	cp $(BIN_DIR)/catnap-agent-$(HOST_ARCH) $(BIN_DIR)/catnap-agent
	cp $(BIN_DIR)/guest-tools/$(HOST_ARCH)/catnap-index $(BIN_DIR)/guest-tools/catnap-index
ifeq ($(HOST_OS),Darwin)
	codesign --force --sign - --entitlements $(ENTITLEMENTS) $(BIN_DIR)/catnap-shim
endif

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets -- -D warnings
	$(CARGO) test --workspace
	cd src/agent && $(CARGO) fmt -- --check
	for guest in $(GUEST_BUILDS); do \
		target=$${guest%%:*}; \
		(cd src/agent && $(CARGO) clippy --release --target $$target -- -D warnings); \
	done

# Node 24, the unkernel SDK (with its bundled kernel) and Dawn's WebGPU for
# Node (wasm-kernel --gpu) for --hypervisor wasm-kernel.
wasm-kernel:
	mkdir -p $(BIN_DIR)/wasm-kernel
	npm install --prefix $(BIN_DIR)/wasm-kernel --no-fund --no-audit \
		unkernel@$(UNKERNEL_VERSION) node@$(NODE_VERSION) webgpu@$(WEBGPU_VERSION)

rootfs:
	src/tools/osbuilder/alpine-rootfs.sh $(ROOTFS) aarch64

rootfs-x86_64:
	src/tools/osbuilder/alpine-rootfs.sh $(HOME)/.catnap/rootfs/alpine-x86_64 x86_64

rootfs-riscv64:
	src/tools/osbuilder/alpine-rootfs.sh $(HOME)/.catnap/rootfs/alpine-riscv64 riscv64

rootfs-ubuntu:
	src/tools/osbuilder/ubuntu-rootfs.sh $(UBUNTU_ROOTFS) 26.04.1 arm64

clean:
	$(CARGO) clean

BIN=safe-run

.PHONY: build test release install uninstall doctor fmt build-ebpf

build:
	cargo build

test:
	cargo test

release:
	cargo build --release

build-ebpf:
	./scripts/build-ebpf.sh

install:
	./scripts/install.sh

uninstall:
	./scripts/uninstall.sh

doctor:
	cargo run -- doctor

fmt:
	cargo fmt

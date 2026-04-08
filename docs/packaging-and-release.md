# Packaging and Release

## Local install scripts

### Install

```bash
./scripts/install.sh
```

Behavior:

- builds release binary
- installs `safe-run` to `~/.local/bin` (default)
- attempts to build and install `safe-run-ebpf.o` when toolchain allows
- runs `safe-run doctor` as a quick validation

### Uninstall

```bash
./scripts/uninstall.sh
```

Removes:

- installed binary
- installed eBPF object files in known user paths

## CI workflow

`/.github/workflows/ci.yml`:

- installs Rust + Linux dependencies
- builds project
- runs tests
- builds eBPF object

## Release workflow

`/.github/workflows/release.yml`:

- builds release binary
- builds eBPF object
- packages both into `safe-run-linux-amd64.tar.gz`
- uploads artifact to GitHub release

## Distribution recommendation

For first public releases, publish:

- source code
- Linux tarball with `safe-run` + `safe-run-ebpf.o`
- clear README install steps

Then add package managers (`.deb`, `.rpm`, Homebrew tap) as adoption grows.

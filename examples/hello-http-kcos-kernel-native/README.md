# hello-http-kcos-kernel-native

Boot the zero-dependency sealed `hello-http-kcos-kernel` ARM64 VM **natively on
the host** using hardware virtualization (**HVF** on Apple Silicon macOS,
**KVM** on Linux ARM64) instead of Docker + QEMU TCG software translation.

Eliminating QEMU's TCG JIT cache drops host RAM usage substantially while
keeping full VM kernel isolation (`kcos-kernel` with GICv3/GICv2, EL1 virtual
timer, W^X+PAN, 5-module LSM, opt-in VirtIO-Net, and a 10 KiB sealed initramfs).

## Requirements

- Host `qemu-system-aarch64`:
  - macOS (Apple Silicon): `brew install qemu`
  - Linux ARM64: `apt install qemu-system-arm` (with `/dev/kvm` access)
- Docker (used only to cross-compile `kcos-Image` and `hello-http-initramfs.cpio`
  into `kernel/out/` on first run), **or** native Rust with `aarch64-unknown-none`
  and `aarch64-unknown-none-softfloat` targets installed.

## Run

```sh
# Default: 16 MiB guest RAM, hardware acceleration auto-detected (hvf/kvm), port 8080
./examples/hello-http-kcos-kernel-native/run.sh

# Custom port and guest RAM
PORT=3000 MEM=16 ./examples/hello-http-kcos-kernel-native/run.sh
```

In another terminal:

```sh
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/healthz
```

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8080` | Guest HTTP port (`PORT=...` bootarg) and host forwarded port |
| `MEM` | `16` | Guest RAM in MiB (minimum `8`) |
| `ACCEL` | `auto` | `auto` (`hvf` on macOS ARM64, `kvm` on Linux ARM64, else `tcg`), or explicit `hvf` / `kvm` / `tcg` |
| `BIND_ADDR` | `127.0.0.1` | Host bind address for QEMU user-mode port forwarding (set empty for all interfaces) |
| `REBUILD` | `0` | Set to `1` to force rebuilding `kcos-Image` and `hello-http-initramfs.cpio` |

## Measured RAM comparison (Apple Silicon macOS)

| Mode | Guest RAM (`--mem`) | Guest used | Host/container RAM |
| --- | --- | --- | --- |
| Docker + QEMU TCG (`examples/hello-http-kcos-kernel`) | 256 MiB | ~3 MiB | 99.88 MiB (`docker stats`) |
| Native QEMU HVF (`examples/hello-http-kcos-kernel-native`) | 16 MiB | ~3 MiB | 36.3 MiB (`ps rss`) |
| Native QEMU HVF (`MEM=8`) | 8 MiB | ~3 MiB | 36.3 MiB (`ps rss`) |

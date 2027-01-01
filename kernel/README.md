# kcos-kernel — Zero-Dependency Security & Privacy Linux-ABI ARM64 Kernel

An Alpine-inspired, from-scratch Linux-ABI-compatible ARM64 kernel written in pure `#![no_std]` Rust (`core` + `alloc` via an internal slab/buddy allocator) with **zero external crates**, **zero libc**, and **zero C code**.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the complete architectural specification produced by our 4-expert design panel.

## Highlights

- **Zero External Dependencies**: `Cargo.toml` has no `[dependencies]`. Built for `aarch64-unknown-none-softfloat` so EL1 never touches FP/NEON while EL0 userland runs full hardware FP/NEON (saved/restored across task switches).
- **Real Linux AArch64 ABI**: Boots via the standard 64-byte ARM64 Linux `Image` header (`-kernel kcos-Image -initrd initramfs.cpio`), loads static and static-PIE ELF64 binaries (`ET_EXEC` / `ET_DYN` with full Linux `auxv`), and boots the unmodified 93 KB [`kcontaineros`](../README.md) static-PIE binary (`/sbin/init`, `/bin/sh`, and all 19 POSIX utilities) directly as PID 1 with full Landlock + Seccomp + Capabilities lockdown active.
- **Alpine-Inspired Diskless Mode**: Unpacks an SVR4 `cpio newc` initramfs into an ephemeral RAM-only `tmpfs` rootfs, scrubs and frees raw initrd pages immediately, locks `/bin`, `/sbin`, `/usr/bin`, and `/etc` read-only, mounts `/tmp`, `/run`, and `/dev/shm` `noexec,nosuid,nodev`, and auto-mounts `devtmpfs`, `procfs` (`hidepid=2`), and `sysfs` (`ro`).
- **Security & Privacy First**:
  - Hardware W^X (`SCTLR_EL1.WXN = 1`), `PXN`/`UXN`, `PAN` (when supported), TTBR0/TTBR1 39-bit split with 16-bit ASIDs, PaX `ever_writable` VMA tracking (`PROT_W|PROT_X` and `RW->RX` refused while RELRO `RW->RO` succeeds).
  - Unmapped null guard (`0..0x10000`), unmapped kernel/user stack guard pages, per-task 64-bit random kernel stack canary, manual TTBR0 page-table walk for `copy_from_user`/`copy_to_user` (`-EFAULT`, never EL1 abort).
  - Volatile zero-on-alloc and zero-on-free physical page scrubbing (plus `tmpfs` unlink/truncate, pipes, `AF_UNIX`, `initrd`, FDT `rng-seed` in-place scrub, console/input rings, and `/dev/fb0` release).
  - Immutable `kptr_restrict = 2` (including `/dev/fb0` `smem_start = 0`), `hidepid = 2`, `PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`, `swapon`/`swapoff` refused, zero network by default (`AF_UNIX` permitted for local IPC; `AF_INET` opt-in only via `net=1` / `--net`, denied with `-EPERM` by default; `AF_INET6`/`AF_VSOCK`/`AF_PACKET`/`AF_NETLINK` permanently denied).
  - **Stackable Linux Security Module (LSM) Framework**: 5 built-in LSMs (`capability`, `yama`, `lockdown`, `landlock`, `privacy`) evaluated in order on every security hook, exposing Linux 6.8+ LSM syscalls (`lsm_get_self_attr` `#459`, `lsm_set_self_attr` `#460`, `lsm_list_modules` `#461`), `/sys/kernel/security/{lsm,lockdown,yama_ptrace_scope}`, and `/proc/<pid>/attr/current`.
  - Drop-only Linux ABI v3 capabilities, monotonic `PR_SET_NO_NEW_PRIVS`, pre-dispatch bounded classic-BPF `seccomp` VM, Landlock ABI v5 path-hierarchy confinement (`O_PATH|O_NOFOLLOW`, `FS_REFER`, `FS_IOCTL_DEV`), and pure-Rust RFC 8439 ChaCha20 fast-key-erasure CSPRNG (`virtio-rng` + FDT `rng-seed` + optional ARMv8.5 `RNDR` + `CNTVCT_EL0` jitter).
- **Opt-In VirtIO-Net & Zero-Dependency TCP/IPv4 Stack**:
  - Zero-network-by-default privacy invariant: `virtio-net` stays disabled-by-policy unless booted with `net=1` (or `--net` in `run-qemu.sh` / Docker), which brings up `eth0` via VirtIO-Net MMIO (`v1`/`v2`) and runs a pure-Rust IPv4, ARP, ICMP, UDP, TCP (RFC 793 state machine with ChaCha20 ISS + ephemeral ports), loopback (`127.0.0.1`), and DHCPv4 client stack backing Linux `AF_INET` sockets.
- **Extensible Driver Bus & Layered UI/UX Architecture**:
  - Single FDT parser feeding `PlatformBus` and `VirtioMmioBus` via `DriverRegistry`.
  - Ships with `arm-pl011`, `virtio-mmio` (v1/v2), `virtio-rng`, `virtio-net`, `qemu-ramfb`, `virtio-gpu` 2D, and `virtio-input`, auto-published to `/dev/*`, `/sys/bus/*`, and `/sys/class/*`.
  - Layered UI/UX stack: `DisplayDevice`/`InputDevice` traits -> Linux `/dev/fb0` + `/dev/input/eventN` -> kernel VT framebuffer console with crash-safe `KD_GRAPHICS` handoff + non-owner `/dev/fb0` mapping revocation + `EVIOCGRAB` anti-keylogging -> `mmap`/`memfd_create` (`NOEXEC`) + `AF_UNIX` IPC primitives for future compositors/GUI toolkits.
- **Compact Footprint**: `kcos-Image` is `349,248 B` (~341 KiB flat ARM64 Linux Image) with `1,088 B` `.data` and `665 KiB` `.bss`, supporting both GICv2 (TCG/KVM) and GICv3 (macOS HVF/KVM/TCG) via `--accel auto|hvf|kvm|tcg`.

## Extending with New Drivers or UI/UX Interfaces

- **Adding a hardware driver**: Implement one device trait in `src/drivers/traits.rs` (`CharDevice`, `BlockDevice`, `DisplayDevice`, `InputDevice`, `EntropyDevice`, or capability-gated `NetDevice`) plus `Driver`, then add one entry to `BUILTIN_DRIVERS` in `src/drivers/registry.rs` (or call `drivers::register_driver`). Generic bridges (`fbdev`, `evdev`, `devtmpfs`, `sysfs`) expose it automatically with zero edits to VFS or syscalls.
- **Adding a new LSM**: Implement `LsmModule` in `src/sec/lsm.rs` and register it in `lsm::init()`; hooks are automatically stacked alongside `capability`, `yama`, `lockdown`, `landlock`, and `privacy`.
- **Building a GUI / Compositor / TUI**: Open `/dev/fb0` (`FBIOGET_VSCREENINFO`, `FBIOGET_FSCREENINFO`, `mmap(MAP_SHARED)`, `FBIOPAN_DISPLAY`), claim exclusive scanout via `ioctl(/dev/console, KDSETMODE, KD_GRAPHICS)` (automatically revoking non-owner `/dev/fb0` mappings and scrubbing/restoring `KD_TEXT` on close or crash), grab `/dev/input/event0` via `EVIOCGRAB`, and share client pixel buffers via `memfd_create` + `AF_UNIX`. See [`userland/src/bin/kcos-ui.rs`](userland/src/bin/kcos-ui.rs) for a complete example.

## Build, Run, and Test

Requirements: Rust (`aarch64-unknown-none` and `aarch64-unknown-none-softfloat` targets), `python3`, and `qemu-system-aarch64` (or Docker alone for the containerized image builds).

```sh
# Native host QEMU: build, boot/security/LSM suite (40 checks), network suite (4 checks),
# full kcontaineros userland compatibility suite (52 checks), and Alpine benchmark
make kernel-build
make kernel-test
make kernel-net-test
make kernel-compat-test
make kernel-bench
make kernel-run          # air-gapped (net=0)
make kernel-run-net      # opt-in VirtIO-Net (net=1)

# Docker image builds (multi-stage kernel/Dockerfile, non-root QEMU):
make kernel-images             # builds all 4 tags below
make kernel-docker-build       # kcos-kernel:latest     (QEMU runtime, air-gapped default)
make kernel-docker-sealed      # kcos-kernel:sealed     (PID 1 init-only initramfs, no shell)
make kernel-docker-net         # kcos-kernel:net        (QEMU runtime with opt-in VirtIO-Net)
make kernel-docker-artifacts   # kcos-kernel:artifacts  (FROM scratch: /kcos-Image + initramfs)
make kernel-export             # exports kcos-Image + initramfs*.cpio to kernel/out/
make kernel-docker-test
make kernel-docker-net-test
make kernel-docker-compat-test
make test-all                  # runs all 6 Host QEMU + Docker suites (192 checks)

# Boot directly into the framebuffer/evdev UI demo, status reporter, 13-pair security/LSM suite, or live net test
./kernel/tools/run-qemu.sh --gpu ramfb --append "init=/bin/kcos-ui"
./kernel/tools/run-qemu.sh --gpu virtio-gpu --append "init=/bin/secstatus"
./kernel/tools/run-qemu.sh --gpu virtio-gpu --append "init=/bin/sectest"
./kernel/tools/run-qemu.sh --net --append "net=1 init=/bin/nettest"
docker run --rm kcos-kernel:latest --gpu virtio-gpu --append "init=/bin/sectest"
docker run --rm kcos-kernel:net --gpu none --append "init=/bin/nettest"
```

See [`../examples/kernel-app`](../examples/kernel-app) for packaging a custom static ARM64 binary into a sealed bootable image on top of `kcos-kernel:artifacts`, [`../examples/hello-http-kcos-kernel`](../examples/hello-http-kcos-kernel) for a sealed zero-dependency HTTP server built on `kcos-kernel:net`, and [`../examples/hello-http-kcos-kernel-native`](../examples/hello-http-kcos-kernel-native) for running it natively on the host with hardware virtualization (macOS HVF / Linux ARM64 KVM).

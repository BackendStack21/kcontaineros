# kContainerOS Linux-ABI Kernel (`kcos-kernel`) — Architecture Specification

Synthesized by our 4-expert design panel (Kernel & ARM64 Systems, Security & Privacy, Alpine Linux & VFS/Init, and Driver Bus & UI/UX Extensibility).

## Design Goals

1. **Zero external dependencies**: Pure Rust `#![no_std]` (`core` + `alloc` via internal slab/buddy `GlobalAlloc`). Zero entries in `[dependencies]`, zero libc, zero C code.
2. **Real Linux AArch64 ABI compatibility**: Boots via standard QEMU `virt` ARM64 (`-kernel` + `-initrd`), implements Linux AArch64 `svc #0` syscalls, ELF64 static and static-PIE loading with full `auxv`, signals, `fork`/`execve`/`wait4`, pipes, `AF_UNIX`, `mmap`/`mprotect`, and Linux virtual filesystems so real static AArch64 Linux binaries run natively.
3. **Security & Privacy First** (inspired by Alpine Linux hardened/PaX + `kcontaineros`):
   - **Hardware & Memory Hardening**: `SCTLR_EL1.WXN = 1`, `PXN`/`UXN`, `PAN` (when supported), TTBR0/TTBR1 39-bit split with 16-bit ASIDs, PaX-style `ever_writable` W^X (`PROT_W|PROT_X` and `RW->RX` refused while `RW->RO` RELRO is allowed), unmapped null/stack guard pages, per-task 64-bit kernel stack canary, register scrubbing on `execve`, and manual TTBR0 page-table walk for `copy_from_user`/`copy_to_user` (never EL1 faults on user pointers).
   - **Privacy-by-Design**: Volatile zero-on-alloc and zero-on-free physical frame scrubbing (plus `tmpfs` unlink/truncate, pipes, `initrd` post-unpack, FDT `rng-seed` in-place scrub, and `/dev/fb0` release), `/proc` `hidepid=2`, `PR_SET_DUMPABLE=0` protection, immutable `kptr_restrict=2` (including `/dev/fb0` `smem_start = 0`), ephemeral RAM-only defaults (`swapon`/`swapoff` refused), zero network by default (`AF_UNIX` allowed; `AF_VSOCK`/`AF_INET*`/`AF_PACKET`/`AF_NETLINK` denied unless explicitly gated), and terminal control-character sanitization.
   - **Kernel-Enforced Confinement**: Drop-only Linux ABI v3 64-bit capabilities, monotonic `PR_SET_NO_NEW_PRIVS`, pre-dispatch bounded classic-BPF `seccomp` VM (compatible with `src/lock.rs`), and Landlock ABI v5 path-hierarchy confinement bound to `(dev, ino)` inodes (symlink-safe via `O_PATH|O_NOFOLLOW`, with `FS_REFER` and `FS_IOCTL_DEV`).
   - **Zero-Dep Cryptography**: Pure-Rust ChaCha20 (RFC 8439) fast-key-erasure CSPRNG seeded from `virtio-rng`, FDT `/chosen/rng-seed`, optional ARMv8.5 `RNDR`, and `CNTVCT_EL0` timing jitter.
4. **Alpine Linux Inspiration**:
   - Diskless `initramfs` (`cpio` `newc`) unpacked into an ephemeral RAM-only `tmpfs` rootfs, with read-only executable directories (`/bin`, `/sbin`, `/usr/bin`, `/etc`) and `noexec,nosuid,nodev` writable directories (`/tmp`, `/run`, `/dev/shm`), auto-mounted `devtmpfs`, `procfs` (`hidepid=2`), and `sysfs`, launching `/sbin/init` as PID 1.
5. **Extensible Driver Bus & Layered UI/UX Architecture**:
   - Single FDT parser (`arch/fdt.rs`) feeding a two-tier `PlatformBus` + `VirtioMmioBus` `DriverRegistry`.
   - Adding a new hardware driver requires implementing one device trait (`CharDevice`, `BlockDevice`, `DisplayDevice`, `InputDevice`, `EntropyDevice`, `NetDevice`) and one `Driver` entry — zero edits to VFS, `devtmpfs`, `sysfs`, or syscall dispatch.
   - Layered UI/UX: `DisplayDevice`/`InputDevice` traits -> Linux ABI `/dev/fb0` + `/dev/input/eventN` + `/sys/class/{graphics,input}` -> kernel VT framebuffer console with crash-safe `KD_GRAPHICS` handoff and `EVIOCGRAB` anti-keylogging -> userspace shared-memory (`mmap`/`memfd_create`) + `AF_UNIX` IPC primitives for future compositors/GUI shells.

## Memory Map (39-bit VA, 4 KiB granule, `T0SZ = T1SZ = 25`)

| Region | Virtual Range | Permissions | Notes |
| --- | --- | --- | --- |
| User Null Guard | `0x0000_0000_0000_0000 .. 0x0000_0000_0001_0000` | Unmapped | 64 KiB `MMAP_MIN_ADDR` |
| User TTBR0 Space | `0x0000_0000_0001_0000 .. 0x0000_007F_FFFF_0000` | `nG=1`, `PXN=1`, W^X | ASLR PIE, `brk`, `mmap`, stack + guard page |
| Kernel Direct RAM | `0xFFFF_FF80_0000_0000 + pa` | `KERNEL_RW` (`PXN\|UXN`) | O(1) `pa_to_va`/`va_to_pa`, `.text`=`RX`, `.rodata`=`RO` |
| Kernel MMIO Window | `0xFFFF_FFC0_0000_0000 + pa` | `DEVICE_nGnRnE`, `PXN\|UXN` | EL1-only hardware registers |

## Module Ownership Map (`kernel/src/`)

- `errno.rs`, `sync.rs`, `syscall/nr.rs`, `vfs/types.rs`, `drivers/traits.rs`: Frozen cross-module contracts.
- `arch/`, `mm/`, `proc/`, `syscall/{proc_sys,mm_sys}.rs`: Boot, FDT, MMU/TTBR0+TTBR1, trap vectors, GICv2, ARM timer, buddy frame allocator + slab heap, VMA/COW, preemptive scheduler, ELF64/PIE loader, signals.
- `sec/`, `syscall/sec_sys.rs`: Stackable LSM framework (`capability`, `yama`, `lockdown`, `landlock`, `privacy` + Linux 6.8+ LSM syscalls `#459..#461`), ChaCha20 CSPRNG, capabilities, `prctl`, cBPF `seccomp` VM, Landlock ABI v5, `hidepid=2`/`kptr_restrict`.
- `vfs/`, `fs/`, `syscall/fs_sys.rs`, `tools/mkinitramfs.sh`: Dentry/mount path resolution, `FdTable`, pipes, `AF_UNIX`, `cpio` `newc`, page-backed `tmpfs` (with global byte/inode quotas), `devtmpfs`, `procfs`, `sysfs`.
- `net/`, `drivers/virtio_net.rs`: Opt-in (`net=1`) VirtIO-Net MMIO driver and zero-dependency Ethernet/ARP/IPv4/ICMP/UDP/TCP/DHCPv4 stack backing `AF_INET` sockets (air-gapped by default when `net=0`).
- `drivers/`, `userland/`: `PlatformBus`, `VirtioMmioBus`, `DriverRegistry`, `pl011`, `virtio-mmio`, `virtio-rng`, `ramfb`, `virtio-gpu` 2D, `virtio-input`, VT console, `fbdev` (`/dev/fb0`), `evdev` (`/dev/input/eventN`), and Linux-ABI userspace `secstatus`, `kcos-ui`, `sectest`, and `nettest`.

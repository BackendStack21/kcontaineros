# kcos-kernel — Zero-dependency, security- and privacy-focused Linux-ABI ARM64 kernel
#
# Available build targets (build from repository root):
#   docker build -f kernel/Dockerfile -t kcos-kernel .                            # full QEMU VM runtime (air-gapped default)
#   docker build -f kernel/Dockerfile --target sealed -t kcos-kernel:sealed .     # sealed init-only VM runtime (no shell/tools)
#   docker build -f kernel/Dockerfile --target net -t kcos-kernel:net .           # QEMU VM runtime with opt-in VirtIO-Net enabled
#   docker build -f kernel/Dockerfile --target image -t kcos-kernel:artifacts .   # FROM scratch: /kcos-Image + initramfs archives
#   docker build -f kernel/Dockerfile --target sealed-image -o out .              # export minimal /kcos-Image + /initramfs-sealed.cpio
#
# Run:
#   docker run -it --rm kcos-kernel                                               # interactive shell under PID 1 lockdown (net=0)
#   docker run -it --rm kcos-kernel:net                                           # interactive shell with VirtIO-Net + DHCP (net=1)
#   docker run --rm kcos-kernel --gpu virtio-gpu --append "init=/bin/sectest"     # 13-pair security/privacy/LSM suite
#   docker run --rm kcos-kernel --gpu ramfb --append "init=/bin/kcos-ui"          # framebuffer + evdev UI demo

FROM --platform=$BUILDPLATFORM rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
RUN apk add --no-cache bash python3 \
    && rustup target add aarch64-unknown-none aarch64-unknown-none-softfloat

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY src src
RUN cargo build --release --quiet \
    && cargo build --release --quiet --no-default-features --target-dir kernel/target/sealed-userland

COPY kernel/userland ./kernel/userland
RUN (cd kernel/userland && cargo build --release --quiet)

COPY kernel/Cargo.toml kernel/Cargo.lock kernel/link.ld ./kernel/
COPY kernel/.cargo ./kernel/.cargo
COPY kernel/src ./kernel/src
RUN (cd kernel && cargo build --release --quiet)

COPY --chmod=0755 kernel/tools/build.sh kernel/tools/mkinitramfs.sh ./kernel/tools/
RUN kernel/tools/build.sh /out \
    && chmod 0444 /out/kcos-Image /out/initramfs.cpio /out/initramfs-sealed.cpio

# Scratch artifact image: kernel + full and sealed initramfs archives.
FROM scratch AS image
COPY --from=build /out/kcos-Image /kcos-Image
COPY --from=build /out/initramfs.cpio /initramfs.cpio
COPY --from=build /out/initramfs-sealed.cpio /initramfs-sealed.cpio

# Minimal scratch artifact image: kernel + sealed init-only initramfs.
FROM scratch AS sealed-image
COPY --from=build /out/kcos-Image /kcos-Image
COPY --from=build /out/initramfs-sealed.cpio /initramfs-sealed.cpio

# Shared QEMU 11.0.5 ARM64 runtime base.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS qemu-base
RUN apk add --no-cache bash qemu-system-aarch64 qemu-hw-display-virtio-gpu
COPY --from=build --chmod=0444 /out/kcos-Image /kcos-Image
COPY --chmod=0755 kernel/tools/run-qemu.sh /usr/local/bin/kcos-kernel-qemu
ENV KCOS_IMAGE=/kcos-Image
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/kcos-kernel-qemu"]

# Sealed QEMU runtime: init-only initramfs (no shell, no utilities, no /tmp).
FROM qemu-base AS sealed
COPY --from=build --chmod=0444 /out/initramfs-sealed.cpio /initramfs-sealed.cpio
ENV KCOS_INITRD=/initramfs-sealed.cpio
ENV KCOS_SEALED_INITRD=/initramfs-sealed.cpio

# Full QEMU runtime (default): air-gapped by default (net=0), full kcontaineros + tools.
FROM qemu-base AS runtime
COPY --from=build --chmod=0444 /out/initramfs.cpio /initramfs.cpio
COPY --from=build --chmod=0444 /out/initramfs-sealed.cpio /initramfs-sealed.cpio
ENV KCOS_INITRD=/initramfs.cpio
ENV KCOS_SEALED_INITRD=/initramfs-sealed.cpio

# Network-enabled QEMU runtime: boots with opt-in VirtIO-Net + DHCP/TCP/IPv4.
FROM runtime AS net
ENTRYPOINT ["/usr/local/bin/kcos-kernel-qemu", "--net"]

# Default final stage is the air-gapped full runtime.
FROM runtime

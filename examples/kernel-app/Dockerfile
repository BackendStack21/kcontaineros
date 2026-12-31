# Example: package a custom static ARM64 binary into a sealed bootable kcos-kernel VM image.
#
# Build from the repository root (after `make kernel-docker-artifacts`):
#   docker build -f examples/kernel-app/Dockerfile -t kcos-kernel-app .
#   docker run --rm kcos-kernel-app

ARG KERNEL_ARTIFACTS=kcos-kernel:artifacts
FROM ${KERNEL_ARTIFACTS} AS kernel

FROM --platform=$BUILDPLATFORM rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
RUN apk add --no-cache python3 && rustup target add aarch64-unknown-none
WORKDIR /app
COPY examples/kernel-app/Cargo.toml ./
COPY examples/kernel-app/src ./src
RUN RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-z -C link-arg=relro -C link-arg=-z -C link-arg=now" \
    cargo build --release --target aarch64-unknown-none
COPY kernel/tools/mkinitramfs.sh ./mkinitramfs.sh
RUN sh ./mkinitramfs.sh --sealed \
      --add target/aarch64-unknown-none/release/hello-kernel:/sbin/init \
      /out/initramfs.cpio

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache bash qemu-system-aarch64
COPY --from=kernel --chmod=0444 /kcos-Image /kcos-Image
COPY --from=build --chmod=0444 /out/initramfs.cpio /initramfs.cpio
COPY --chmod=0755 kernel/tools/run-qemu.sh /usr/local/bin/kcos-kernel-qemu
ENV KCOS_IMAGE=/kcos-Image
ENV KCOS_INITRD=/initramfs.cpio
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/kcos-kernel-qemu", "--gpu", "none"]

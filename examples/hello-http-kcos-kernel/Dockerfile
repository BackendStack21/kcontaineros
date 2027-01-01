# Example: package a zero-dependency static-PIE ARM64 HTTP server on top of
# the `kcos-kernel:net` base image (sealed initramfs + opt-in VirtIO-Net).
#
# Build and run from the repository root (after `make kernel-docker-net`):
#   docker build -f examples/hello-http-kcos-kernel/Dockerfile -t hello-http-kcos-kernel .
#   docker run --rm -p 8080:8080 hello-http-kcos-kernel
#   curl http://localhost:8080/

ARG BASE=kcos-kernel:net

FROM --platform=$BUILDPLATFORM rust:1.100.0-alpine3.24@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
RUN apk add --no-cache python3 && rustup target add aarch64-unknown-none
WORKDIR /app
COPY examples/hello-http-kcos-kernel/Cargo.toml ./
COPY examples/hello-http-kcos-kernel/src ./src
RUN RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=pic -C link-arg=-pie -C link-arg=--no-dynamic-linker -C link-arg=-z -C link-arg=relro -C link-arg=-z -C link-arg=now" \
    cargo build --release --target aarch64-unknown-none
COPY kernel/tools/mkinitramfs.sh ./mkinitramfs.sh
RUN sh ./mkinitramfs.sh --sealed \
      --add target/aarch64-unknown-none/release/hello-http-kcos-kernel:/sbin/init \
      /out/initramfs.cpio

FROM scratch AS initramfs
COPY --from=build --chmod=0444 /out/initramfs.cpio /hello-http-initramfs.cpio

FROM ${BASE}
COPY --from=build --chmod=0444 /out/initramfs.cpio /initramfs-app.cpio
ENV KCOS_INITRD=/initramfs-app.cpio
EXPOSE 8080
CMD ["--gpu", "none", "--net-fwd", "tcp::8080-:8080"]

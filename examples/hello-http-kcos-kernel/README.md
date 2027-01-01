# hello-http-kcos-kernel

A zero-dependency HTTP/1.1 server packaged into a sealed initramfs on top of
the `kcos-kernel:net` base image (opt-in VirtIO-Net `net=1` + QEMU user-mode
port forwarding).

- Pure `#![no_std]` static-PIE ARM64 binary (`aarch64-unknown-none`, zero crates, zero libc).
- Sealed initramfs: `/sbin/init` is the HTTP server itself — no shell, no utilities, no `/tmp`.
- Inherits `/kcos-Image`, QEMU, `kcos-kernel-qemu`, `USER 65534:65534`, and `--net` directly from `kcos-kernel:net` (override with `--build-arg BASE=...`).
- Drops guest privileges to `nobody` (`65534:65534`), clears all capabilities, and enables `PR_SET_NO_NEW_PRIVS` before serving requests.
- Answers `GET /` with `Hello from kcos-kernel\n`, `GET /healthz` with `ok\n`, supports `HEAD`, and rejects other methods with `405`.

## Build and run (Docker)

```sh
# From the repository root:
make kernel-docker-net
docker build -f examples/hello-http-kcos-kernel/Dockerfile -t hello-http-kcos-kernel .
docker run --rm -p 8080:8080 hello-http-kcos-kernel
```

In another terminal:

```sh
curl -i http://localhost:8080/
curl -i http://localhost:8080/healthz
```

## Custom port

`PORT` is read from kernel bootargs (`KEY=VAL` is forwarded to PID 1 `envp`),
and `CMD` arguments can be overridden directly:

```sh
docker run --rm -p 9090:9090 hello-http-kcos-kernel \
  --gpu none --net-fwd tcp::9090-:9090 --append "PORT=9090"
```

## Privacy default control

Booting without `--net` keeps `kcos-kernel` air-gapped (`AF_INET` returns `-EPERM`),
and the server exits cleanly with a message:

```sh
docker run --rm \
  --entrypoint /usr/local/bin/kcos-kernel-qemu \
  hello-http-kcos-kernel --gpu none
```

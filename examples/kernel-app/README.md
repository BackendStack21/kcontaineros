# kernel-app

A minimal example of building a custom bootable ARM64 VM image on top of
`kcos-kernel:artifacts` with a sealed initramfs containing only your static
binary as PID 1.

```sh
# From the repository root:
make kernel-docker-artifacts
docker build -f examples/kernel-app/Dockerfile -t kcos-kernel-app .
docker run --rm kcos-kernel-app
```

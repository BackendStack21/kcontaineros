.PHONY: help build build-sealed test coverage \
	kernel-build kernel-run kernel-run-net kernel-test kernel-net-test kernel-compat-test kernel-bench kernel-clean \
	kernel-docker-build kernel-docker-sealed kernel-docker-net kernel-docker-artifacts \
	kernel-images kernel-export kernel-docker-run kernel-docker-run-net \
	kernel-docker-test kernel-docker-net-test kernel-docker-compat-test test-all \
	site-preview site-deploy

# Container userland image (linux/arm64).
build: ## Build kcontaineros container userland image (linux/arm64)
	docker build --platform linux/arm64 -t kcontaineros .

build-sealed: ## Build kcontaineros:sealed image (PID 1 init only)
	docker build --platform linux/arm64 --target sealed -t kcontaineros:sealed .

test: ## Run container userland end-to-end tests against Docker
	./test/e2e.sh

coverage: ## Run instrumented userland tests (fails under 99% line coverage)
	COV=1 ./test/e2e.sh

# From-scratch zero-dependency Linux-ABI ARM64 kernel in kernel/ (QEMU virt).
kernel-build: ## Build kcos-Image + full and sealed initramfs archives natively
	./kernel/tools/build.sh

kernel-run: kernel-build ## Boot kcos-kernel interactively in host QEMU (air-gapped)
	./kernel/tools/run-qemu.sh --gpu virtio-gpu

kernel-run-net: kernel-build ## Boot kcos-kernel in host QEMU with opt-in VirtIO-Net
	./kernel/tools/run-qemu.sh --gpu virtio-gpu --net

kernel-test: ## Run 40-check boot/security/LSM/UI suite in host QEMU
	./kernel/tests/run.sh

kernel-net-test: ## Run 4-check VirtIO-Net + air-gap control suite in host QEMU
	./kernel/tests/net-test.sh

kernel-compat-test: ## Run full kcontaineros userland compatibility suite in host QEMU
	./kernel/tests/userland-compat.sh

kernel-bench: kernel-build ## Benchmark kcos-kernel vs Alpine 3.24 linux-virt in QEMU
	./kernel/tools/bench.sh

kernel-clean: ## Remove local kernel build and benchmark artifacts
	rm -rf kernel/target kernel/userland/target kernel/out

# Containerized kernel image builds (multi-stage kernel/Dockerfile).
kernel-docker-build: ## Build kcos-kernel:latest Docker image (air-gapped QEMU runtime)
	docker build -f kernel/Dockerfile -t kcos-kernel:latest .

kernel-docker-sealed: ## Build kcos-kernel:sealed Docker image (init-only, no shell)
	docker build -f kernel/Dockerfile --target sealed -t kcos-kernel:sealed .

kernel-docker-net: ## Build kcos-kernel:net Docker image (opt-in VirtIO-Net enabled)
	docker build -f kernel/Dockerfile --target net -t kcos-kernel:net .

kernel-docker-artifacts: ## Build kcos-kernel:artifacts scratch image (kcos-Image + initramfs)
	docker build -f kernel/Dockerfile --target image -t kcos-kernel:artifacts .

kernel-images: kernel-docker-build kernel-docker-sealed kernel-docker-net kernel-docker-artifacts ## Build all 4 kcos-kernel Docker images

kernel-export: ## Export kcos-Image + initramfs archives into kernel/out/
	docker build -f kernel/Dockerfile --target image -o kernel/out .

kernel-docker-run: kernel-docker-build ## Boot kcos-kernel interactively inside Docker (air-gapped)
	docker run -it --rm kcos-kernel:latest

kernel-docker-run-net: kernel-docker-net ## Boot kcos-kernel:net inside Docker with VirtIO-Net
	docker run -it --rm kcos-kernel:net

kernel-docker-test: ## Run 40-check boot/security/LSM/UI suite inside Docker
	DOCKER=1 ./kernel/tests/run.sh

kernel-docker-net-test: ## Run 4-check VirtIO-Net + air-gap control suite inside Docker
	DOCKER=1 ./kernel/tests/net-test.sh

kernel-docker-compat-test: ## Run full kcontaineros userland compatibility suite inside Docker
	DOCKER=1 ./kernel/tests/userland-compat.sh

test-all: kernel-test kernel-net-test kernel-compat-test kernel-docker-test kernel-docker-net-test kernel-docker-compat-test ## Run all Host QEMU + Docker kernel & userland suites

WRANGLER = 4.166.0

# The landing page (docs/) on Cloudflare Workers static assets; see wrangler.jsonc.
site-preview: ## Serve docs/ locally via wrangler dev
	npx wrangler@$(WRANGLER) dev

# Refuses to publish a page whose embedded binary is not the one just built:
# commit what tools/update-docs.sh changed, then deploy.
site-deploy: build ## Deploy docs/ to Cloudflare Workers after verifying sync
	tools/update-docs.sh
	@test -z "$$(git status --porcelain --ignored -- docs/)" || { echo "docs/ differs from the last commit (changed, untracked or ignored files): review and commit, then run this again" >&2; exit 1; }
	npx wrangler@$(WRANGLER) deploy

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "; printf "\nUsage:\n  make <target>\n\nTargets:\n"} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-24s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

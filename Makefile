# procnet-rs — 构建入口（eBPF 由 cli/build.rs 自动构建并嵌入）
.PHONY: all debug release test clean mac

# 在 Mac 上构建 procnet-mac（需要 SSH 免密；MAC_HOST/MAC_KEY 可覆盖）
MAC_HOST ?= ifafulf@192.168.145.244
MAC_KEY  ?= $(HOME)/.ssh/id_ed25519_m4

mac:
	tar cz --exclude=target --exclude=.git . | ssh -o BatchMode=yes -o IdentityAgent=none -i $(MAC_KEY) $(MAC_HOST) 'mkdir -p ~/Work/ebpf/procnet-rs && tar xz -C ~/Work/ebpf/procnet-rs'
	ssh -o BatchMode=yes -o IdentityAgent=none -i $(MAC_KEY) $(MAC_HOST) 'cd ~/Work/ebpf/procnet-rs && export PATH="$$HOME/.cargo/bin:$$PATH" && cargo build --release -p procnet-mac'
	@echo "完成: $(MAC_HOST):~/Work/ebpf/procnet-rs/target/release/procnet-mac"

all: release

debug:
	cargo build -p procnet

release:
	cargo build --release -p procnet

test:
	cargo test -p procnet-core

clean:
	cargo clean
	cd ebpf && cargo clean

# procnet-rs — 构建入口（eBPF 由 cli/build.rs 自动构建并嵌入）
.PHONY: all debug release test clean mac

# 在 Mac 上构建 procnet-mac（需要 SSH 免密）
# 用法: make mac MAC_HOST=用户@Mac地址 MAC_KEY=/路径/到/私钥
MAC_HOST ?=
MAC_KEY  ?=

mac:
	@if [ -z "$(MAC_HOST)" ] || [ -z "$(MAC_KEY)" ]; then 		echo "用法: make mac MAC_HOST=用户@Mac地址 MAC_KEY=/路径/到/私钥"; 		exit 1; 	fi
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

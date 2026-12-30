use std::process::Command;

fn main() {
    // ebpf/ 是独立 workspace（nightly + bpf 目标在其 .cargo/config.toml 与
    // rust-toolchain.toml 里配好），产物在 ebpf/target/bpfel-unknown-none/release/。
    // 独立 target 目录避免与父 cargo 的 build-directory 锁死锁。
    //
    // 必须清理从父 cargo 继承的编译器指向类环境变量，否则子构建会串工具链：
    //   RUSTUP_TOOLCHAIN — 父进程设为 stable，优先级高于 rust-toolchain.toml
    //   RUSTC            — 父进程指向 stable 的 rustc，子 cargo 会拿它定 sysroot，
    //                      导致 build-std 去找 stable 的 rust-src（不存在）而失败
    //   RUSTFLAGS / CARGO_BUILD_* — 可能携带父进程的编译参数
    // 显式选择 nightly；stable cargo clippy 或交叉构建不得把宿主工具链带入子构建。
    let ebpf_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../ebpf");
    let mut cmd = Command::new("rustup");
    cmd.args(["run", "nightly", "cargo", "build", "--release"])
        .current_dir(ebpf_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_BUILD_RUSTC")
        .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    let status = cmd.status().expect("无法启动 cargo 构建 eBPF");
    if !status.success() {
        panic!("eBPF 构建失败");
    }
    println!("cargo:rerun-if-changed=../ebpf/src");
    println!("cargo:rerun-if-changed=../types/src/lib.rs");
}

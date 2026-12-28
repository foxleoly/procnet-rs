# CI 最新状态与剩余卡点（2026-12-28 23:00 更新，以此为准）

> 接 HANDOFF.md / CI-DIAGNOSIS.md。之前内容已被本文档取代。

## 一、时间线（避免重复排查）
1. 旧版 workflow（ARM runner + target add bpfel）→ run 52299935539：runner 排队 1h+ 被 cancel，
   后手动取消。
2. 交叉编译版 workflow（ubuntu-24.04 直编+交叉 aarch64，mac 只留 macos-14 aarch64）
   推到远端 main（commit d151195），触发 run 52317363037 → 失败：
   `error: toolchain 'nightly' has no prebuilt artifacts for target 'bpfel-unknown-none'`
   （2026-12 nightly 1.103 起 bpfel 无预构建 target）。
3. 网页删掉 `rustup +nightly target add bpfel-unknown-none` 一行（保留 rust-src，
   ebpf/.cargo/config.toml 里 [unstable] build-std=["core"] 从源码构建 bpfel）
   → 触发 run 52319798134 → 失败：**新错误**
   `error: linker \`bpf-linker\` not found`（eBPF 链接阶段，编译本身已过去）。
   本地 `bpf-linker` 是有的（~/.cargo/bin/bpf-linker，cargo 装的），CI 上没装。

## 二、下一步（唯一卡点：CI 装 bpf-linker）
改 .github/workflows/build.yml 的 "Install nightly" 步骤，加一行：
```yaml
      - name: Install nightly (rust-src + bpf-linker)
        run: |
          rustup toolchain install nightly --profile minimal
          rustup +nightly component add rust-src
          cargo install bpf-linker   # eBPF 链接器，bpfel 目标必需
```
（cargo install 走当前 stable toolchain 即可，装到 ~/.cargo/bin，PATH 已含。）

### 怎么推上去（PAT 写 workflow 全 403、SSH 被 1Password agent 卡死）
两个选择：
1. **网页再改一次**（最稳，上次已验证网页 session 不受 token 限制）：
   https://github.com/foxleoly/procnet-rs/edit/main/.github/workflows/build.yml
   把 Install nightly 那步的 run 块换成上面三行，Commit。
2. 修复 1Password agent 后走 SSH：先 `pkill -9 ssh`，再按 HANDOFF 待办 3C 生成本地专用
   key（ssh-keygen + ~/.ssh/config 的 IdentitiesOnly），`git push git@github.com:...`。

推完自动触发新 run，盯法：
```bash
gh run list --repo foxleoly/procnet-rs --limit 1
gh run watch <id> --repo foxleoly/procnet-rs
```

### 预判下一处可能挂的点（按概率）
1. aarch64 交叉链接：`cannot find -lgcc` / crt 缺 → 补 `sudo apt-get install -y
   libc6-dev-arm64-cross`（gcc-aarch64-linux-gnu 已装，glibc 交叉 sysroot 可能没带全）。
   更省事的备选：aarch64 改 musl 静态（rustup target add aarch64-unknown-linux-musl +
   cross 或 zig 链接器），procnet 无 GUI 依赖，musl 单文件更干净；eBPF 对象 bpfel 通用，
   两个 host 二进制共用同一份。
2. mac 排队：macos-14 池小，若排队 >30min，把 release job 的 needs 临时改 [linux]，
   mac 产物后补（workflow_dispatch 单独跑 mac）。
3. bpf-linker 版本与 aya 0.3 不匹配（报 object 格式错）→ 固定版本
   `cargo install bpf-linker@<与本机一致的版本>`（本机 bpf-linker --version 查一下对齐）。

## 三、环境备忘（没变的部分）
- 本地 main = fd6432e（= 远端 d151195 + 删 bpfel target add 那个修复），
  远端 main 现在 = 网页改过的版本（含删 bpfel add，但不含 bpf-linker 安装行）。
- 两个 fine-grained PAT 对 .github/workflows/ 写全 403，workflow 文件改动**走网页**；
  普通代码改动走 SSH（修好 agent/本地 key 后）。
- 本地 bpf-linker 0.x 在 ~/.cargo/bin；Linux 192.168.145.162；Mac 192.168.145.244 主力。
- 成功标志：3 个 job（linux x86_64/aarch64 + mac aarch64）全绿 + release 附 3 个 tar.gz 到 build-<n>。

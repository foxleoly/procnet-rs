# Release 追踪

CI 每次 push main 出一个 `build-<run_number>` release（3 产物：linux x86_64/aarch64 + mac aarch64）。
本表由 CI 自动追加（release job 的 "Track release" step），每行对应一次构建：
`build-N` 是 run number，commit 是该次构建触发时的 main HEAD，产物在 release `build-N` 的 assets 里。

查某 commit 的产物：`git merge-base --is-ancestor <commit> HEAD` 找最近的 build 行；
或直接用 `gh release view build-<n> --repo foxleoly/procnet-rs`。

| release | commit | 日期 (UTC) | 备注 |
|---|---|---|---|
| build-20 | `5e83009` | 2026-12-29 | 首个 self-hosted runner 全绿 run；交叉工具链 step 幂等化 |
| build-21 | `5c9f943` | 2026-12-29 | 自动记账（CI 追加） |

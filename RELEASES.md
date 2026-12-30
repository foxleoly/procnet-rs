# Release 追踪

CI 每次 push main 出一个 release（3 产物：linux x86_64/aarch64 + mac aarch64）。
版本 tag 格式 `v0.1.<run_number>`（semver，patch 位用 GitHub run number，单调不重名）。
本表由 CI 自动追加（release job 的 "Track release" step），每行对应一次构建：
`v0.1.N` 的 N 是 run number，commit 是该次构建触发时的 main HEAD，产物在 release `v0.1.N` 的 assets 里。

查某 commit 的产物：`git merge-base --is-ancestor <commit> HEAD` 找最近的行；
或直接用 `gh release view v0.1.<n> --repo foxleoly/procnet-rs`。

| release | commit | 日期 (UTC) | 备注 |
|---|---|---|---|
| build-20 | `5e83009` | 2026-12-29 | 首个 self-hosted runner 全绿 run；交叉工具链 step 幂等化（旧 build-N 格式） |
| build-21 | `5c9f943` | 2026-12-29 | 自动记账（CI 追加）；旧 build-N 格式最后一次 |
| v0.1.23 | `ead8e98` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.24 | `3a9d5c5` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.25 | `3e3b7b3` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.26 | `bc70a90` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.27 | `7c0afb3` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.29 | `eb0cd14` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.30 | `7215a4f` | 2026-12-29 | 自动记账（CI 追加） |
| v0.1.31 | `35f9b9e` | 2026-12-30 | 自动记账（CI 追加） |
| v0.1.32 | `9032995` | 2026-12-30 | 自动记账（CI 追加） |
| v0.1.33 | `bbe5333` | 2026-12-30 | 自动记账（CI 追加） |

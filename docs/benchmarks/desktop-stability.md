# Windows 与 macOS 桌面稳定性验证

最新测试构建 `53aed6a2712d8bd6c60050b87e764528b78c663a`，应用 `1.2.5-test.5`，服务 Revision 8。Windows amd64，Go 1.27.3、Bun 1.4.3、MyGo v1.0.0-beta.16、Mihomo v1.19.36。所有测试使用临时数据、模拟后端或本地测试服务器，不使用用户的实际配置、订阅或云端流量。

## 日常操作与按需检测：`53aed6a`

- [操作路径、明暗截图与验证边界](../audit/desktop-ux.md)。基线 `0589cf1`，Windows 普通和 `with_gvisor` 两套 `go test -json -count=1 -timeout=130s ./...` 各 424 个顶层测试、含子测试 586 项通过，0 失败，各跳过 `TestOnboardingShots`、`TestLandingFilm` 两项可选素材测试。
- `with_gvisor` 下 `app`、`tools`、`corehost`、`cloudsync` 共 53 个重点测试 `-shuffle=on -count=20`，逐项计数各 20 轮，含子测试 1,920 次通过，0 失败、0 跳过。包括离屏交互、请求计数、测速、白名单、隐藏窗口、代理失败重试及同步冲突。实际没有跑公网测速。
- Windows amd64 和交叉目标 Darwin arm64 普通与 `with_gvisor` 四套 `go vet ./...` 通过；15 份语言目录通过键集合、编码及生成检查。使用第二轮的 Bun 构建命令，核对双端 `vcs.revision`、`vcs.modified=false`、编译标签、架构和版本。Windows ZIP 含 3 个文件，macOS ZIP 含完整 `.app` 的 21 个文件、15 个本地化目录，主程序权限 `0755`。已验证 ZIP CRC、逐文件 SHA-256、交付副本大小和摘要。
- 这是本地 ZIP，不是安装器。没有 Authenticode、Developer ID、公证或在线更新签名；未做 macOS 原生运行、Go 竞态检测、真实代理接管及长稳实验。旧表仅记录历次构建，不保证旧副本仍在本机。

| 本地测试 ZIP | 字节 | SHA-256 |
|---|---:|---|
| `MyGO-Clash-v1.2.5-test.5-win-x64-53aed6a.zip` | 55,782,579 | `60b8a5f74f3b33df09d270944b6c8ad497a63b711dece636b953978554adffbd` |
| `MyGO-Clash-v1.2.5-test.5-macos-arm64-53aed6a.zip` | 56,275,240 | `bdf5f75430cfc403ec9f3ae60f2cdd28638a11294fcc2f33e3e038369afcca85` |

## 顺序选择启动修复：`db0045c`

- Windows 普通与 `with_gvisor` 全仓测试各 403 个顶层测试通过，含子测试 557 项，0 失败、2 项可选素材测试跳过。`go test -tags=with_gvisor -count=100 -shuffle=on -run '^Test(Sequence|TemporaryAllowlist)' ./internal/corehost` 覆盖 12 项，每项 100 轮，含子测试 1,800 次通过。见[启动故障复现与修复](../audit/desktop-stability.md)。
- Windows amd64 和 Darwin arm64 普通及 `with_gvisor` 四套 `go vet` 通过。两包交付流程及验证与第二轮相同，来自干净的 `db0045c`，仅用于本地测试。未运行 macOS 真机测试、竞态检测或真实服务替换。

| 本地测试 ZIP | 字节 | SHA-256 |
|---|---:|---|
| `MyGO-Clash-v1.2.5-test.5-win-x64-db0045c.zip` | 55,769,975 | `a80522eaf6a16f5f912f6a1cf7f3533e2d626367c5de9e080764288ea7c3550d` |
| `MyGO-Clash-v1.2.5-test.5-macos-arm64-db0045c.zip` | 56,265,724 | `942c5e0927329f0587e2ce88558f5105a61f347f1525501eff93197f222dc612` |

## 第二轮：`e9b272b`

- Windows `go test -count=1 ./...` 与 `go test -tags=with_gvisor -count=1 ./...` 均通过。两套分别有 398 个顶层测试、含子测试 546 项通过，0 失败。各有 2 个可选素材测试跳过：`TestOnboardingShots`、`TestLandingFilm`。比首轮多 35 个顶层测试通过，其中包括原本仅 Unix 执行、现也在 Windows 执行的启动测试，不全是新增用例。
- `with_gvisor` 下对 `app`、`coremgr`、`sysproxy`、`config`、`cloudsync` 共 37 个重点测试使用 `-shuffle=on -count=20`。逐项计数均达到 20 轮，含子测试共 1,500 次通过。覆盖代理恢复、内核停启、TUN 交接、损坏同步批次、备份失败、WebDAV 标签复用、窗口显隐和模式切换。入口见[故障矩阵](../audit/desktop-stability.md)。
- Windows amd64 与交叉目标 Darwin arm64（`CGO_ENABLED=0`）普通及 `with_gvisor` 四套 `go vet ./...` 均通过。未运行 macOS 本机测试或 Go 竞态检测。显隐测试验证订阅数量及数据流向，不是实际 CPU 或内存测量。
- 以干净提交运行 `bun run build -platform 'windows/amd64,darwin/arm64' -skip-installer -skip-dmg -skip-notarize`。两端 `go version -m` 均核对到上述提交、`vcs.modified=false` 和 `with_gvisor`。另验证 PE x64、Mach-O ARM64、应用版本、macOS 的 15 个本地化目录及执行位、ZIP CRC、逐文件 SHA-256 和复制前后包摘要。Windows 3 文件，Mac 21 文件，仅包含完整应用，不夹带安装脚本。两包均为本地测试候选，未签署在线更新，无 Windows Authenticode、Mac Developer ID 或公证。

| 本地测试 ZIP | 字节 | SHA-256 |
|---|---:|---|
| `MyGO-Clash-v1.2.5-test.5-win-x64-e9b272b.zip` | 55,767,595 | `fa03b9cb9e21e9eac31fa3465be2107918ab2de97915a5766248775fd05aaa94` |
| `MyGO-Clash-v1.2.5-test.5-macos-arm64-e9b272b.zip` | 56,270,875 | `d80e16fd702d30105415c698a3cf54cc00059cdc75d11b4778650c1927cb0974` |

## 首轮：`7430df09a60fbbe761335a3210f6028173997cf6`

### 空闲连接记账

在同一台 Intel Core Ultra 7 270K Plus Windows 主机，以 `GOMAXPROCS=24` 比较原 `usage.Store.Observe` 与新实现。两组各三轮，表内为中位数。基准代码见 `internal/usage/observe_bench_test.go`。快照在循环外构造，连接 ID 固定，首帧预热；不含网络请求、JSON 解码、Geo、界面渲染、真实进程占用与写盘。

| 空闲连接 | 原耗时 ns/帧 | 新耗时 ns/帧 | 原分配 B/帧 | 新分配 B/帧 | 分配次数/帧 |
|---:|---:|---:|---:|---:|---:|
| 100 | 5,289 | 2,158 | 9,008 | 0 | 8 → 0 |
| 1,000 | 81,169 | 26,717 | 153,088 | 0 | 12 → 0 |
| 5,000 | 366,378 | 178,701 | 612,065 | 0 | 36 → 0 |

`0 B/帧` 是预热后该函数在上述输入下的堆分配量，不是整个客户端零开销。5,000 连接耗时中位数约下降 51.2%，不等于整机 CPU 降幅。跨帧记账模拟中原逻辑把预期上行 10、下行 20 记为 21 和 38；修复后符合预期。原有单次写入失败的脏标记重试测试在改动前已经通过，本轮另增加了并发落盘与清空的串行保护。

复测（PowerShell，变量仅用于当前进程）：

```powershell
go env GOCACHE GOTMPDIR
$env:GOMAXPROCS='24'
go test ./internal/usage -run '^$' -bench '^BenchmarkObserveIdle$' -benchmem -benchtime=400ms -count=3
```

### 测试范围

- Windows：`go test -count=1 ./...` 与 `go test -tags=with_gvisor -count=1 ./...` 均通过。分别统计 `-json` 中带 Test 字段的结果：363 个顶层测试通过，连同子测试共 477 项通过，0 失败、2 跳过（`TestOnboardingShots`、`TestLandingFilm`，可选素材输出）。不将两套相同用例重复累加。普通及 `with_gvisor` 两套 `go vet ./...` 通过。
- 强制故障：WebDAV 条件请求与冲突用例各 100 轮通过；进程退出、替换、服务失联、索引失败、同名冲突、代理归属、统计重试等选定用例 50 轮通过。复现详情见[故障矩阵](../audit/desktop-stability.md)。
- macOS：设置 `GOOS=darwin`、`GOARCH=arm64`、`CGO_ENABLED=0` 后普通及 `with_gvisor` 两套全仓 `go vet` 通过。Windows 上的交叉构建不运行 macOS 测试，不能代替原生验收。Windows 当前无可用 GCC，`go test -race` 无法编译，未安装新工具链。
- 同一干净代码提交，`bun run build -platform 'windows/amd64,darwin/arm64' -skip-installer -skip-dmg -skip-notarize` 生成生产模式测试包。`go version -m` 核对架构、`with_gvisor`、版本控制提交及 `vcs.modified=false`。Windows 检查 PE 架构、版本、签名状态；Mac 检查 Mach-O arm64、应用包元数据、15 个本地化目录及 ZIP 内执行位。已校验 ZIP CRC、逐文件 SHA-256 和复制前后 SHA-256。未签署在线更新、未推送或发布。

| 本地测试 ZIP | 字节 | SHA-256 |
|---|---:|---|
| `MyGO-Clash-v1.2.5-test.5-win-x64-7430df0.zip` | 55,754,908 | `f8e1d2cd3d2381700d2e51982f862a0558ab989390ac9a97245540fcfc83695c` |
| `MyGO-Clash-v1.2.5-test.5-macos-arm64-7430df0.zip` | 56,246,273 | `eb20ca8364fe26bc6dbc11531f9d63e5bfbc9d11e27df293b544a9b7a0996580` |

Windows EXE 无 Authenticode 签名；macOS `.app` 没有 Developer ID 签名和公证。Mac ZIP 只包含完整应用包，不含会访问上游的安装脚本。应用未改原更新源和验证公钥。

## 未测项目与复测条件

在隔离的 Windows、Apple Silicon 机器上，统一 Mihomo 版本、规则、节点、日志级别和合成连接负载，分别测裸核、基线与新包。拆分 GUI、核心、服务及可选组网进程，记录空闲、托盘、轻量、反复开关窗口 100 次及 24/72 小时后的私有内存、CPU、句柄、线程和首帧延迟。Windows 可使用 `tools/observe-windows.ps1` 只读采样。实际运行、原生竞态检测、系统代理与 TUN 故障演练、跨版本升级回退均需另行验证，暂无这些数据。

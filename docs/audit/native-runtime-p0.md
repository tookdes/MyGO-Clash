# 桌面运行时：原生测试与故障注入（P0）

基线 `4e8fd4d`。工作流：`.github/workflows/ci.yml`。主要改动为测试和观测。原生 `-race` 发现 IPC 开放后的启动日志会与首次配置修改 Mihomo 全局日志级别并发；在开放 IPC 前写完该日志。不改变接管和恢复策略、服务协议、更新源或发版流程。

## 日常检查

- PR、`main` 和 `test/**` 分支推送、手动触发。比较 PR 的合并结果与基线；改名同时检查旧路径。只有确认全是 `docs/` 或 Markdown 时才跳过重型作业。初次推送、手动触发、缺基线时全跑。
- Linux、Windows、macOS 分别在原生 Runner 上执行 `go vet` 和 `go test -mod=readonly -tags=with_gvisor -count=1 -shuffle=on ./...`。失败后用日志中 `-test.shuffle` 的数字替换 `on` 复现。Linux 对 `./internal/...` 执行 `-race`，Windows/macOS 对核心桌面包执行 `-race`。Windows 和 macOS 另做 ARM64 静态检查。macOS ARM64 Runner 曾在未获分配时被取消，原生任务先采用发布流程也在用的 `macos-15-intel`，交叉检查不能当作 Apple Silicon 实测。
- 不注入签名材料，不拉取 Geo 库，不打包。工作流成功不等于仓库已启用强制合并保护，也不能替代正式版的内置数据库和安装器检查。

## Mihomo v1.19.36 热重载补丁

`a206524` 的 [Linux Race 日志](https://github.com/tookdes/MyGO-Clash/actions/runs/53243073796/job/164882695237) 来自**被强杀的旧核心**。主测试不能只检查替换进程退出码；必须等旧进程的输出排空并检查竞态报告。应用侧串行提交也不能保护 Mihomo 内部的接入和转发协程。

- `tools/mihomopatch/reload.patch` 将允许、拒绝、免认证三个前缀列表作为同一不可变快照发布。HTTP、SOCKS 与 Mixed 每次接入仅读一个版本；完整重载和部分更新复用发布入口，保持拒绝优先、未提供的字段不变。Fake-IP 映射器与日志级别使用 Mihomo 自带的类型化原子值；禁用 DNS 时仍清空映射器，不锁住实际解析或转发。
- 新检出后先执行 `go run -mod=readonly ./tools/mihomopatch`（或 `bun run prepare:mihomo`）。`go.mod` 将指定版本替换为 `.deps/mihomo-v1.19.36-p0`，未准备时不静默回退。开发、构建、原生 CI、隔离 TUN 和发布使用相同源码。先校验原版模块，复制后只在临时副本上运行 `git apply --unidiff-zero`，逐文件核对整棵树的 Go 模块校验和后再改名；已有副本校验不符则报错，不覆盖。补丁和本地替换不写入共享模块缓存。
- 快速验证：`go test -race -mod=readonly -tags=with_gvisor -count=10 -run '^TestReload' ./internal/e2e`。另保留真实流量回归。该补丁不声称把全部运行状态合并为同一个事务。升级内核时复核上游修复；未覆盖时重新生成补丁、更新输入和输出校验和及替换路径，不能仅改依赖版本绕开验证。

## 回环验收

在项目根目录运行 `go test -mod=readonly -tags=with_gvisor -count=1 -v -run '^TestNativeDataPlaneRecovery$' ./internal/app`。需要可用的本机回环和临时目录，不需要 GUI、管理员、订阅、外部 DNS 或在宿主机启用 TUN。

- `internal/app/native_core_test.go` 只模拟特权服务的启动、身份和停止 RPC。应用实际生成配置，`ServiceLauncher` 和 `Manager` 管理进程；子进程经真实 stdin 接收引导参数，运行 `corehost.Run`，控制请求经私有 Unix socket 或 Windows 命名管道传输。系统代理写入只指向内存。进程用完由实际句柄回收。
- `internal/e2e/echo.go` 的两个本地 SOCKS 节点不连接目标地址，直接按节点名和收到的目标变换载荷。HTTP CONNECT 和 SOCKS5 CONNECT 逐个验证 64 KiB 双向流量与 SHA-256；UDP ASSOCIATE 验证三种长度、负载及返回源地址。另经 Mixed 请求 IPv4、IPv6 回环 HTTP 服务，拒绝绕过 Mixed 直拨。CI 要求 IPv6；本地若无法绑定 `::1`，只省略这一路并记录原因。
- UDP 和 TCP 分别查询 A、AAAA，核对随配置变化的静态记录；再查询 Fake-IP，把合成地址交给 SOCKS5，要求出口实际收到原域名。`198.51.100.10` 仅为测试网目标，未命中指定规则的流量一律拒绝。
- 用实际的唤醒回调与 Wi-Fi 策略入口模拟事件，不伪造物理睡眠。切到拒绝规则时要求健康接口仍成功、真实请求反而失败。切回后必须恢复用户选择的第二个节点。坏规则被内核拒绝后，旧订阅和已建立的流都要保持可用。
- 只占住新端口的 UDP，验证旧代理、旧 DNS 和旧流不受影响。释放后由应用原有重试器切换，不由测试主动重放。传输半帧时强杀核心，必须撤回不可用代理、只重启一次、拒绝旧回调、恢复第二个节点及新 DNS。最后模拟服务身份替换并关闭 stdin，要求核心自行退出、TCP/UDP 端口可重用，不抢占新服务。

## 隔离 Linux TUN

`linux-netns-e2e` 在无 CGO 的普通构建步骤编译测试二进制。每个栈使用独立的临时 `scratch` 容器，独立 PID、网络和文件系统，不挂宿主目录、Docker socket 或 D-Bus。只给 `NET_ADMIN` 和 `/dev/net/tun`，不使用 `--privileged`。入口同时校验命名空间、进程身份及初始接口；无隔离时禁止在宿主执行。普通 `go test` 默认不启用此项。

`internal/e2e/netns_linux_test.go` 在容器中创建一对 veth 作为无外网默认链路，启动真实 `service.Run`、发起启动请求的独立进程和受管 `corehost`。分别检查 `gvisor`、`system` 两种栈。验证接口、表 2022、策略规则，以及不指定代理的原始 TCP/UDP 载荷。先强杀启动请求的所有者，验证真实 peerMonitor 正常回收并恢复规则基线；再强杀核心，检查核心退出分类、设备与表 2022 的回收情况。

**分开计分**：在 [a206524 的隔离作业](https://github.com/tookdes/MyGO-Clash/actions/runs/53243073796/job/164882695065) 中，两栈均在启动者死亡后回到基线；直接强杀核心后，设备和表 2022 均清空，但策略规则从 7 条增至 14 条。正常回收后策略规则变化会使测试失败。核心被 SIGKILL 后若还有策略规则，工作流输出 `NETLEASE_PENDING` 和单独的警告；这是 P1 的输入，不是“零残留”验收通过。此项暂不启用 `auto-redirect`，不验证 nftables 或 firewalld。不能靠脚本代替产品清理，也不在共享机器上实验。所有测试绿灯仍不代表完成真实睡眠、实机网卡切换和长期争抢验收。

## 后续阶段的准入条件

1. P0 原生与隔离数据面通过后，再分开评审 P1。先做资源归属和诊断。写前意图不等于已取得所有权；必须有变更前基线、实际创建证据、进程及资源身份，清理前后复查，存在歧义或部分失败则保留记录。把强杀后残留从观测升级为强制失败，并增加不属于本实例的对照对象。不能按接口名称、表号或优先级范围批量删除。
2. UI 和可选只读 `ctl diagnostics` 复用同一份白名单报告。只允许枚举原因、计数和必要的数值；不要从原始日志拼接数据，也不能暗示 GUI 退出后必有常驻进程提供诊断。
3. 配置事务分开处理拒绝、未知提交和提交后局部故障。回执标识不是重试幂等承诺；丢回复先对账。保留同会话 TUN 重开、Mixed 独立修复、IPSet 覆盖核对、DNS 双传输自检、系统代理租约和订阅世代条件回滚。
4. 最后再收拢调度。取消上下文不能撤销已发生的 OS 写入，旧代结果即使不发布也必须核对副作用。逐域替换原定时器，不加并行巡检。常驻 daemon 和最小权限 helper 单独评估。

# 桌面版 1.2.5-test.6：更新信任、恢复及后台负担

基线 `16f1a17` → 本地构建 `54415a30bc3cbcfbed73bee37b4c738de6757171`。这是测试候选，不是 GitHub Release。测试使用临时文件、模拟策略和服务状态、私有测试管道、回环 HTTP、虚拟时间及离屏控件；没有修改正在使用的系统代理、TUN、浏览器策略或已安装服务。

## 升级前先看

- 应用发布页、版本 API 和服务清单以嵌入的 `mygo.json` 为准，指向 `tookdes/MyGO-Clash`。MyGo 构建器从同一份配置链接更新源和公钥。检查更新本身并不意味着一定会自动安装；自动下载另有开关，`-test.` 版不会静默更新服务。
- 服务协议升至 **9**。旧 GUI 和已安装的旧服务不会因为更改源码而获得新信任。旧服务没有新公钥，不能通过静默更新跨越这条信任边界。依赖 TUN 的用户应预留断网维护时间，保留旧程序、加密备份及恢复凭据，手动换用新 GUI，再在 **设置 → 代理与 TUN → 服务 → 更新/修复** 中用管理员权限更新服务。确认服务、TUN、出口和组网实际可用后再恢复工作。旧服务未更新时不应把普通权限内核当成 TUN 已可用。回退 GUI 也要配套回退服务。
- 私钥必须单独离线备份，不放入代码、包或文档。正式发布前由仓库维护者配置匹配的 `MYGO_UPDATER_PRIVATE_KEY`，在隔离环境验证签名和升级、拒绝其他密钥的包及回退。本轮未设置远端密钥、未签名、未安装、未推送或发版。

## 13 项核实结果

| 编号 | 结果与处理 | 回归入口或证据 |
| --- | --- | --- |
| 1 | 原更新源与公钥确属上游；应用和服务改用 Fork，服务检查协议和公钥，服务归档 URL 限本仓库对应版本，更新后重新确认版本。 | `TestForkUpdateChannel`，成品核对新仓库、公钥及旧值缺失 |
| 2 | Windows 管道未通不等于未安装。最小权限查 SCM，启动中、已运行但监听未就绪、开机前 15 秒内排队的服务有最多 5 秒等待预算；拒绝访问、已停止或超时不当成未安装。降级时有提醒。 | `TestWaitForServicePipe`、`TestStartupTunFailureKeepsMixedAndAllowsRetry` |
| 3 | Windows 不再启动 netsh。原生 WLAN 事件按需订阅，保留快速断开重连，启动顺序避开未完成的服务探测。SSID 是长度限定的字节串，按 UTF-8 精确匹配，不猜编码。离开网络不擅自改路由。 | `TestWiFiNativeSSID`、`TestWiFiNativeEvents`、`TestWiFiWatchLifecycle` |
| 4 | 设置和统计共用原子替换。只重试 Windows 共享冲突和访问拒绝，最多 6 次重试，等待总预算小于 189 ms，不重写正文、不先删原文件。 | `TestRetryFileBusy` |
| 5 | 统计不再主动解析访问域名。优先已有国家信息，识别 IPv4/IPv6 假地址池，真实公网地址才经本地 IPC 查离线库，每批最多 512 个、超时 200 ms；缓存按单条淘汰。未知保留流量，不拿代理服务器地址代替目的地。 | `TestGeoOfflineAccounting`、`TestGeoBoundedCache` |
| 6 | FLAGS_UI 读、FLAGS 写本身符合 WinINet 接口语义。只在选项不支持时回退旧读法。接管期间暂停 WPAD，避免自动发现的 PAC 抢路由，释放时按归属恢复，不把未知读回差异忽略为成功。 | `TestLANAutoDetectLease` 及 Lease 系列 |
| 7 | 未启用防护或无接管意图时，启动先清理上次策略，初始化失败也尝试恢复；策略写前记录、再查所有权。NSIS 卸载前调用同一用户的 `restore-network`，失败中止，保留程序、记录及密钥。原设置已有浏览器管理提示；未扩展 Firefox。 | `TestPolicyRecoveryJournal`、`TestPolicyRecoveryPreservesOtherOwners`、`TestUninstallRecoveryPreservesFailedLeases` |
| 8 | 原 HTTP 停止已异步，不存在必然串行 9 秒。现在请求继承服务上下文，停止时取消在途请求，超时强制关闭 HTTP 连接，不等待 HTTP 流排空才清理内核。 | `TestShutdownCancelsRequestsBeforeDrain`；未测真实关机时延 |
| 9 | 代理页不再乐观高亮，新选择覆盖旧刷新时合并补读，失败仍显示上次确认状态。 | `TestProxyFetchOnlyPublishesConfirmedSelection` |
| 10 | 原产品已注明临时停用、重载恢复，保留语义。修改与应用互斥，核对配置哈希和应用时间，整批验证索引后才写；规则页按版本重建，确认后显示，读到同一位置同一规则恢复时提示。 | `TestRuleChangesBoundToDisplayedConfiguration`、`TestRulesReloadRebindsRowsAndResetsTemporarySwitches` |
| 11 | Windows 双击取消待执行的单击；单击会等系统双击判定期。同名订阅独立绑定 UID，快捷面板使用本地 SVG。 | `TestTrayClickArbitration`、`TestPanelProfileLabelsBindDistinctUIDs`、[浅色](desktop-ux/quickpanel-light.png) / [深色](desktop-ux/quickpanel-dark.png) |
| 12 | IPv6 地址按 `netip` 解析，映射 IPv4 转 `/32`。日志暂停冻结显示，继续更新最近 5,000 条；超出上限淘汰旧记录，满容量追加复用数组，不承诺无限历史。 | `TestRuleDraftAddresses`、`TestPausedLogHistoryIsBoundedAndResumes` |
| 13 | `go mod why` 和带标签的依赖图确认 `internal/tailnet → mihomo/adapter/outbound → easytier-go → … → wazero`。只将前者改为间接依赖，未删许可。新增 `._*` 忽略工作树 AppleDouble；不影响 `.git` 内部。本机未发现异常 pack，未清理 Git 对象。 | `git fsck --connectivity-only --no-dangling`、`git check-ignore --no-index` |

两张快捷面板对照图为相同模拟数据的原生离屏渲染，左侧为修复前，右侧为修复后；不是系统托盘真机双击或多屏 DPI 验收。

## 性能证据与取舍

Windows amd64，Intel Core Ultra 7 270K Plus，Go 1.27.3，`GOMAXPROCS=24`，`with_gvisor`，各三轮中位数。`go test -tags=with_gvisor -run '^$' -bench '^Benchmark(GeoFakeIP|ConnectionSnapshot|ObserveIdle|DirtyFlowEncoding)$' -benchtime=325ms -benchmem -count=3 -p=1 ./internal/usage ./internal/app`。连接解码以合成应用侧 JSON 模拟 `json.NewDecoder`，不包括内核序列化、管道或服务转发；Flow 编码含排序，不含磁盘写入。

| 工作量 | 单次耗时 | 单次分配 | 输入或输出 |
| --- | ---: | ---: | ---: |
| 解码 1,000 连接 | 1.818 ms | 2,753,138 B | 450,952 B/帧 |
| 解码 5,000 连接 | 13.479 ms | 19,008,148 B | 2,258,952 B/帧 |
| 已预热的空闲记账 1,000 连接 | 21.019 µs | 0 B | 已解码 |
| 筛选 1,000 条 Fake-IP | 19.444 µs | 0 B | 无 DNS 请求 |
| 8,000 条变更 Flow 编码 | 11.548 ms | 11,333,575 B | 811,562 B/次 |

分配是累计分配量，不是常驻内存，也不是与 Sparkle 或裸内核的实测对比。以下均为评估，没有强行改变默认行为：

1. 单独抽取版本工具不足以隔离内核；`main` 仍同时包含 GUI、service、core，应用还通过 `tailnet` 引入出站实现。拆包须配合服务安装、更新签名和版本协商验证，不能据导入表推断节省 35%–45%。
2. 后台全量快照解码最值得优先处理。宜保留连接 ID、计数、排除字段、关闭历史及路由标签，考虑增量或紧凑传输；只保留六个字段或简单降频会漏短连接的归属、排除项和历史，不能只凭总量对账断言无损。
3. 暂不强制 96 MiB 或频繁 GC。`FreeOSMemory` 本身会触发 GC，需先量真实工作集、重载峰值与交互延迟。
4. 后台日志确有消费，`silent` 除外。服务与 sidecar 不共用同一份本地日志；降级前需要可靠的带游标回填，避免丢失故障前日志。
5. Flow 仅脏数据按分钟落盘。优先降低编码与锁内开销，不直接把异常退出时可能丢失的数据扩大到 5–10 分钟。

## 产品建议（未实施）

- 优先：从连接生成规则草稿，确认范围和目标后才应用，断开旧连接单独选择；代理组定位当前节点、隐藏数量和临时展开（不能扩大出口白名单）；快捷面板单测、排序、协议和多屏定位。
- 优先：显式要求代理更新订阅时，代理不可用不能默默直连。`internal/profiles/store.go` 的默认更新已有直连失败再走代理；`fetchOptions` 在本地代理不可用时仍可能留下空代理地址，需优先处理。反向回退须明确同意。
- 其次：Sparkle 覆写符号兼容、DNS 深合并应有迁移预览，不能直接改变旧订阅语义；多卡片再处理排序、冲突、备份和同步。Sniffer 可视化有价值，DNS/Fake-IP 清理已在“设置 → 内核 → 清除缓存”。订阅附加信息要校验链接并按不可信内容展示。
- 网络切换先做可观测的默认路由与健康判断，避免 TUN 自身虚拟网卡变化造成重启循环。目前是 TUN 已启用且内核运行时才在唤醒后重启。外部编辑明文可能被编辑器历史、同步软件或 SSD 快照保留，暂缓。排除悬浮网速窗。

## 验证和交付边界

- Windows `go test -count=1 ./...` 和 `go test -tags=with_gvisor -count=1 ./...` 各 443 个顶层通过，含子测试各 612 通过、0 失败，跳过 `TestOnboardingShots`、`TestLandingFilm`。33 个重点测试打乱顺序各 20 轮，含子测试 1,140 次通过，无跳过。
- Windows amd64、Darwin arm64 普通及 `with_gvisor` 四套 `go vet ./...` 通过。未安装额外工具链来跑 `-race` 或编译 NSIS。安装器只核对源文件顺序及模拟故障；ZIP 不包含安装器，替换便携 EXE 不会升级旧卸载器。真实冷开机、WLAN 权限和驱动、WPAD、浏览器策略、服务升级与关机、macOS 原生运行、长期占用和真实签名链仍待隔离真机验收。
- `bun run build -platform 'windows/amd64,darwin/arm64' -skip-installer -skip-dmg -skip-notarize`，核对 `vcs.modified=false`、目标架构、构建标签、Fork 公钥及仓库、PE/Mach-O、版本、Mac 启动权限和 15 个本地化目录；逐文件校验 ZIP CRC 与 SHA-256。交付目录 `E:\Proj\dists`：
  - `MyGO-Clash-v1.2.5-test.6-win-x64-54415a3.zip`，55,809,081 字节，SHA-256 `b644c65b02fe36f4303cce43724a07ecf856834f5ea770938ad4e3a3b3e05fe7`。
  - `MyGO-Clash-v1.2.5-test.6-macos-arm64-54415a3.zip`，56,302,697 字节，SHA-256 `726154554522f0100e17c47ec39aeebb56f40c02634c650364f3f18b40081325`。

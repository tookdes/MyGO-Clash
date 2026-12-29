# 桌面稳定性：故障、回归用例与验收边界

基线 `3ed8e94` → 首轮测试构建 `7430df0` → 第二轮测试构建 `e9b272b419e6d17ba908c942108927d1ecb331fe`。分支 `overhaul/desktop-stability`，应用版本仍为 `1.2.5-test.5`，服务 Revision 8。研究证据见[分组索引](../research/README.md)。

## 先读结论

这是本地测试候选，不是上线验收。Windows 已运行模拟故障及全仓测试，macOS ARM64 已交叉构建和静态检查。没有写真实系统代理、TUN、DNS、浏览器策略或安装服务；没有使用用户订阅或真实 WebDAV。未做实际 GUI、系统重启、睡眠唤醒、跨版本升级或长稳实验。不能据此宣称客户端绝不会断网、不会丢数据或已达到裸核资源水平。

## 日常操作与按需检测：`53aed6a`

[桌面使用路径、明暗对照和测试入口](desktop-ux.md)涵盖首页快速切换、订阅输入、连接历史、Tailscale 设备名和按需 Ping、手动连通性与测速、规则编辑和国旗。此轮仍保留顺序选择白名单和服务 Revision 8；[双平台包及测试证据](../benchmarks/desktop-stability.md)单列。

## 顺序选择启动修复：`db0045c`

旧版中，端口已能收到请求，但首轮健康检查尚未结束时，TCP 和 UDP 会立刻收到 `sequence: no available allowed node`。即便首选节点已通过检查，也要等本组最慢的候选节点返回。模拟内核复现了这一时序；不能只从事后日志判定某次异常的唯一原因。

- 新版从本组首个等待请求开始，共享最多 4 秒的等待时间；请求自身的取消或更短截止时间优先。不会为每条连接新建探测任务。已继承健康出口的组、普通策略组和规则匹配无需等待。
- 按勾选顺序处理首轮已完成的结果。首选通过即放行；备选先通过，仍须等排在前面的候选失败。过期的节点结果不能被同名新节点继承。常规复测仍整轮提交。
- 等待到期但探测尚未结束，单独报告 `initial node checks still pending`；全部不可用仍拒绝，不走未勾选节点或直连。组被替换时唤醒等待请求。修复不覆盖进程尚未监听的时间。
- `corehost.TestSequenceStartupWaitsForPriority`、`TestSequenceStartupFirstFailureIsNotAnOutage`、`TestSequenceStartupBurst`、`TestSequenceStartupSharedDeadline`、`TestSequenceStartupFailureAndRetirement` 使用虚拟时间和模拟节点，包含 128 个并发 TCP/UDP 请求及一个短截止时间请求。
- 服务协议仍是 Revision 8。服务模式的内核由已安装服务的可执行文件启动，同版测试包只换 GUI 不会刷新服务副本；测试该路径应在可短暂中断的隔离环境里用新包修复服务。

## 第二轮：按五项要求复测

1. **网络恢复**：系统代理恢复失败后，从 1 秒起退避重试，最长间隔 1 分钟；重新接管后旧任务失效。端口连续修改时只指向已确认监听的端口。仪表盘在系统代理与 TUN 之间切换，先验证新路径，再撤旧路径。Windows 部分写入留下非活动字段时仍能恢复；macOS 识别到服务 UUID 后按 UUID 跟随改名，不因同名而覆盖另一服务。无法确认的旧目标保留记录；新目标查不到 UUID 时才允许唯一名称回退。服务失联、拒停或被替换时，不凭旧 PID 强停或启动第二个内核。
   - `app.TestProxyRestoreRetryWhileOffline`、`TestProxySwitchUsesLastVerifiedPort`、`TestTakeoverKeepsWorkingRouteUntilReplacementConfirmed`；`sysproxy.TestLeasePartialLANWriteMustNotLoseOwnership`、`TestLeaseRenamedServiceAndReusedName`、`TestLeaseUnconfirmedServiceDoesNotBlockOthers`；`coremgr.TestSuperviseFailedStop`。
2. **数据保护**：同步和恢复在写入前检查整批设置、订阅正文及已声明长度、UID 冲突、统计数据与删除指令。不同 UID 指向同一 URL 的备份先保住替代项，再删旧项。损坏的统计镜像不能当删除，旧同步数据不能改变本机代理、TUN 和监听接口。缺少长度的旧记录和等长损坏不能仅靠长度校验发现；预检也不能代替跨文件断电事务。
   - `app.TestSyncRejectsDamagedProfileBodies`、`TestSyncChecksWholeBatchBeforeReplacingProfile`、`TestSyncRejectsInvalidSiblingBeforeWriting`、`TestSyncDoesNotChangeLocalTakeover`、`TestSyncUnreadableUsageIsNotADeletion`、`TestRestoreSameURLReplacement`、`TestBackupFailureDoesNotMarkUpdateComplete`。
3. **闲置开销**：主窗口隐藏时撤销其流量、内存、连接三路订阅，暂停已关闭连接的定时刷新，释放非手动暂停的活动连接快照。后台记账和独立订阅者继续运行。日志列表卸载时只清理自身引用；静默日志级别不连接内核日志流。保留非静默日志历史，不据此推算进程内存降幅。
   - `app.TestHiddenWindowReleasesStreams`（单次切换 100 轮）、`TestHiddenWindowKeepsAccountingAndResumesAtLatest`、`TestLogListIdle`、`TestSilentLogLevelDoesNotDial`。
4. **实际状态**：原版在内核拒绝切换后，主窗口、快捷面板、托盘及控制命令的再次请求都未重发，代理组却显示新模式。现在从运行状态读选中项，明确拒绝时保留原模式；响应不明且请求仍有效时，限时 1 秒向同一内核读回，失败不报成功。旧内核未返回模式时沿用已确认应用的配置。离线界面可编辑下次启动偏好，离线控制请求不谎报切换成功。复制环境命令使用已确认端口。没有为外部控制器变更增加常驻轮询，外部更改仍可能延迟反映。
   - `app.TestRejectedModeCanBeRetried`、`TestModeReadbackAfterLostReply`、`TestAmbiguousModeFailureNeverAssumesSuccess`、`TestModeRetryAfterUnreadableResponse`、`TestOfflineModeRequest`、`TestRunningModeControls`、`TestEnvCommandUsesConfirmedPort`。
5. **自动回归**：私有命名管道或 Unix 套接字模拟内核，不接入真实服务。Windows 全仓普通及 `with_gvisor` 两套分别通过 398 个顶层测试，含子测试 546 项；37 个重点测试打乱顺序后各重复 20 轮。完整边界及包摘要见[验证记录](../benchmarks/desktop-stability.md)。

下图来自 MyGo 离屏测试器，使用实际的模式分段控件和仪表盘卡片，不是原生桌面实机截图。两边均模拟保存了 Global，但内核仍运行 Rule。

![模式切换被拒时，浅色和深色控件修复前后对比](mode-recovery.png)

## 首轮问题和回归入口

以下测试名均可用 `go test ./internal/<包> -run '^测试名$' -count=1` 单独复测。`app` 使用模拟代理或回环 `httptest`，`service`、`coremgr` 使用假进程/虚拟时间，`sysproxy` 使用模拟后端和命令输出。

| 风险 | 修复与证据 | 测试入口 |
|---|---|---|
| 代理关闭报错后，偏好已关，第二次关闭被跳过，托盘甚至反向开启 | 四入口复现。失败保留最近确认值、错误和待恢复责任。显式开关可重试，不用再反复切偏好 | `app.TestDisableProxyFailurePreservesStateAndRetries`、`TestReleaseSystemRetriesPendingRestore` |
| 内核停止、换端口失败，系统仍指向旧监听 | 异步释放前再次核对就绪状态，避免迟到的崩溃事件关闭新会话；已确认端口切换但系统写失败时先恢复原网络 | `app.TestOfflineProxyRecoveryAndLateCrash`、`TestFailedProxyPortChangeRestoresOriginalNetwork` |
| 其它客户端或用户后来改了代理 | WinINet LAN 记录原标志、协议串、PAC、绕过；macOS 按服务和协议记录。外部改路由不覆盖，Windows 只改绕过或自动检测时保留改动。守护关闭时常规刷新不抢回代理 | `sysproxy.TestLeaseReopenModeSwitchAndExternalEdit`、`TestLeaseExternalAutoDetectAndNormalizedBypass`、`app.TestObserveExternalProxyWithoutRetaking` |
| 部分写入、读回不符、记录损坏 | 写前保存加密记录；逐项目验证、逆序回滚；仅失败项待重试。macOS 单条命令 3 秒，每批 8 秒，失败回滚另给一批预算；服务名丢失且无法确认身份时保留恢复记录 | `sysproxy.TestLeaseProtectsBeforeWritingAndRetries`、`TestLeaseMissingLegacyServiceStaysPending`、`TestNetworkSetupValues` |
| 退出卡死、服务启动响应丢失后重复拉起 | 退出后才交还 PID；服务优雅等待 5 秒，强杀后最多再等 1 秒。未确认退出禁止替换或自更新，服务失联不等于进程死亡 | `coremgr.TestSidecarStopBounded`、`TestReplacementWaitsForExit`、`TestLostServiceStartResponse`、`service.TestUnconfirmedCoreExit` |
| 索引保存失败仍删除订阅正文和旧版 | 在基线复现本地删除、同步删除及墓碑错误。候选索引成功后才清理、通知；创建、编辑、回滚失败时尝试还原旧文件。拒绝大小写/规范化冲突和全局扩展别名 | `profiles.TestDeleteIndexFailure`、`TestFailedWritesLeaveStoreUnchanged`、`TestUIDCollisionBeforeWriteOrCleanup`、`TestGlobalUIDReservations` |
| 损坏的同步状态被当作新设备覆盖 | 仅确实缺失时新建；读写失败隔离，保留原文件，显示错误并停止出站，修复后需重启。账号变更与在途操作互斥，失败尝试回滚 | `app.TestSyncStateUnreadable`、`TestSyncStateWriteFailure`、`TestSyncAccountCannotChangeDuringOperation`、`TestSyncAccountSettingsRollback` |
| 同 URL 去重或旧备份先删后写 | 先解析条目，替代项写入成功后才删重复项或执行墓碑；检查备份顺序引用，不删旧备份中缺失的全局规则 | `app.TestSyncRetainsLocalOnFailedReplacement`、`TestLocalRoutingBackupRoundTrip` |
| WebDAV 复用 ETag，客户端用旧清单覆盖远端修改 | 同步冲突测试在 100 次中出现 1 次错误推送。人为令旧缓存持有服务器当前标签，稳定复现冲突被当作单向推送。仅已知空闲时用条件读取；可能写入或已有冲突时取新清单，不额外多发一次请求 | `cloudsync.TestReusedManifestETagCannotOverwriteRemoteEdit`、`TestUnchangedConflictDoesNotDownloadAgain`、`TestConditionalManifestStillChecksLocalEdits`，修复后三项各连续 100 次通过 |
| 设置校验失败重写文件、备份失败标成成功 | 不接受根级 null 和非对象补丁，解码失败不调用保存；自动更新以备份成功为前提。备份、订阅、日志、统计导出原子替换。同秒备份不再同名覆盖，时钟回退不删刚建副本 | `config.TestRejectedPatchDoesNotRewriteSettings`、`app.TestSameSecondBackupRetention`、`TestBackupFailureDoesNotMarkUpdateComplete`、`TestRemoteUsageRejectsDamagedReplacement` |
| 空闲记账反复分配，跨帧总量滞后重复计费 | 保留累计值，复用单表；按方向抵消先到的明细与排除量；清空与落盘串行。无前台消费者不建速度表，日志环固定槽复用 | `usage.TestDelayedCoreTotals`、`TestObserveIdleAndBurstRelease`、`TestRetryFailedHistoryFlush`、`app.TestLogRingWrapClearAndReuse`、`TestBackgroundUsageDoesNotRequestSpeeds` |

## 尚未消除的风险

- `system-proxy.bin` 在本机数据目录中，只用于恢复，不跟随 WebDAV 或普通设置备份。没有有效归属记录时不猜端口。桌面进程被强杀后，要到下次能打开密钥和恢复记录时才能重放；系统拒写、密钥缺失或记录损坏仍需人工处理。用户明确开启守护时允许重新接管；未启用时状态按分钟复核，不是瞬时通知。系统读写间仍有外部并发修改窗口。
- macOS `networksetup` 不保证复原关闭状态下缓存的非活动端点；无法还原认证信息时拒绝接管。需实机核验输出格式、服务改名/移除、多服务操作超时与网络位置切换。Windows 仅操作已有 LAN 范围，不扩展到所有拨号与 VPN 连接。
- 订阅和账号变更支持**进程内**错误回滚，不是跨多个文件、设备或突然断电时的原子事务。一次批量同步可能已成功写入部分项目；失败需检查错误和重试。服务器若在读写间复用 ETag 或忽略条件写入，客户端无法单方提供服务器级并发保证。此轮不改变加密格式、更新公钥或上游更新地址。
- 仍保留订阅式全量连接采样、地理归类和最近日志。微基准只证明空闲差分环节的分配下降。内核总量先到而连接明细后到时，无法仅凭两个快照完全区分短连接与计数时差，仍需实测。见[基准记录](../benchmarks/desktop-stability.md)。

## 升级和回退前置条件

1. 在隔离的测试账户或虚拟机中保存旧版可执行文件、服务版本、加密本地备份及恢复凭据。测试版与旧包版本号相同，须按文件名提交号区分。不要直接替换日用客户端。
2. Revision 7 不提供新的停止确认语义；本轮要求 Revision 8。未升级服务时可能使用普通进程，无法使用需要特权服务的 TUN。测试版不会静默升级服务。未实际安装或更新本机服务。
3. 回退前在新版本中解除接管，验证系统代理已回到原值、TUN 路由已卸载，确认没有待恢复记录。若恢复失败，保留密钥和记录，不直接删除；旧版不认识新记录。需要特权功能时配套恢复旧服务。真机验收还应覆盖失败途中重启、快速切换、睡眠唤醒、网络变化、外部接管及恢复重试。

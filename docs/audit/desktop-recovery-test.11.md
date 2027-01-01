# 1.2.5-test.11 桌面回归记录

基线：`12075c76a67dcd51dc843a91a0d95a16ddc027ae`（test.10）。这是对已有功能的复测。Windows x64 上的真实本地套接字、内存 WebDAV 服务器、模拟系统代理和跨平台编译检查分别列出，不将它们视为真实跨平台桌面验收。

## 故障和回归入口

| 问题 | 约束与证据 |
| --- | --- |
| 扩展清理过期成员时，安全的 `include-all` 自动子组也被拒绝 | `profiles.TestAutoChildAfterExtensionCleanup` 用 mihomo v1.19.36 解析生成结果，对照排序、正负过滤、类型排除、默认选择。推导结果不写回 YAML；无法证明有静态代理出口、可能选中直连时不能靠自动子组放行。动态 provider 的实际可用性不由静态校验保证。 |
| 同一订阅在全局模式可添加，重启后切规则模式却无法加载，或缺少最终规则 | `TestFeedModesAfterRestart` 跨三种模式创建、重开目录并生成。空规则列表和无规则按纯节点源处理；新候选的非空路由策略缺少有效兜底时拒绝。旧版已经落盘的订阅和纯节点源在运行时补 `MATCH,REJECT`，不改订阅原文。`TestFeedCannotSetLANLogin` 验证远端不能提供本机监听登录口令或免认证前缀。 |
| DNS 通配监听自检选错地址族、自检失败被当成绑定冲突 | `corehost.TestDNSProbeUsesConfiguredFamily` 对照 `:port`、`0.0.0.0`、`[::]` 和回环；`TestDNSWildcardRoundTrip` 在临时端口实际收发 TCP/UDP。记录探针回写错误，收发失败为 503，绑定冲突为 409，非法绑定为 422。`TestDNSRepairWithoutApply` 和 `TestControllerRebindAfterServeExit` 覆盖独立维修，失败退避 1、2、4、5 分钟。服务内核也包含修复，已安装服务须更新至 Revision 12；仅系统代理无需安装。 |
| 未确认的备用订阅冻结同步或阻挡远端改名和删除 | `app.TestInactiveRefreshSyncIsolation` 用两台模拟设备和本地订阅服务器验证：排序仅排除未发布的 UID；已同步的非当前下载以已接受正文参与同步。远端改名保留本地待确认正文，远端替换或删除可以落地。计划后发生的手工编辑和切为当前订阅会阻止过期写入。`TestSyncQuarantinesRefreshAcrossRestart` 验证未确认的正文不上传。没有可信基线或无法区分手工编辑的旧隔离记录仍保守保留。 |
| 部分同步失败后与自己的提交冲突；未知类型被反复下载 | `cloudsync.TestPullChecksSnapshotBeforeApply` 模拟远端清单已写、本地并发修改使拉取中止，只推进已提交的独立推送等基线。`app.TestUnknownSyncEntriesSurviveRestartAndKnownEdits` 验证未知项目按哈希和类型记忆，重启后保留排序保护，类型变为可识别时重新拉取。首次同步的默认全局模板排序可采用远端值。 |
| 事务前后中断，遗留恢复文件 | `profiles.TestProfileJournalOrphans`、`TestProfileJournalCrashBoundaries`、`TestProfileJournalInterruptedRecovery`：先读索引并完成待恢复事务，仅清理名称规范且有密封头的常规撤销文件。缺失恢复材料时拒绝混合发布。 |
| 自动刷新、同步、路由或 Mixed 维修重新开启耗尽的重载序列 | `app.TestBoundFullApplyRecovery`、`TestSecondaryBindOnlyProbesWhileOccupied`、`TestLostApplyReceipt`。一般上限 8 次，绑定冲突 5 次；自动事件不抢占在途计时器。耗尽时首页和配置页保留暂停提示。若存在待确认回执或可验证端口，每 15 分钟轻量核对：迟到回执不能触发新提交；端口须先观测到占用再释放，才沿用原计数试一次。一直空闲不算恢复证据。手动重载、本机编辑和新内核可重试。测试直接驱动计时回调，并非实等数小时。 |
| 唤醒被慢写吞掉，或过期服务探测撤销较新的接管请求 | `sysproxy.TestWakeQueuedDuringGuardWrite`、`app.TestWakeTimerIdentityAndShutdown` 验证守卫代次与待处理唤醒；竞争限频、主动关闭及退出行为沿用既有守卫测试。`TestTakeoverRevisionsAtStoreCommit` 覆盖 PAC、绕过、混合端口、MTU、排除路由、IPv6。`TestExclusiveHandoffStaleServiceProbe` 在探测中修改 MTU 或改后改回：仅扩展代次还不够，旧探测在最终比较前就关闭了 TUN。修复前专项 10 轮均复现；将临时设置的回滚交回接管提交点后，该用例和代次用例连续 20 轮通过。 |

## 验收结果与复测命令

- Windows x64、Go 1.27.3、mihomo v1.19.36。普通与 `with_gvisor` 全仓随机顺序各 731 个顶层测试通过，含子测试各 1241 个通过事件，0 失败；各跳过 `TestLandingFilm`、`TestOnboardingShots` 两项素材生成测试。下列 64 个专项顶层测试每个重复 10 次，含子测试共 2130 个通过事件，0 失败、0 跳过。
- `go vet -mod=readonly -tags=with_gvisor ./...` 在 `linux/amd64`、`darwin/arm64`、`windows/amd64` 均通过。未运行 `-race`。构建前后 1607 个输入文件哈希一致；ZIP 逐文件比对、CRC、版本、架构和 macOS 可执行权限检查通过，另校验了 macOS ad-hoc 签名的 32069 个代码页。

```powershell
go test -mod=readonly -shuffle=on -count=1 ./...
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=1 ./...
$focus = '^Test(WindowsProxyChangeNotification|WakeTimerIdentityAndShutdown|WakeQueuedDuringGuardWrite|Guard.*|ProxyGuard.*|LeaseGuardRepairRestorationPoint|LeaseCrashDuringGuardRepair|LeaseUnconfirmedServiceDoesNotBlockOthers|ExclusiveHandoff.*|TakeoverRevisionsAtStoreCommit|MixedRepairKeepsIndependentTunnel|WakeTunResolvers|TunSnapshotLeavesMixedAlone|DNSOwnsBothTransportsAndRepairsSameAddress|DNSRepairWithoutApply|DNSProbeUsesConfiguredFamily|DNSWildcardRoundTrip|ControllerRebindAfterServeExit|BoundFullApplyRecovery|LostApplyReceipt|SecondaryBindOnlyProbesWhileOccupied|ApplyRetryOnlyForTransientCurrentRequest|StaleApplyTimerDoesNotBlockRoutes|EffectiveCleanupRoutes|FeedAuxiliaryTargets|RemoteListenerOwnership|RemoteEffectiveCatchAll|RemoteOptionBoundaries|AutoChildAfterExtensionCleanup|FeedModesAfterRestart|FeedCannotSetLANLogin|RejectOnlySubmittedSubscription|Store.*|ProfileJournal.*|EasyTierLateApplyReceipt|SubscriptionDeleteVersusRefresh|InactiveRefreshSyncIsolation|UnknownSyncEntriesSurviveRestartAndKnownEdits|SyncPathOwnership|SyncQuarantinesRefreshAcrossRestart|RefreshOnlySyncDoesNotUpload|DeleteCollection.*|CategoryAckLegacyFallback|PullChecksSnapshotBeforeApply)$'
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=10 -run $focus ./internal/app ./internal/profiles ./internal/sysproxy ./internal/corehost ./internal/cloudsync
```

## 验证边界

- 未接管用户的系统代理、安装服务或启动真实 TUN。真实 Windows 睡眠、持续争抢、退出恢复，以及 macOS 切网、Linux 多网卡与真实 WebDAV 长期混用仍待实机验证。复审所述 Linux UDP 环境有 `EPERM`，与本次修复的通配地址族选择不同；Windows 收发通过不能替代 Linux 复测。
- 已验证本地单个 profiles 事务与独立同步基线，不承诺设置、密钥和 WebDAV 的跨存储原子提交。未做物理断电、服务商锁异常、密钥轮换中断或上游动态下载重定向的端到端实测。
- 两个 ZIP 是本地生产构建的试用包。Windows 未签 Authenticode；macOS 仅 ad-hoc，未公证。未制作安装器、签名更新或 GitHub Release。

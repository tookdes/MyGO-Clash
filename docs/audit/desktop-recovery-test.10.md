# 1.2.5-test.10 桌面回归记录

比较基线：`2753ade2b2a6e68898bcf14ce81518dd8d89a484`（test.9）。以下是本次 Windows x64 工作树的验收记录，不是所有平台的上线结论。特权服务 Revision 11；服务模式要手动更新已安装的副本，单独换 GUI 不会更新服务内核。只用系统代理、不使用特权服务的场景不需要为了这次测试安装服务。

## 回归清单

| 现象 | 现在要求的行为 | 永久回归入口与证据边界 |
| --- | --- | --- |
| 只用系统代理，睡眠期间错过外部改动 | 唤醒触发原守卫复查，不新建一套守卫。禁用、替换和 PAC 接管能恢复；持续争抢只限频，关闭或退出后不抢回；不能用竞争者的配置覆盖恢复点。 | `sysproxy.TestWindowsProxyChangeNotification` 使用真实临时注册表键，LAN 读写在内存；`TestGuardWakeWithoutTunOrNotification`、`TestGuardLongSessionWithoutTun`、`TestGuardSlowContentionKeepsRepairing`、`TestLeaseGuardRepairRestorationPoint`。72 小时是虚拟时间。 |
| 接管切换中用户又关、又开 | 在设置写锁下取代次；老请求既不能撤销新请求，也不应丢掉无关设置。 | `app.TestTakeoverRevisionsAtStoreCommit`、`TestExclusiveHandoffFailure`、`TestExclusiveHandoffKeepsOrdinaryTunRetry`。 |
| TUN 与 Mixed 互相影响，监听丢失或全量重试不停止 | 重建 TUN 不探测、不关闭 Mixed；单独修复 DNS 或控制器。一般全量失败最多 8 次、绑定冲突最多 5 次，轻量占用检测和系统代理守卫不计入次数。配置变更、手动重载或新内核可以重新开始。 | `corehost.TestTunSnapshotLeavesMixedAlone`、`TestDNSOwnsBothTransportsAndRepairsSameAddress`、`TestDNSRepairWithoutApply`、`TestControllerRebindAfterServeExit`，`app.TestMixedRepairKeepsIndependentTunnel`、`TestBoundFullApplyRecovery`、`TestStaleApplyTimerDoesNotBlockRoutes`。使用本地 TCP/UDP 和私有测试管道，未重建真实系统隧道。 |
| 扩展分组存在过期引用时误拒绝子组、过滤器，或错误放行 DIRECT | 校验扩展后的组依赖和可达到的静态出口；保留主动设为首选的 DIRECT，拒绝清理后意外提升的 DIRECT、环、缺失 provider 和歧义选项。规则模式允许扩展补足最终规则，纯节点源缺少兜底时运行时追加 `MATCH,REJECT`。 | `profiles.TestEffectiveCleanupRoutes`、`TestRemoteOptionBoundaries`、`TestRemoteEffectiveCatchAll`、`TestRemoteListenerOwnership`、`TestFeedAuxiliaryTargets`。远程辅助 URL 和路径为静态检查，不代表能证明上游下载过程中的解析结果或重定向安全。动态 provider 不作为静态出口证明。 |
| 同内容刷新或改名丢失撤销点；迟到回执、非当前订阅或中途退出导致提前同步 | 只允许正确代次的确认解除隔离；未选用的新订阅及改过正文的订阅，须成功选用后才同步新内容。旧索引带恢复记录时，先还原正文、上一版和新建文件，再打开；缺少恢复材料时停止，不发布半套数据。 | `profiles.TestStoreRefreshPreservesConfirmedFallback`、`TestStoreConfirmationWriteFailure`、`TestStoreInactiveSubscriptionRequiresOwnConfirmation`、`TestProfileJournalCrashBoundaries`、`TestProfileJournalInterruptedRecovery`，`app.TestSyncQuarantinesRefreshAcrossRestart`。在各次文件替换边界重开目录，未模拟物理断电。 |
| 旧客户端误删未知同步条目，或禁用统计导致其他类别删除记录无法清理 | 未识别路径和未来类型不参与本版推拉、删除和排序；仅版本时间不同的全局模板不制造首次冲突。按类别分别确认删除，保留旧客户端水位，仍需所有在册设备确认且满 180 天。 | `app.TestUnknownSyncEntriesSurviveRestartAndKnownEdits`、`TestSubscriptionDeleteVersusRefresh`、`TestBootstrapOnlyIgnoresGlobalTimestamp`、`cloudsync.TestDeleteCollectionIsolatedByCategory`、`TestCategoryAckLegacyFallback`。测试服务器，不是真实云盘。 |
| EasyTier 系统模式冷启动误答 NXDOMAIN，路由只排队未提交 | 首次提交前做有界观测。无可用记录时对私有域返回临时失败，不回退公共 DNS；已有可信表时未知名仍可返回 NXDOMAIN。与最后一次提交比较，失败退避 5–60 秒；名称更新不能覆盖后来的完整提交。 | `app.TestEasyTierSystemColdApply`、`TestEasyTierReconcileRetriesUntilCommitted`、`TestEasyTierNamePushDoesNotLockOrOverwriteCommit`、`TestEasyTierLateApplyReceipt`、`corehost.TestEasyTierInMemoryDNS`。使用模拟 CLI 状态和实际 mihomo 内存解析器。没有 CLI 或可信记录时并不能凭空解析对端。 |
| 连接排队、断开、PID 复用或端点错配 | 连接时绑定启动方身份，断开单条 RPC 不释放仍存活的 GUI。只回收有自有进程句柄的 sidecar，不能向身份不符的服务发送停止请求。 | `service.TestLaunchOwnerPipe` 使用真实 Windows 管道和子进程；`TestStartNeverReopensQueuedPeerPID`、`TestPeerMonitorLifetime`、`coremgr.TestWrongEndpointCleansOwnedSidecar`、`TestWrongEndpointRevokesServiceWithoutStop`。Linux / macOS 特有分支本次仅静态检查。 |

## 运行结果和复测入口

- Windows、Go 1.27.3、mihomo v1.19.36。全仓不带标签和带 `with_gvisor` 各通过 722 个顶层测试，含子测试各 1202 个通过事件；各跳过 `TestOnboardingShots`、`TestLandingFilm` 两个素材生成测试。另有 61 个专项顶层测试随机顺序重复 10 轮，1770 个通过事件。计数不是独立缺陷数。
- 首轮全仓中 `TestLeaseUnconfirmedServiceDoesNotBlockOthers/renamed_during_write` 间歇失败：两个模拟服务共用一个恢复状态，LAN 的写入改变了另一个服务的二次读值。按服务隔离并用原子状态传递后，原断言不变，单项 100 轮和后续全仓通过。
- `go vet -mod=readonly -tags=with_gvisor ./...` 在 `windows/amd64`、`darwin/arm64`、`linux/amd64` 通过。Windows 上未运行 `-race`；交叉检查不代表系统 API 已实测。

```powershell
go test -mod=readonly -count=1 ./...
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=1 ./...
$focus = '^Test(WindowsProxyChangeNotification|Guard.*|ProxyGuard.*|LeaseGuardRepairRestorationPoint|LeaseCrashDuringGuardRepair|LeaseUnconfirmedServiceDoesNotBlockOthers|LeaseRepairDomains.*|ExclusiveHandoff.*|TakeoverRevisionsAtStoreCommit|MixedRepairKeepsIndependentTunnel|WakeTunResolvers|TunSnapshotLeavesMixedAlone|DNSOwnsBothTransportsAndRepairsSameAddress|DNSRepairWithoutApply|ControllerRebindAfterServeExit|BoundFullApplyRecovery|StaleApplyTimerDoesNotBlockRoutes|EffectiveCleanupRoutes|FeedAuxiliaryTargets|RemoteListenerOwnership|RemoteEffectiveCatchAll|RemoteOptionBoundaries|RejectOnlySubmittedSubscription|Store.*|ProfileJournal.*|EasyTierSystemColdApply|EasyTierExpiredSystemCacheStaysAuthoritative|EasyTierNamePushDoesNotLockOrOverwriteCommit|EasyTierReconcileRetriesUntilCommitted|EasyTierInMemoryDNS|EasyTierLateApplyReceipt|SubscriptionDeleteVersusRefresh|UnknownSyncEntriesSurviveRestartAndKnownEdits|SyncPathOwnership|SyncQuarantinesRefreshAcrossRestart|DeleteCollection.*|CategoryAckLegacyFallback|WrongEndpoint.*|StartNeverReopensQueuedPeerPID|PeerMonitorLifetime|LaunchOwnerPipe|SystemObserverOnlyBridgesSameLiveNode)$'
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=10 -run $focus ./internal/app ./internal/sysproxy ./internal/profiles ./internal/corehost ./internal/coremgr ./internal/cloudsync ./internal/service ./internal/easynet
```

## 不能据此关闭的问题

1. Linux 上曾报告 TCP 正常而 UDP 超时。已改变精确绑定 UDP 的收发路径，通配地址保留多网卡所需的目的地址信息；本轮没有 Linux 实机复现和复测。优先在原机器上执行 `go test -tags=with_gvisor -count=20 -run '^TestDNS(OwnsBothTransportsAndRepairsSameAddress|RepairWithoutApply)$' ./internal/corehost`，另测通配、多网卡和 IPv6。
2. 真实 Windows 仅系统代理的反复睡眠/唤醒、另一代理持续争抢、退出后的原网络恢复，macOS 的服务改名和切网，Linux 旧内核无 pidfd 回退，都需隔离环境实测。未改用户当前的代理、服务或网卡。
3. 文件恢复只覆盖单次 profiles 索引事务，不等于跨设置、密钥和 WebDAV 的全局事务。同步写前有复查，但复查与各存储落盘之间仍有并发窗口。未确认的新 UID 会暂缓排序同步。真实 WebDAV 的锁恢复、密钥轮换中断、混版本离线设备长期回归仍需单独验证。
4. 此次未验收安装器、全自动升级、正式签名与公证。Windows ZIP 未签 Authenticode，macOS 为 ad-hoc；没有生成可供自动更新的签名包。

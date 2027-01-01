# 1.2.5-test.14 · 同步中断、订阅与统计回归

基线：`afa1e7492a4acff651842960eb6ebea0bb706966`（test.13，含 Neon #1–#5）。本轮只改桌面客户端，特权服务仍为 Revision 13，不要求从 test.13 更新服务。未改变系统代理守卫策略。

## 复现和修复

1. **同步设置已落盘但重载延后（H-01）**。在两个内存 DAV 客户端之间同时传递 DNS、订阅新增、当前订阅删除和排序。模拟内核分别处于定时重试和暂停状态，修改前两种情况都在保存设置后返回 `configuration not applied: automatic retries are delayed or paused`。现在只在同步来源、结构性变更、返回值为 `errApplyDeferred` 本身时继续执行。真实写入或应用错误仍然返回。`TestSyncDeferredApplyFinishesBatch` 检查当前订阅兜底、三个基线、重试计数与暂停状态，随后再同步不产生回推或冲突。**数据同步完成不等于运行中的内核已切换配置**。
2. **重复订阅断点恢复（M-01）**。原先本机独有的落选 UID 也会被写成远端删除标记。清单提交后模拟本机磁盘写入失败，重试时本机可能与自己的删除标记冲突。现在只在远端已有活动条目时写删除标记，并在其中携带可选的去重回执（本机原文哈希、保留路径和保留文档哈希，不携带 URL 或正文）。相同写入设备、两份内容均匹配、再次执行去重仍选出相同结果才恢复清理；不能只按设备 ID 判断。未发布的落选项仅本机处理。`TestDedupAfterInterruptedApply` 覆盖本机独有、已发布、回到进程退出前的旧状态、失败后本机又编辑、保留项被移除。后两种保留冲突。`TestResolvedDuplicateConvergesInSameRound` 覆盖 KeepLocal、KeepRemote；KeepBoth 仍保护冲突副本。304 空闲响应不启动维护性去重。应用层 URL 匹配与未确认编辑仍由 `TestSameURLWireWinner`、`TestProjectedConflictIdentity` 等覆盖。
3. **部分同步结果（M-02）**。首见对象缺失或无法解释时，其他路径已提交，原先历史只有错误。现在引擎在独立路径完成本机应用和基线推进后才标记 `Partial`，应用保存错误、退避、待同步状态及实际变更、设备、清单和冲突。状态保存成功后才走变更通知和新冲突提醒；同一对内容重试不因时间戳变化重复提醒。扩展 `TestUnreadableFirstProfileDoesNotBlockKnownChanges` 检查两类故障、冲突、重试和对象修复；未验证真实 Tailnet 对端接收或系统弹窗。
4. **统计快照和设备列表（L-01）**。修改前导入未删除当日快照，旧代次还能发布。现在导入同时作废磁盘快照、构建代次和外发缓存，落盘成功后按类别通知同步。统计页挂载、重新显示、同步完成或本机设备身份切换后刷新，过期响应不可回填，移除设备后清理失效选择。见 `TestDailyImportInvalidatesSnapshot`、`TestStatsImportRefreshesOutgoingSnapshot`、`TestStatsDeviceRefreshAfterSync` 和 `TestStatsPollingPausesWhileHiddenAndResumesOnShow`。使用无界面测试器，不是实窗验收。
5. **动态策略组（L-02）**。多来源、多过滤器且运行时成员不确定时，不再因为未经清理的子组直接否决父组。此类子组不能作为安全出口的证明；被清理的动态组、无可靠默认出口或要求所有出口安全的组仍严格检查。见 `TestUnchangedDynamicSiblingAfterCleanup`。
6. **手动与定时刷新相撞**。原先后到请求直接返回 `the profile is updating already`。现在同一 UID、未失效、相同有效代理路径的请求共享结果，手动调用仍执行自己的重试逻辑。等待者取消不会取消发起者，代理约束不同不会共用结果。`TestProfileRetryIntentDuringUpdate` 用本机 HTTP 阻塞首个请求，检查只下载一次以及手动意图。请求本身失败或被发起者取消时不报告成功。

## 统计边界

- 远端统计单个信封最多 32 MiB，本机完整 JSON 导入最多 128 MiB。读文件前检查大小，读取时再限流。`TestRemoteUsageRejectOversizeBeforeRead` 修改前两次扫描读两次，修改后读取回调为零次。损坏或过大的镜像不能被同步误认为本机删除。
- 统计 JSON 在分配天表、明细行前流式检查形状和数量，最多 3660 天、每天每维 400 个名字加汇总项、每天 8000 个明细组合加按小时汇总的余量。导入前也核对与现有键的并集，超过限制拒绝合并，而非静默丢弃。超大历史可按日期范围导出。缓存保留 32 台、32 MiB 输入上限，另计天表、维度和未来解码的行，合计估算权重不超过 96 MiB。**权重不是进程堆或多设备查询峰值上限**。
- 排除规则适用于新关闭的连接，不追溯删除既有历史。CSV 文本字段对公式前缀作转义。无法解析的本地历史移到同目录 `.corrupt-时间戳` 文件；读取失败不是损坏证据，不自动改名覆盖，保护该文件而不阻止其他统计文件落盘。这些恢复文件可能含历史隐私数据，应由设备所有者妥善处理。见 `TestStatistics*`。

## 验证结果

Windows x64，Go 1.27.3。普通与 `with_gvisor` 全仓各通过 788 个顶层用例（含子测试 1401 个通过事件），失败 0；各跳过 `TestLandingFilm` 和 `TestOnboardingShots` 两项素材生成测试。80 个专项顶层用例随机排序重复 10 轮，1990 个通过事件，失败及跳过均为 0。Windows amd64、macOS arm64、Linux amd64 的 `go vet` 全部通过。

```powershell
go test -mod=readonly -json -shuffle=on -count=1 ./...
go test -mod=readonly -tags=with_gvisor -json -shuffle=on -count=1 ./...
$focus='^Test(SyncDeferredApplyFinishesBatch|DedupAfterInterruptedApply|ResolvedDuplicateConvergesInSameRound|UnchangedDynamicSiblingAfterCleanup|Statistics.*|Stats.*|ProfileRetryIntent.*|ProfilesUpdateAll.*|UpdateAllDoesNotReportCancelledSuccess|UpdateBatch.*|RunSchedulerStalledEndpointDoesNotBlockOthers|SchedulerWaitsOnlyForForcedProxy|ProfileJournalPublicationLock|RemoteUsage.*|OwnUsageSnapshotWire|DecodeFlows.*|ParseCompact.*|LazySourceConcurrentQueriesRace|QueryWithDoesNotStallConcurrentObserve|ExportCompactAndClearConcurrently|Daily.*|SameURLWireWinner|ProjectedConflictIdentity|InactiveRefreshSyncIsolation|SubscriptionDeleteVersusRefresh|UnreadableFirstProfileDoesNotBlockKnownChanges|UnknownSyncEntriesSurviveRestartAndKnownEdits|DuplicateHashesTransferOnce|BuildManifestDirRecoveryNoStorm|RateLimitAbortsQueuedTransfers|PlanConflictOrderPreserved|RotateBackupPartialFailure|FailedDirectoryRecoverySharedByBatch|PrefetchFailurePreservesConflictChoice|KeepBothRetryDoesNotLoseOrMultiplyCopies|PullChecksSnapshotBeforeApply|GCRequiresKnownOldFile|GCRechecksManifestAndNames|GCDoesNotDeleteReusedObject|RotateInterrupted|BoundFullApplyRecovery|SecondaryBindOnlyProbesWhileOccupied|WakeQueuedDuringGuardWrite|Guard.*|ProxyGuard.*)$'
go test -mod=readonly -tags=with_gvisor -json -shuffle=on -count=10 -run $focus ./internal/app ./internal/usage ./internal/cloudsync ./internal/profiles ./internal/sysproxy
go test -mod=readonly -tags=with_gvisor -run '^$' -bench '^Benchmark(ParseCompactAndQuery|StatsMultiDevice)$' -benchmem -benchtime=250ms -count=1 ./internal/usage ./internal/app
# 在各自目标环境下，CGO_ENABLED=0
go vet -mod=readonly -tags=with_gvisor ./...
```

5 台设备 × 31 天 × 每天 400 行的本机基准，单轮观测：仅解析 26.75 ms；缓存预热后设备列表约 0.48 ms、默认查询 0.62 ms、按应用筛选 7 天约 1.79 ms。不同基准构造的数据不同，不作为改版前后加速比或峰值内存保证。

**边界**：未执行 `-race`，未在真实第三方 WebDAV 上长测，也未实测计算机休眠、系统代理争抢、macOS 切网或 Linux 多网卡 UDP。旧客户端可能忽略或丢弃可选回执，不能保证混用时具有同样的断点恢复能力。同步不是跨存储的原子事务，真实磁盘故障仍会中断并要求重试。自动来源标注及过期订阅目录实例的自恢复没有在此批重构。

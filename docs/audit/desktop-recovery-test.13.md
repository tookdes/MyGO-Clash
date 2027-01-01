# 1.2.5-test.13 · Neon 合并验证

合并基线：修复分支 `9d221bd`（test.12）与 `main` 的 `fded4ac`。采用双亲合并，保留上游 #1–#5 历史，未在 `main` 另行提交。仅桌面端合并，特权协议仍是 Revision 13。

## 冲突取舍与回归

- **#3 统计解码**：对当前紧凑格式使用单遍解码和文件内字符串复用；其他合法旧格式仍由兼容解析器处理。运行 `TestDecodeFlowsDifferential`、`TestDecodeFlowsLegacyDepth` 和 `TestDecodeFlowsAllocsRegression`。
- **#4 订阅刷新**：手动和定时更新共用 `UpdateBatch`，默认每批最多 4 项并发，回调串行。保留要求代理的订阅在 Mixed 尚未就绪时短延时重查、手动更新当前订阅可恢复暂停、后台事件不清空重载预算的行为。取消返回 `context.Canceled` 和未完成清单，未派发项不改持久化重试状态。覆盖 `TestProfilesUpdateAll*`、`TestUpdateBatch*`、`TestRunSchedulerStalledEndpointDoesNotBlockOthers`、`TestSchedulerWaitsOnlyForForcedProxy`、`TestProfileRetryIntent`。
- **#5 远端统计**：保留按设备过滤、延迟解码、最多 32 台设备及 32 MiB 输入字节的缓存预算。这个预算不等同于堆内存上限。Windows 上实测同一个普通文件的 `DirEntry.Info()` 与打开句柄的 `Stat()` 有时通过不了 `os.SameFile`，初次载入时只显示本机。改成对选中的文件名用 `Lstat` 获取身份，再核对实际打开的文件，未放宽链接、同大小和同时间戳替换的检查。`TestRemoteUsageCache*`、`TestStatsSourcesLoadsOnlyRequestedDevices`、`TestParseCompact*` 和 `TestLazySourceConcurrentQueriesRace` 均通过。
- **主线统计写入**：历史读取不占用实时统计锁；清空或清理历史后，旧代次快照不能发布。普通写入和每日快照都保留 Windows 原子替换重试。`TestDailyCannotPublishOldGenerationAfterClear`、`TestQueryWithDoesNotStallConcurrentObserve`、`TestStatsPollingPausesWhileHiddenAndResumesOnShow`、`TestStatsCoalescesTicksAndDiscardsStaleResponses` 覆盖后台和界面时序。
- **主线 WebDAV**：按哈希合并传输，先校验、再有界并发，按稳定顺序处理结果。保留 test.12 的同 URL 去重、未确认内容隔离、冲突决定与副本、写入前本机复查、复用对象的租约核实、服务端时间和强 ETag 检查。密钥轮换保留分阶段提交与备份条件写。清理时逐项复查引用，限制每轮最多 32 个对象。
- **并发故障**：`TestKeepBothRetryDoesNotLoseOrMultiplyCopies/object-put` 注入一笔 PUT 失败时，先前批次取消会打断其他正在上传的请求，重试可能读到不完整对象。合并初版重复 30 次失败 6 次。改为停止派发，已开始的写入仍受调用方上下文及 HTTP 超时约束，不因另一笔失败被截断；原用例连续 100 次通过。限流、未派发项、重复哈希及恢复选择分别由 `TestRateLimitAbortsQueuedTransfers`、`TestDuplicateHashesTransferOnce`、`TestPrefetchFailurePreservesConflictChoice` 等检查。

## 验证数据

Windows x64、Go 1.27.3。普通与 `with_gvisor` 全仓各通过 773 个顶层用例，含子测试各 1372 个通过事件，0 失败；各跳过 `TestLandingFilm` 和 `TestOnboardingShots` 两项素材生成测试。65 个专项顶层用例随机排序重复 10 次，含子测试 1700 个通过事件，0 失败、0 跳过。Windows amd64、macOS arm64、Linux amd64 的 `go vet -mod=readonly -tags=with_gvisor ./...` 均通过。

| 本机基准 | 对照 | 合并后 |
| --- | ---: | ---: |
| 同一批 8000 行统计明细，测试内旧解码器与新解码器 | 16.73 ms | 7.28 ms |
| 上述解码每次内存分配次数 | 153767 | 550 |
| 8 个本地模拟订阅，每个延时 150 ms，1 与 4 个并发任务 | 1220.71 ms | 312.67 ms |

取三次 `-benchmem -benchtime=300ms -count=3` 的中位数。解码对照使用包外临时 overlay，调用 `flows_decode_test.go` 的 `decodeFlowsLegacy` 与生产 `decodeFlows`，两者共享同一份 `encodeFlows(generateTestFlows(maxFlows))` 输入；订阅对照使用 `BenchmarkUpdateBatch`。以上不是公网延迟承诺。测试未运行 `-race`，未连接真实第三方网盘、修改系统代理或执行真实跨平台休眠测试。

```powershell
go test -mod=readonly -shuffle=on -count=1 ./...
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=1 ./...
$focus = '^Test(ProfilesUpdateAll.*|ProfileRetryIntent|UpdateAllDoesNotReportCancelledSuccess|UpdateBatch.*|RunSchedulerStalledEndpointDoesNotBlockOthers|SchedulerWaitsOnlyForForcedProxy|ProfileJournalPublicationLock|RemoteUsage.*|StatsSources.*|StatsPolling.*|StatsCoalesces.*|OwnUsageSnapshotWire|DecodeFlows.*|ParseCompact.*|LazySourceConcurrentQueriesRace|QueryWithDoesNotStallConcurrentObserve|ExportCompactAndClearConcurrently|Daily.*|SameURLWireWinner|ProjectedConflictIdentity|InactiveRefreshSyncIsolation|SubscriptionDeleteVersusRefresh|UnreadableFirstProfileDoesNotBlockKnownChanges|UnknownSyncEntriesSurviveRestartAndKnownEdits|DuplicateHashesTransferOnce|BuildManifestDirRecoveryNoStorm|RateLimitAbortsQueuedTransfers|PlanConflictOrderPreserved|RotateBackupPartialFailure|FailedDirectoryRecoverySharedByBatch|PrefetchFailurePreservesConflictChoice|KeepBothRetryDoesNotLoseOrMultiplyCopies|PullChecksSnapshotBeforeApply|GCRequiresKnownOldFile|GCRechecksManifestAndNames|GCDoesNotDeleteReusedObject|RotateInterrupted|BoundFullApplyRecovery|SecondaryBindOnlyProbesWhileOccupied|WakeQueuedDuringGuardWrite|Guard.*|ProxyGuard.*)$'
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=10 -run $focus ./internal/app ./internal/usage ./internal/cloudsync ./internal/profiles ./internal/sysproxy
```

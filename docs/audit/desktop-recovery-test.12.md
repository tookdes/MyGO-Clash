# 1.2.5-test.12 桌面回归记录

基线：`b1c25a33d51286d3e6d2464116634714ad08903a`（test.11）。仅记录本轮实际修改与验证范围。未合并 `main` 的性能改动。

## 问题、处理与复测入口

| 场景 | 预期及回归用例 |
| --- | --- |
| 两台设备各自添加同一 URL，刷新只改变了一台设备的本机时间，随后两条都被删掉 | `app.TestSameURLWireWinner`：比较本次将共同存在的同步文档，而不是本地下载时间；用同一份清单提交保留项和重复项的删除记录。覆盖只变时间、备用订阅待确认刷新、已同步和新建的私有编辑、时间戳相同。交替同步并重新载入同步状态，核对两台设备、当前 UID 和云端条目。未确认手工编辑与另一 UID 冲突时暂缓接收，不把未物化的对端项认作本地删除。 |
| 备用订阅刷新导致冲突重复出现，选择一次不生效 | `TestProjectedConflictIdentity`：后台刷新隔离期间仍使用已确认正文计算冲突身份，重开同步器后原冲突不变、不重复下载，单次选择远端生效。`TestUnreadableFirstProfileDoesNotBlockKnownChanges`：第一次遇到缺失或非 JSON 的对象时保留该路径及排序，不推进其基线；独立变更可提交，返回未完成错误。对象恢复后同一哈希仍能复查。不将已拥有路径的损坏、取消或服务端限流视作可跳过成功。 |
| 重载暂停后手动更新被拦截，自动调用却可重开预算 | `TestProfileRetryIntent`、`TestProfilesPausedRetryButton`：首页已有重试入口，订阅页新增按钮；手动更新当前订阅（包括全部更新时的当前项）、首次创建和导入可重试。健康且内容未变时无需重载。Wi-Fi、同步、服务自动操作、自动化调用不能重置同一内核的预算。直接调用被延后时返回错误，队列合并不冒充已提交。`TestUpdateAllDoesNotReportCancelledSuccess` 检查取消与未完成列表。 |
| 最后一次绑定冲突后端口已在首次核对前释放；TUN 意图变化使回调失效 | `TestSecondaryBindOnlyProbesWhileOccupied`、`TestBoundFullApplyRecovery`、`TestLostApplyReceipt`：第 5 次冲突或第 8 次失败触发暂停；有明确绑定拒绝时可把本次占用作为首次证据。15 分钟轻量检查可触发一次沿用原计数的尝试，不因端口一直空闲无限重放。TUN 代次变化时换掉旧回调，不丢失同一内核的已用预算与暂停检查；迟到回执仍只能核对，不能触发新提交。测试直接驱动回调，不是长时间实机等待。系统代理守卫仍独立持续工作。 |
| 失效成员清理后只剩 inline provider，扩展分组被误拒 | `profiles.TestInlineProviderAfterCleanup` 对照 mihomo 实际解析结果，覆盖内联成员、正负筛选、类型排除、多过滤器顺序、前缀、空组与直连。推导不改写订阅。动态提供者及无法证明安全的变换不能单独作为有效出口证据。 |
| 并发打开订阅目录误清除另一进程的撤销副本 | `TestProfileJournalPublicationLock` 使用真实子进程争锁，覆盖写入撤销文件、尚未发布标记的窗口。锁保护打开、恢复、写入与旧文件清理；索引被其他写者替换时阻止旧实例覆盖，运行配置、同步与备份拒绝混代快照。`TestFailedWritesLeaveStoreUnchanged` 在索引不可读时检查不能导出，逐次恢复原索引后仍比对全部正文及元数据。锁竞争或实例过期会报错，不自动合并多实例编辑。 |
| DNS 重绑退避期间不再采样；修复时错误借用全局解析器 | `corehost.TestDNSRepairWithoutApply`、`TestDNSRepairDoesNotBorrowGlobalResolver`：退避只限制重绑，继续采样 TCP 与 UDP；两端点均缺失不算健康，不清空退避。没有本次提交的解析器时不借用全局对象，须重新成功下发配置。已安装特权服务需手动更新至 Revision 13；仅系统代理无需安装服务。 |

## 验收

- Windows x64、Go 1.27.3。普通与 `with_gvisor` 两套全仓测试各通过 **740 个顶层测试**，含子测试各 1277 个通过事件、0 失败；各跳过 `TestLandingFilm`、`TestOnboardingShots` 两个素材生成用例。62 个专项顶层用例随机顺序重复 10 次，含子测试 1840 个通过事件，0 失败、0 跳过。未运行 `-race`。
- `go vet -mod=readonly -tags=with_gvisor ./...` 在 `windows/amd64`、`darwin/arm64`、`linux/amd64` 均通过。明暗主题使用同一无窗口渲染用例，旧版订阅页以 Go overlay 对照，检查新按钮在可见范围内。
- 生产构建 `bun run build -platform windows/amd64,darwin/arm64 -skip-installer -skip-dmg`，单独指定输出目录。构建前后 1574 个仓库及地理库输入文件哈希一致；构建后仅调整故障注入测试以核对不可读索引及恢复后的完整快照，未改产品源码。两包已核对版本、架构、资源、ZIP CRC、逐文件一致性、复制后的大小与 SHA-256。Windows 未签 Authenticode；macOS 可执行权限和 ad-hoc 签名的 32073 个代码页已核对，未公证。不是签名更新、安装器或 GitHub Release。

```powershell
go test -mod=readonly -shuffle=on -count=1 ./...
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=1 ./...
$focus = '^Test(SameURLWireWinner|ProjectedConflictIdentity|InactiveRefreshSyncIsolation|SubscriptionDeleteVersusRefresh|RestoreSameURLReplacement|UnreadableFirstProfileDoesNotBlockKnownChanges|UnknownSyncEntriesSurviveRestartAndKnownEdits|SyncPathOwnership|SyncQuarantinesRefreshAcrossRestart|RefreshOnlySyncDoesNotUpload|PullChecksSnapshotBeforeApply|CategoryAckLegacyFallback|ProfileRetryIntent|ProfilesPausedRetryButton|UpdateAllDoesNotReportCancelledSuccess|BoundFullApplyRecovery|ApplyCircuitAndBusyProbe|SecondaryBindOnlyProbesWhileOccupied|StaleApplyTimerDoesNotBlockRoutes|LostApplyReceipt|ApplyRetryOnlyForTransientCurrentRequest|ExclusiveHandoff.*|TakeoverRevisionsAtStoreCommit|MixedRepairKeepsIndependentTunnel|WakeTimerIdentityAndShutdown|Guard.*|WakeQueuedDuringGuardWrite|ProxyGuard.*|InlineProviderAfterCleanup|AutoChildAfterExtensionCleanup|EffectiveCleanupRoutes|FeedModesAfterRestart|ProfileJournal.*|Store.*|DeleteIndexFailure|FailedWritesLeaveStoreUnchanged|DNSRepair.*|DNSOwnsBothTransportsAndRepairsSameAddress|DNSProbeUsesConfiguredFamily|DNSWildcardRoundTrip|ControllerRebindAfterServeExit|TunSnapshotLeavesMixedAlone)$'
go test -mod=readonly -tags=with_gvisor -shuffle=on -count=10 -run $focus ./internal/app ./internal/profiles ./internal/sysproxy ./internal/corehost ./internal/cloudsync
```

## 尚未验证

- 模拟双端与测试 WebDAV 不能代替真实服务商弱 ETag、离线重连、并发写及新旧客户端长期混用。旧客户端仍可能采用旧去重规则。建议所有设备先备份再一并升级。
- 订阅目录锁不等于整个应用单实例锁，未处理跨设置、密钥、文件系统和远端的分布式事务，也未模拟物理断电或验证目录持久化顺序。
- 未操作用户的系统代理或真实 TUN。Windows 实际睡眠与持续争抢、macOS 切网、Linux 多网卡 UDP、特权服务安装升级仍需实机验证。未将 Linux 沙箱的 `EPERM` 归因于本次 DNS 修改。

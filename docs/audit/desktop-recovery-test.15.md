# 1.2.5-test.15 · 统计同步保护与订阅刷新接手

基线：`c988b27eb75d3b5f9657a26de41a63e67e763842`（test.14）。特权服务仍为 Revision 13。本轮没有改动 TUN、mixed、系统代理守卫或服务端身份校验。

## 复现与回归

1. **本机统计读失败（Carbon M-01）**。`TestStatsUnreadableHistoryCannotReplaceVault` 先让两个模拟客户端同步已有流量，再让一端的 `usage.json` 路径变成目录，以产生非“文件不存在”的读错误。test.14 上，日快照缺失或过期时各有两次 PUT，另一端的历史随之被改写；当日缓存命中时虽无上传，却仍将同步报告为成功。现在 `DailyCompact` 在读缓存前检查 `loadErr`，错误经外发快照返回到同步入口。不能只省略本机统计键，否则会把缺失解释为删除。
   - 三种缓存状态下，包含统计的同步都在生成计划前报错，零 PUT；日快照、持久化基线和对端镜像不变。只同步订阅仍可完成。恢复访问后重新打开应用可再同步。
   - 补测还复现了清空主文件失败后保护失效。现在成功替换主文件后才清空内存并解除保护。该测试针对主文件读写失败，不把正常首次启动、成功隔离损坏文件或用户明确清空视为同一种状态。
2. **共享下载发起者退出（Carbon L-01）**。`TestProfileRetryIntentAfterOwnerStops` 用本机 HTTP 服务拦住首个请求，再加入四个手动更新请求。修改前发起者取消或超时时，四个请求一起失败。现在仍有效的请求中只有一个接手，其余共享结果；总计两次请求，成功后仍保留手动重试意图。编辑使原请求失效或服务返回 503 时只发一次请求，不覆盖编辑、不触发手动应用。订阅自身超时和发起者的上下文失效分开处理。
3. **损坏的远端统计镜像**。`TestRemoteUsageCacheDamagedFileAndRepair` 覆盖无效 JSON 和无效统计内容。仅对文件身份稳定、完整读完但解析失败的结果短暂缓存，三次枚举由读三次降为一次。文件替换或元数据变化时重新读取，未变也在一分钟后复查；瞬时 I/O 失败不缓存。
4. **多次导入的日期并集**。`TestStatisticsImportDayUnion` 复现保留全部历史时，分次导入可累积到 3661 天。现在按保留期内已有日期与新增日期的并集检查，超出 3660 天时拒绝整批，不部分合并；达到上限仍可导入已有日期。此限制不截断日常记录产生的历史。

## 验证

Windows x64，Go 1.27.3。首轮 `with_gvisor` 在 `TestLocalPipeOwners/-service-core` 停滞，单独终止了该测试进程。测试改用真实的单实例 Windows 命名管道句柄，避免客户端被立即拒绝后并发等待 `Accept` 与关闭监听器。生产 `Dial`、安全描述符和所有者断言不变。该测试连续 200 轮通过。

- 普通与 `with_gvisor` 全仓各通过 792 个顶层用例（含子测试 1412 个通过事件），各跳过两项素材生成测试 `TestLandingFilm` 和 `TestOnboardingShots`。
- 沿用 [test.14 的专项命令](desktop-recovery-test.14.md#验证结果)，覆盖本轮四个新增用例。84 个顶层用例各跑 10 轮，含子测试 2100 个通过事件，零失败及跳过。
- `CGO_ENABLED=0`，Windows amd64、Darwin arm64、Linux amd64 的 `go vet -mod=readonly -tags=with_gvisor ./...` 均通过。

```powershell
go test -mod=readonly -tags=with_gvisor -count=200 -timeout=30s -run '^TestLocalPipeOwners$' ./internal/coreapi
go test -mod=readonly -tags=with_gvisor -json -shuffle=on -count=1 -timeout=4m ./...
go test -mod=readonly -json -shuffle=on -count=1 -timeout=4m ./...
```

**验证边界**：未执行 `-race`，模拟 WebDAV 不等于第三方网盘长期测试。未实机验证 Windows 休眠唤醒和代理争抢、macOS 切网、Linux 多网卡 UDP，亦未验证混用旧版客户端时的恢复行为。

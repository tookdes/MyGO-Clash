# 1.2.5-test.16 · 统计明细完整性与缓存隔离

基线：`464db46d8e75032cf9f23b1d5d29dbb977a8bd91`（test.15）。特权服务仍为 Revision 13。仅改动统计生产代码；订阅刷新只补测试，未改 TUN、mixed、系统代理守卫或 WebDAV 协议。

## 复现与修复

1. **损坏或无法读取的统计文件**。两个模拟 WebDAV 客户端先同步包含明细的历史，再置入过期日快照并注入故障。test.15 在主文件损坏、部分日期损坏、磁盘明细读取失败或 JSON 损坏、采样时加载明细失败或 JSON 损坏、仅部分明细行有效这七种情形下，均产生两次 PUT，对端镜像随之被修改。原来的 `loadErr` 只能防止主文件读失败，不能识别成功隔离损坏文件后形成的不完整数据。
2. **保留原始文件并持久化保护状态**。准备在损坏文件上继续记账时，先原样备份至同目录 `.corrupt-时间戳` 文件，再原子替换为带本机 `incomplete` 标记的可写副本。备份或替换失败仍禁止覆盖。重启后不会把恢复出的部分历史当作完整历史。普通查询保留兼容解码，构建外发快照则严格处理坏行、不可读或已标记的明细；未加载的明细仍在锁外读取。临时读取失败不是损坏证据，不会据此改写原件。已发现的故障也不能被当天的内存或磁盘快照掩盖。
3. **明细文件消失**。追加测试发现，仅检查非“文件不存在”的 I/O 错误仍可能上传缺失明细的历史。新版把本机采样或导入时已知有明细的日期记录在本地 `flowDays` 字段中。按需读取及采样加载时，已知明细文件缺失都会阻止生成残缺快照。正常旧版或只导入汇总的日期无需明细，超出近 31 天窗口的明细不会阻止同步。旧版没有标记且文件已消失时，无法仅凭汇总推断此前是否有明细。两个新增本地字段均不写入同步信封。
4. **损坏设备缓存隔离**。修改前大量错误镜像会挤出健康设备的缓存。现在正常设备与解析失败记录分别最多 32 项，各自按最近使用情况淘汰，后者只保存文件身份和过期信息。保留一分钟到期复查、原子替换即时失效、瞬时读错误不缓存的原有规则。
5. **订阅接手补测**。本机 HTTP 服务连续阻塞前三个请求。每次确认下一个请求已在等待后取消当前发起者，第四个调用完成下载和落盘。再独立刷新一次，确认未残留旧请求。未发现需要修改订阅生产代码的回归。

## 回归与使用边界

- `TestStatsIncompleteHistoryCannotReplaceVault`：上述九个子场景均在同步计划前报错，零 PUT，日快照、持久化基线和对端镜像不变。落盘并重新打开后再次核对，恢复完整文件后可重新同步。
- `TestStatsCachedEnvelopeChecksNewlyDiscoveredDamage`、`TestDailyDamageSurvivesFlushAndClearResetsProtection`、`TestDailyDetailWindowAndRecovery`：覆盖两级缓存、保留原件、恢复后本地记账、明确清空、明细窗口边界、旧版九列明细和按需读取失败后修复重试。
- `TestRemoteUsageCacheBadDevicesDoNotDisplaceGoodOnes`、`TestProfileRetryIntentChainedHandoffs`：覆盖两类缓存容量及连续三次交接。

## 验证结果

Windows x64、Go 1.27.3。普通及 `with_gvisor` 两套全仓测试各通过 798 个顶层用例（含子测试 1427 个通过事件），各跳过 `TestLandingFilm` 与 `TestOnboardingShots` 两项素材生成测试。沿用 [test.14 专项命令](desktop-recovery-test.14.md#验证结果)，90 个顶层用例随机排序各执行 10 次，2250 个通过事件，零失败、零跳过。`CGO_ENABLED=0` 下 Windows amd64、Darwin arm64、Linux amd64 三平台 `go vet -mod=readonly -tags=with_gvisor ./...` 通过。

```powershell
go test -mod=readonly -json -shuffle=on -count=1 -timeout=4m ./...
go test -mod=readonly -tags=with_gvisor -json -shuffle=on -count=1 -timeout=4m ./...
```

本轮未运行 `-race`，未做第三方 WebDAV 实机长测、混用旧客户端或物理断电测试。Windows 上的读错误使用目录占位模拟，不是杀毒软件实机锁定。

**恢复操作**：只在构建快照时按需读取的明细，恢复可读后可直接重试。主文件或已载入内存的数据不完整时，请先备份本地统计，退出应用，恢复完整的 `usage.json` 或 `usage/flows/YYYY-MM-DD.json`，再启动。不要把损坏备份直接当作完整数据，也不建议通过清空历史来消除提示。暂时关闭统计同步可单独同步其他类别。`.corrupt-*` 可能含敏感历史，请妥善保管。旧客户端不认识完整性标记，建议涉及统计同步的设备一起升级。

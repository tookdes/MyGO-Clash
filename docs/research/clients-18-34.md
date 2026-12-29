# 客户端源码比选：18–34 与展示站三项

基线为 [tookdes/MyGO-Clash `3ed8e94`](https://github.com/tookdes/MyGO-Clash/tree/3ed8e94d872becc46f3e23418869efaa9ee7f5a7)。逐库读取 GitHub codeload 的默认分支 ZIP；链接中的 40 位提交号取自 ZIP 注释，指向实际审阅的行，**不是稳定版标签**。20 份公开仓库中，18 份读到客户端或采集器实现，2 份只能核对工作流。许可证按根目录许可文本标注，未判定 GPL 的 later 选项，未核实不代表可复用。以下是函数级静态抽样，不是全仓保证或运行实测；不移植第三方源码。

## 最值得先验证的差异

1. **统计可能重复记账。** `internal/usage/usage.go:207–279` 每帧分别取总量增量与具名连接增量的较大值。假设已建零基线、无排除项，连续两帧的累计值（总量，连接 A）为 `(0,100)`、`(100,100)`，本地会累加 `100+100`。这是可构造的输入，不是已证明内核会如此采样。先用合成快照测两个先后顺序，再考虑展示站 Clash Traffic 的跨帧差额和 YumeBox 的未归因桶，不把推测值算到具体应用。
2. **隐藏 UI 不等于停止记账。** `internal/app/core.go:532–585` 速度计算和 `usage.Observe` 共用快照。结合 #22、#28，只让 UI 明细加工按需启停。验收：切页不重复订阅、隐藏期间总量不断、重新显示首帧不出现假峰值；比对每帧分配，不能仅凭取消前端监听声称内核省内存。
3. **先保护旧文件，再讨论恢复体验。** `internal/app/syncer.go:1362–1411` 恢复前已备份，但导出到用户选择的文件仍直接 `os.WriteFile`。优先按 #30 在同目录暂存，注入写入、同步和替换失败，断言原备份字节不变。恢复取消、损坏及预备份失败时不写现有配置。
4. **退出超时不能当成已退出。** `internal/coremgr/sidecar.go:103–115` 超时后忽略 Kill 错误并继续等 `done`，#27 则到期直接完成。用假进程模拟拒绝退出，既限制等待，也要报告未确认、阻止重复拉起；服务托管与普通子进程分开处理。

## 原始列表

### 18 · prime-zt/pure-clash · GPLv3

[Windows KernelProcessGuard](https://github.com/prime-zt/pure-clash/blob/09e04bd063cb2306a74452551ab41dfef86cda16/src/platform/windows/process_guard.rs#L15-L50) 将普通子进程加入 Job；对提权句柄的权限拒绝返回成功，约定由助手监护。该分支本身并不确认助手就绪。基线 `internal/easynet/external_windows.go:23–54` 挂接失败会杀掉新进程；`internal/coremgr/sidecar.go:103–115` 以关闭输入触发清理。保留主动清理，只有确认另一监护者已接手才允许降级，不把拒绝访问等同于已受保护。

### 19 · air-mihomo/air · MIT

[连接命令与刷新](https://github.com/air-mihomo/air/blob/ffe4383eade8c307d83daa28803c7350d4e099ff/crates/air-app/src/router/connections.rs#L11-L59) 关闭单条或全部后重新获取快照并发事件，API 不可用则直接返回成功。相较 `internal/app/core.go:532–559` 的周期采样，可把操作后刷新合并到同一个轮询器，防止旧响应倒灌；区分“没有执行”“已关闭但刷新失败”，不因刷新失败重发关闭全部。

### 20 · Fu021/Clash-of-Rust · GPLv3

[专项检测的流式反序列化](https://github.com/Fu021/Clash-of-Rust/blob/a6f63a66f8d9d0b9df89cd4f38f8f5c036c0a155/crates/client-core/src/detection/claude/guard.rs#L396-L421) 逐条处理，只保留相关且符合链路条件的记录，限制为 128 条，并限 ID、主机和链长度。限制的是保留结果，不是扫描成本。对比 `internal/usage/usage.go:207–230` 的全量映射，适合少量诊断样本，不可用于截断流量账本或完整连接列表。

### 21 · JYChen-8866/ClashR · 许可证未核实

[Windows disable / is_enabled](https://github.com/JYChen-8866/ClashR/blob/7b456be5dc64d2868951e4cbbea92460c7f03490/src/core/sysproxy.rs#L251-L281) 按分号拆协议项并精确匹配 HTTP，但读失败可变成关闭，禁用函数本身直接写 `ProxyEnable=0`。基线 `internal/sysproxy/sysproxy_windows.go:104–149` 还处理 PAC、绕过和 WinINet 标志。精确端点只适合判断可用性；恢复前要比对完整写入快照，读失败保留未知态，不能凭一个协议项决定所有权。

### 22 · wyq09/kunpeng-clash · 许可证未核实

[retainUpstream / releaseUpstreamIfIdle](https://github.com/wyq09/kunpeng-clash/blob/fea52841c4dc3eab94ae9d204a035fb2e2076cba/src/connectionsStream.ts#L813-L836) 共享一个监听，最后订阅者离开 15 秒后复查、退订并清空速度基线，期间重新订阅会撤销定时器。相对 `internal/app/core.go:532–585`，可用于页面短暂切换；不能据前端退订推断后端采集已停，记账者单独计数。

### 23 · GUI-for-Cores/GUI.for.Clash · GPLv3

[parseRule](https://github.com/GUI-for-Cores/GUI.for.Clash/blob/5d19512631c8e4c0773d9d73b5f8b30b6a2b3aee/frontend/src/utils/restorer.ts#L16-L44) 对逻辑和正则类从尾部取策略，重新拼接含逗号的载荷，另处理 MATCH、no-resolve。基线 `internal/app/ui_profiles.go:1588–1606` 是正向组装。可借参数分类设计保存再载入测试，例如正则 `{1,3}`；不要照搬对每段 trim，避免改变有意义的空格，未知规则保留原文。

### 24 · snakem982/Pandora-Box · GPLv3

[Connection.vue](https://github.com/snakem982/Pandora-Box/blob/d10f523920d6807ca878f673cc8d3e23162ad941/src/views/Connection.vue#L62-L81) 页面挂载连接 WebSocket，路由离开、卸载都关闭；消息仍整帧 JSON 解析。基线 `internal/app/core.go:573–585` 还有消费同一数据的后台统计，不能在页面销毁时直接关闭共享源；仅释放页面句柄，测试离开后再销毁可重复调用。

### 25 · legiz-ru/Prizrak-Box · 许可证未核实，非客户端源码

[发布流程说明](https://github.com/legiz-ru/Prizrak-Box/blob/460ff45ca1479b904c8bab602ec461a234241c61/.github/workflows/release.yml#L1-L12) 明示桌面、Android 和共用模块来自私库；[resolve 步骤](https://github.com/legiz-ru/Prizrak-Box/blob/460ff45ca1479b904c8bab602ec461a234241c61/.github/workflows/release.yml#L102-L119) 在矩阵前解析并记录两端提交号。基线 `.github/workflows/release.yml:39–66` 同一仓库多作业 checkout，不需要复制私库流程；可把版本、实际构建 SHA 与发布标签一致性列为门禁。不能评价代理或恢复实现。

### 26 · KaringX/clashmi · GPLv3

[validZip](https://github.com/KaringX/clashmi/blob/c1318619b15fac579e75cacb8bc3b6cfc424d1bb/lib/app/utils/backup_and_sync_utils.dart#L59-L78) 排除读取失败、空包和没有任何预期文件名的包；有交集就通过该步，不代表内容完整。基线 `internal/app/syncer.go:1362–1371` 先加载、预备份、再恢复。保留顺序，增加“仅有一项合法、其余损坏”样例，不能用名字兼容检测代替整包内容验证。

### 27 · coolcoala/koala-clash · GPLv3

[stopChildProcess](https://github.com/coolcoala/koala-clash/blob/9f6453bdb66f6f1f122c07683fc348dc00caff39/src/main/core/childLifecycle.ts#L10-L56) 按进程复用停止承诺，先登记主动停机再发信号，3 秒和 6 秒升级；最后发强杀后立即完成，未必已退出。相对 `internal/coremgr/sidecar.go:103–115`，借鉴去重和截止时间，不照抄 Unix 信号序列或最终成功语义。

### 28 · ckeiituk/outclash · GPLv3

[useConnectionsStream](https://github.com/ckeiituk/outclash/blob/b5faaa3333cf11e8470c6e00ad2c95a812a1a809/src/renderer/src/store/connections-store.ts#L114-L136) 页面挂载且可见才请求数据，恢复前重置速度映射；IPC 错误被吞，关闭历史仅在观看时增长。基线 `internal/app/core.go:532–585` 需要持续统计，借鉴显示层重置，不丢后台关闭记录；测试隐藏与恢复请求乱序。

### 29 · Kindness-Kismet/Stelliberty · 自定义 WTF LICENSE v1.0

[ConnectionListReducer](https://github.com/Kindness-Kismet/Stelliberty/blob/7e0d07931db7157e75c2540b96d80be9781af0c3/src/Stelliberty.Application/Connections/ConnectionListReducer.cs#L7-L54) 暂停时保留旧状态；速度采用实际时间差、至少 0.25 秒窗口、负差归零，每帧仍建字典和新列表。基线 `internal/app/core.go:539–559` 也按 ID 算非负增量。可借纯函数测试首帧、倒时和突发刷新，最小窗口会压低真实短时峰值，不作账本规则。

### 30 · Nemu-x/SlothClash · GPLv3

[fsutil.AtomicWriteFile](https://github.com/Nemu-x/SlothClash/blob/7d95fe28177af64d440d7f1cae0f520202f61a01/apps/sloth-clash-desktop/internal/fsutil/atomic_write.go#L27-L60) 同目录临时文件、延迟清理，检查写入、权限、Sync、Close 后才替换。基线 `internal/usage/usage.go:522–544` 已临时替换但未 Sync，`internal/app/syncer.go:1390–1411` 导出直写。优先保护不可再生的备份；未见父目录同步，不能声称任何断电情形均安全，也不要给每次高频统计写入无条件增加同步成本。

### 31 · flowvy/desktop · 许可证未核实，分发仓库

默认分支 ZIP 只有说明、徽章工作流与目录，未见桌面实现。[badges.yml](https://github.com/flowvy/desktop/blob/7fc81d98e16c9e24dc42378abd1fbb1d55a5df6f/.github/workflows/badges.yml#L19-L39) 查询发布资产，按后缀只计应用包，排除签名等。相较 `.github/workflows/release.yml:132–137` 的发布说明生成，统计与实际下载链接应分离，固定后缀集合易漏包；不据此判断客户端质量。

### 32 · aimy1/Wmimo · GPLv3

[CoreWatchdog](https://github.com/aimy1/Wmimo/blob/3b48e88baffeb7e94f0954c253e3d49155a11fe6/lib/app/modules/core_watchdog.dart#L88-L121) 检查用户意愿、防重入、操作中跳过、超限停表；一次运行成功就清零，可能漏掉短暂恢复后再崩溃的循环。基线 `internal/coremgr/manager.go:389–429` 有代次校验、两分钟稳定期、退避上限 30 秒。保留稳定期，考虑反复失败后提示并允许显式重试，停重试前先安全释放代理。

### 33 · Tiam9173/fluxora · GPLv3，Android 仅参考

[SessionLifecycle](https://github.com/Tiam9173/fluxora/blob/f3533caaaaf864d186d6fe1800e1fe0ca5441c3e/android/app/src/main/kotlin/io/fluxora/app/SessionLifecycle.kt#L18-L61) 对主进程的历史退出证据按时间去重，用户停止时禁止自动启动，不记可能含隐私的描述与跟踪；Android 30 以下缺该证据，系统也可能误分类。基线 `internal/coremgr/manager.go:432–441` 以内存意愿取消重启。借鉴区分显式停止和意外退出，不用移动端退出码推断桌面意图。

### 34 · DeLorean-bot/Delore · GPLv3

[WebDAV 恢复入口](https://github.com/DeLorean-bot/Delore/blob/962398a1652617a38a92fa9d65f81a60f60f93ba/lib/views/backup_and_recovery.dart#L45-L72) 先选策略，取消或界面已卸载即返回，下载和应用都完成才提示成功；入口没有等待后续恢复调用，不能由此推断存在互斥或事务。基线 `internal/app/syncer.go:1362–1371` 已有恢复前备份；可借策略预览与取消语义，验证重复点击、切页不触发第二次覆盖。

## 展示站补充

### YumeYucca/YumeBox · AGPLv3，Android 仅参考

[AppTrafficStatisticsCollector](https://github.com/YumeYucca/YumeBox/blob/e46d126be51f2b7d2491b038215f603f1a455c78/android/data/src/data/controller/AppTrafficStatisticsCollector.kt#L89-L134) 用单调时间计间隔，配置切换、总量回退或异常差值时重建基线，正缺口进未归因桶。基线 `internal/usage/usage.go:248–267` 回退时取当前总量并按具名值托底。建议区分内核换代与仅切配置；无条件重建会丢失切换区间，不能照搬阈值。

### lufficc/clash-traffic · 许可证未核实

[Tick / settle / spread](https://github.com/lufficc/clash-traffic/blob/3992952812ecf8b1a7173c7f6e4dcf9f76b2f233/internal/collector/collector.go#L292-L344) 上下行分别保留差额，两帧仍为正才分配，负余额下限为 −64 MiB；结合最近两帧已关闭连接，没有候选记为短连接。对比 `internal/usage/usage.go:248–279`，优先测异步计数和跨帧抵消；比例摊派只是估计，不能当作精确进程归因。测试还要覆盖退出前最后一帧、跨日、排除自身流量。

### YuanZhe-99/Easytier-MyGo · GPLv3

[Windows 进程组与停止](https://github.com/YuanZhe-99/Easytier-MyGo/blob/f75c8800d1f1cce337973385f5a2832856c0b27b/internal/supervisor/process_windows.go#L82-L116) 独立进程组，先尝试 CTRL_BREAK，无法投递则强杀；Job 挂接错误被忽略。基线 `internal/easynet/external_windows.go:23–54` 挂接失败即回收，保留这一点。可测试先请求优雅释放网卡再限时升级，需分别模拟有无控制台，不能将事件已发送当作网卡已释放。

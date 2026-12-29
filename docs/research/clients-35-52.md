# 客户端源码比选：35–52 与 4 个专项项目

基线 `3ed8e94`。22 项中 20 项读到实现；#45 仅图片和说明，#48 仅商店页。项目名链接内含仓库、完整提交 SHA 和源码行号。GitHub HEAD 归档以 ZIP 注释取 SHA；#41、#52 改用 `ls-remote` 定位后读取对应树和原文。许可证按根目录许可证正文标注大版本，不推断 only/or-later，不代表所有依赖。以下是静态路径分析，未运行第三方程序，不据此断言内存或稳定性排名。

## 优先验证的本地问题

1. **删除时索引写失败仍删正文。** `internal/profiles/store.go:661–697` 的 `deleteItem` 在 `saveIndex()` 后未先检查错误就删除正文和上一版本，影响本地删除与同步删除。应先构造独立候选索引，保存成功再发布、清文件和通知；注入写失败后检查活动项、扩展、重试信息、正文及上一版，并重新打开仓库验证。见 #47 的类似问题。
2. **关闭失败被误判为已关闭。** `internal/app/settings.go:393–410` 失败后同时清 `lastSysApplied` 和运行态开关，第二次可能提前返回；`internal/app/app.go:632–657` 退出又先关 PAC、再按本地标志关系统代理。应将“用户想关闭”“已验证关闭”“恢复待重试”分开；在可控停机时先确认代理已解绑，再停 PAC 和内核。见 #42、#43、#51、#52。
3. **优化先分清数据用途。** `internal/app/hub.go:27–63` 已有单槽快照及末订阅取消；`internal/app/core.go:532–642` 的持续记账、日志订阅不等于 UI 订阅。先分别测无窗口时快照解码、差分和日志分配，避免丢失短连接或重复计费。见 #42、#46、#51、#52。

## Windows 深读

### 42 · v2rayN（GPL-3.0）

- [策略分派](https://github.com/2dust/v2rayN/blob/565b03df92254412a9365bee3c4d6cc8fbd334c6/v2rayN/ServiceLib/Handler/SysProxy/SysProxyHandler.cs#L8-L67) 保留“不修改”模式，强制清除时调用 Unset；非 PAC 模式停止 PAC 服务。捕获异常后仍返回 true，不能把此返回值当成系统验证结果。[Windows 写入](https://github.com/2dust/v2rayN/blob/565b03df92254412a9365bee3c4d6cc8fbd334c6/v2rayN/ServiceLib/Handler/SysProxy/ProxySettingWindows.cs#L58-L77) 对 LAN、拨号连接逐个设置并按或合并结果，异常回退注册表。基线 `internal/sysproxy/sysproxy_windows.go:74–100` 明确写 LAN 的四个选项。不要默认扩大到公司 VPN；若支持 RAS，需按连接单独授权、快照和报告部分失败。
- [Windows Job](https://github.com/2dust/v2rayN/blob/565b03df92254412a9365bee3c4d6cc8fbd334c6/v2rayN/ServiceLib/Services/WindowsJobService.cs#L11-L55) 设置关闭最后句柄时结束成员的 `0x2000`；[启动后挂入](https://github.com/2dust/v2rayN/blob/565b03df92254412a9365bee3c4d6cc8fbd334c6/v2rayN/ServiceLib/Manager/CoreManager.cs#L378-L401) 存在启动到挂入的间隙，且未消费挂入失败布尔值。基线 `internal/easynet/external_windows.go:23–53` 已有相近做法。只对明确归属的直启子进程评估，不能将服务托管进程绑到 GUI 句柄；进程清理也不能代替代理恢复。
- [WebAPI 事件流](https://github.com/2dust/v2rayN/blob/565b03df92254412a9365bee3c4d6cc8fbd334c6/v2rayN/v2rayN.WebAPI/Services/EventHub.cs#L10-L49) 每订阅者 256 条、满时丢最旧、日志显式订阅、取消后移除。不是其桌面内存实测。基线 hub 的快照队列更短，宜保留；借鉴日志按需分发，不能把丢最旧策略用于不可重放的计费增量。

### 51 · Murge（GPL-3.0）

- [登记值比较](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/system_proxy.rs#L246-L279) 区分缺失、类型和值，比较 Enable、Server、Override。[应用及恢复](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/system_proxy.rs#L1918-L1946) 写入后刷新、回读；恢复验证通过才尝试删备份。基线 WinINet 还会改 PAC URL，不能照搬三字段结构；原始标志、自动检测、旁路和 PAC 都应覆盖，备份删除失败要能幂等重试。
- [停核前](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/system_proxy.rs#L1865-L1908) 读当前状态，有冲突时让出、恢复失败时阻止停核。但[恢复条件](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/system_proxy.rs#L374-L384) 允许仅服务器相同；[手动关闭](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/system_proxy.rs#L1677-L1699) 读备份后直接恢复，未走同一前置检查。基线 `releaseSystem`、手动关和 `clearStaleProxy` 应共享判定：已还原则清记录，外部接管不写，只有旁路被改时保留该改动并安全解绑本地端点，读取失败保留待恢复状态。
- [日志历史](https://github.com/RoaycL/Murge/blob/fd226facc568e40eb95e59b17d2803386aa00a01/desktop-core/src/mihomo.rs#L630-L656) 2000 条双端队列，序号和插入在同一临界区完成。基线 `internal/app/core.go:592–633` 是追加后截取切片；固定槽覆盖可减少旧引用滞留，若引入增量游标应在锁内分配序号，并单独限制单条大小。

### 52 · GoclashZ（AGPL-3.0）

- [Windows 写入](https://github.com/Zzz-IT/GoclashZ/blob/0df3bbbe09e43b436e12735d3de0ed4175ed8bd3/core/sys/proxy_win.go#L96-L120) 先写默认连接、RAS、广播，再标记所有权。[标记和崩溃清理](https://github.com/Zzz-IT/GoclashZ/blob/0df3bbbe09e43b436e12735d3de0ed4175ed8bd3/core/sys/proxy_guard_win.go#L38-L129) 原子写 host/port/时间，但忽略写错；`Contains` 会把 `:78900` 误作 `:7890`，关闭失败仍撤标记。相对基线 `app.go:661` 的地址判断，值得增加持久证据，但应在写系统前落盘原值和目标，按协议解析精确端点，读回后才结束事务。测试写前崩溃、写后未确认、端口前缀、别的程序复用同端口及关闭失败。
- [流量模式](https://github.com/Zzz-IT/GoclashZ/blob/0df3bbbe09e43b436e12735d3de0ed4175ed8bd3/core/appcore/streams.go#L66-L93) 二选一启动内核总量流或代理连接循环；[后者](https://github.com/Zzz-IT/GoclashZ/blob/0df3bbbe09e43b436e12735d3de0ed4175ed8bd3/core/appcore/streams.go#L139-L186) 每 900 ms 取连接、解码后核验代次。基线持续按连接记账时不能直接换总量流；可把仅需总速率的订阅与归因采样拆开，在昂贵解码前后检查取消。
- [分级日志环](https://github.com/Zzz-IT/GoclashZ/blob/0df3bbbe09e43b436e12735d3de0ed4175ed8bd3/core/logger/buffer.go#L196-L224) 普通槽循环覆盖，warn 及以上另存保留区，锁外送落盘。比基线单队列更能保留故障上下文，但序号在锁前分配，不能假定并发写入按序；可在固定总预算里划出告警槽，勿默认扩大日志量。

## 其余编号

| 项目与证据 | 实际行为、边界与本地取舍 |
|---|---|
| 35 [NodeUnion](https://github.com/maiyulao/NodeUnion/blob/1ecc39bd9d097b302a6ffbfa106e47c90a44df80/lib/manager/proxy_manager.dart#L18-L42) · 许可未核实 | 监听状态变化，过渡中跳过，启用失败反馈并更新状态；监听回调没有等待异步操作完成。保留基线 `settings.go:378` 串行锁和锁内重读，补上关闭失败同等反馈，不靠跳过事件防竞态。 |
| 36 [ClashNode](https://github.com/ct-jyjntc/ClashNode/blob/6ce6948f1790d466a477e79df430a80a64d37fee/electron/core/supervisor.ts#L341-L358) · 许可未核实 | 区分主动停机，异常退出在计数小于 2 时延迟一秒启动。此回调清空进程引用、定时器未见代次检查；基线 `internal/coremgr/manager.go:343–396` 另核验 PID、代次和连续失败。保留基线，用新实例启动后旧进程迟到退出作回归场景。 |
| 37 [Celestial](https://github.com/celestialhq/celestial-mihomo-client/blob/4ea6673c5f2ddc2010f348506cc0689237d95864/src/hooks/use-system-proxy-state.ts#L16-L85) · GPL-3.0 | 按 PAC URL 或手动服务器比对，切换后使两类查询缓存失效。比基线 `settings.go:393–410` 仅更新运行态更适合纠正 UI；刷新不等于证明所有权，要另存写入快照。 |
| 38 [Clash Verge Self](https://github.com/oomeow/clash-verge-self/blob/53660cf2cba28459f93eb2ef830f475d2ca737d1/src-tauri/src/core/sysopt.rs#L224-L274) · GPL-3.0 | 分开保存手动与自动代理，复位时取出旧值；手动代理同端口或无当前记录时可能关掉原代理。基线 `app.go:632` 宜借鉴双快照，不用端口相等代替外部变更检查。 |
| 39 [Crash](https://github.com/ahaoboy/crash/blob/513ce23061974e48bdb6b5bcaffb390e2a5b1d8d/src/utils/monitor.rs#L40-L82) · 许可未核实 | Unix 选 LAN IPv4 时过滤虚拟接口名前缀和 TUN 地址段。基线 `internal/app/svc_app.go:170–187` 枚举非回环接口供诊断；可以标注候选出口，但不按名字隐藏用户的组网接口，也不以此推断 Windows 路由。 |
| 40 [AnyPortal](https://github.com/AnyPortal/AnyPortal/blob/9ef1c928d5e4b8ad39ac2a48b98f495022f5a1fa/lib/utils/platform_system_proxy_user.dart#L11-L48) · 许可未核实 | Windows 查询 `ProxyEnable`，异常返回 null 并缓存三态。基线 `sysproxy.Get` 已返回错误，UI 应保留未知；不要照搬命令输出查 `0x1`，无法辨认 PAC 或所有者。 |
| 41 [KEQDIS](https://github.com/Lemonochka/keqdroid/blob/40af7b53a5427cfd32892b7f55af8c2383fea442/android/app/src/main/kotlin/com/keqdroid/keqdroid/KeqdisVpnService.kt#L610-L617) · AGPL-3.0 | 停止记录取消水位；[有效性判定](https://github.com/Lemonochka/keqdroid/blob/40af7b53a5427cfd32892b7f55af8c2383fea442/android/app/src/main/kotlin/com/keqdroid/keqdroid/KeqdisVpnService.kt#L2411-L2412) 要求序号最新且高于水位。基线 `coremgr/manager.go:343` 已有代次，值得将停止后旧回调不能发布状态作为测试不变量，不移植 Android 服务。 |
| 43 [V2pn](https://github.com/Piwqust/V2pn/blob/94cb861084be8023150f3f1c82b6cee4e5bfe644/v2rayN/ServiceLib/Handler/SysProxy/SysProxyHandler.cs#L35-L61) · GPL-3.0 | 相较 #42，Windows 强制清除增加[归属检查](https://github.com/Piwqust/V2pn/blob/94cb861084be8023150f3f1c82b6cee4e5bfe644/v2rayN/ServiceLib/V2pn/V2pnConnection.cs#L130-L166)：内核已停而端口仍忙时，区分本目录尚未退出的进程和其他程序。补基线 `app.go:661` 同端口接管测试；目录匹配只能辅助，不能替代快照。 |
| 44 [Diodos](https://github.com/Devi766/Diodos/blob/6daf304eb9644380e880fc0018867b81f98f125e/src-tauri/src/win_sysproxy.rs#L330-L352) · MIT | 一次打开注册表读启用、服务器、旁路与 PAC，单项读取失败退为 0 或空。基线 `sysproxy_windows.go` 已有 WinINet 查询，不改成该降级方式，恢复快照需区分缺失与读取失败。 |
| 45 [Diodos Android](https://github.com/Devi766/Diodos-Android/blob/80091e8671284c3f16261adfddb2150ab1b3965b/README.md#L1-L7) · 许可未核实 | 固定提交归档仅 README 和两张图片，无 VPN 服务、持久化或内核桥代码；不能拿 #44 推定移动端行为，不参与基线评分。 |
| 46 [Swihomo](https://github.com/ruattd/swihomo/blob/591248ab98dee43c9d052f76f2ac26c3c7279e40/PacketTunnel/PacketTunnelProvider.swift#L423-L441) · AGPL-3.0 | 监听 critical 内存压力，核验事件源仍有效才请求内核回收，记录前后数值并支持取消。基线 `app/core.go:532–642` 可先按压力缩减可重建缓存，单独统计 GUI 与内核；不把扩展进程策略直接换成周期强制 GC。 |
| 47 [Everywhere](https://github.com/NodePassProject/Everywhere/blob/d90a2403e87dd590edb6c55d45c89ac12ffe371c/Everywhere/Core/ConfigurationStore.swift#L108-L119) · GPL-3.0 | 删除活动项后选同内核的下一项，但 [save](https://github.com/NodePassProject/Everywhere/blob/d90a2403e87dd590edb6c55d45c89ac12ffe371c/Everywhere/Core/ConfigurationStore.swift#L194-L201) 捕获错误仅记日志，调用者仍清选择。基线 `profiles/store.go:661` 有类似风险，见首项；先确认提交成功，再做关联清理。 |
| 48 [Rabbit Hole](https://apps.apple.com/us/app/rabbithole-vpn-client/id6683309629) · 许可未核实 | 已访问 App Store 条目，给定地址不是源码树，无可固定 SHA 或行号。无法验证其隧道恢复或内存管理，不能据商店说明对标基线。 |
| 49 [ClashTui](https://github.com/JohanChane/clashtui/blob/8eb76a1253161434ae8d5c0ad68821cb84a7cd12/src/functions/restful/core_detect.rs#L14-L27) · MIT | 读 `/version`，按字符串识别 sing-box，其余归 Mihomo。基线 `coremgr/manager.go:320–380` 已有健康响应和 PID 核验，诊断可展示版本，不能用字符串替代身份，未知响应也不应默认兼容。 |
| 50 [mihomo-cli](https://github.com/CNCSMonster/mihomo-cli/blob/6985c23dd5966485fc4d6e9c2fd580b83137575d/src/system_proxy.rs#L300-L328) · MIT | macOS 枚举失败报未知，任一服务 HTTP 开启即报开；单服务命令失败可能最终报关。基线 `internal/sysproxy/sysproxy_darwin.go:22–80` 逐服务操作，建议分别记录 HTTP、HTTPS、PAC 的部分失败和超时，不折成单布尔值。 |

## 展示站专项

| 项目与证据 | 实际行为、边界与本地取舍 |
|---|---|
| [TierGo](https://github.com/zdyxry/TierGo/blob/1a5d9319e8c028405a34bda7cdb2dd016a9ea33d/internal/easytier/manager.go#L102-L131) · MIT | 按配置 ID 管控制器，移除前检查是否停妥；[整体停止](https://github.com/zdyxry/TierGo/blob/1a5d9319e8c028405a34bda7cdb2dd016a9ea33d/internal/easytier/manager.go#L169-L185) 先复制引用再并发等退出。基线 `internal/app/easytier.go:209` 以 owner 监视，宜测试切换时旧实例已退出再清理，不为单活动网络常驻多控制器。 |
| [TailSplit](https://github.com/idy/tailsplit/blob/e843c985bb81e949a88fa0bca650e9f90e5b46f4/internal/appservice/ping.go#L22-L50) · GPL-3.0 | 探测请求同时受请求和会话上下文取消，清理时注销处理器；入口另限时。基线 `internal/app/tailscale.go:524–537` 按 embedded/system 转发请求上下文；测试切换会话时旧探测取消，避免旧结果污染新会话。 |
| [Pith](https://github.com/Kel077/pith/blob/47f2f7b8dfe713d0f4822a683097ef7cc4e626ed/internal/ui/network.go#L397-L435) · MIT | 按接口排队测速，跳过正续租或切出口的接口，失败也继续下一项。基线 `svc_app.go:170` 仅枚举接口；若加诊断，按需串行测吞吐，避免共享链路互扰，不把它套到所有节点延迟探测上。 |
| [Clatch](https://github.com/3Craft/Clatch/blob/2ef9cb5688f867acaa81c0e4e7904528f4bfee79/internal/winguard/pause_windows.go#L14-L55) · GPL-2.0 | Windows 在动态 WFP 会话临时放行，操作前核验已有过滤器；会话退出撤销临时规则，永久阻断仍在。与基线 `app.go:632` 的退出后恢复联网目标相反。只借鉴临时资源随会话回收，不默认安装持久阻断。 |

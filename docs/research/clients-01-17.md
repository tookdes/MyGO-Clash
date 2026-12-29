# 桌面稳定性源码比选：01–17 与三个 MyGo 客户端

基线：[tookdes/MyGO-Clash `3ed8e94`](https://github.com/tookdes/MyGO-Clash/tree/3ed8e94d872becc46f3e23418869efaa9ee7f5a7)。20 个仓库均从 GitHub codeload 的 HEAD ZIP 读取实现，以下链接的完整提交号来自各自 ZIP 注释。项目名链接指向仓库，函数链接固定到研究版本，不代表最新稳定版。许可证按根目录 LICENSE 文本标注版本，不推定 `only` / `or later`，不涵盖子模块；#16 另核对 Cargo.toml。仅静态抽样，未执行第三方程序、未测试真实代理、未做性能排名。各分支按当前实现比较，不推断共同祖先或补丁归属。

## 先确定本地缺口

| 基线入口 | 已有保障与不足 |
|---|---|
| [设置应用](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/app/settings.go#L343-L415) | `sysproxyMu` 内重读设置，开启前检查核心就绪及端口。但关闭报错后同时清掉 `lastSysApplied` 和运行状态；再关可能提前返回并关闭仍被系统使用的 PAC。守护间隔也参与写入规格比较。 |
| [退出及启动清理](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/app/app.go#L632-L674) | 退出根据偏好或运行状态直接关，先停 PAC；启动清残留才读系统。偏好、成功写入、现在仍由本应用控制，是三个不同事实。 |
| [Windows](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/sysproxy/sysproxy_windows.go#L73-L158) | WinINet 操作 LAN，显式清空非活动字段。`lanProxy` 把多协议串折成首个 HTTP/HTTPS，未启用手动代理时提前返回；展示模型不能用作无损备份，也不足以判断所有协议归属。 |
| [macOS](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/sysproxy/sysproxy_darwin.go#L21-L97) | 枚举所有启用服务，并发逐服务多步写、聚合错误；命令无超时，任一步失败都可能留下部分修改。 |
| [统计与日志](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/app/core.go#L533-L642) | `collectUsage` 持续订阅，每秒全量连接、建速度映射、准备 Geo；日志环有界，但 `follow` 常驻。不能仅因窗口隐藏就切断记账。 |

## 逐项比较

### 01 [Sparkle](https://github.com/xishang0128/sparkle) · GPL-3.0

- [triggerSysProxy](https://github.com/xishang0128/sparkle/blob/1e273800347bc69c22791ac04fe4001f7de91d67/src/main/sys/sysproxy.ts#L32-L68)：递增请求号、清旧计时器，串行追加操作；调用者拿到原任务的错误，队尾吞掉错误以免污染下一次。离线开启只有最新请求可以安排 5 秒后重试。**不是所有旧写都会取消**，在线分支仍执行。基线已有锁内重读，不必移植整条队列；若加入延时任务，应在实际写前再验证代次、退出标志和端口，不因外网不可达阻断本地可用代理。
- [连接流](https://github.com/xishang0128/sparkle/blob/1e273800347bc69c22791ac04fe4001f7de91d67/src/main/core/mihomoApi.ts#L508-L565)：独立启停、清重连定时器、可配置间隔（默认 500 ms），消息仍对整包做 JSON 解析再发给窗口。可借鉴生命周期接口，不能据此认为其开销更低或隐藏时必然停流。本地先拆“记账需要计数”和“可见列表需要瞬时速度”，再比较分配量和短连接漏记。

### 02 [MyGO-Clash 上游](https://github.com/Souitou-iop/MyGO-Clash) · GPL-3.0

[关闭路径](https://github.com/Souitou-iop/MyGO-Clash/blob/3505748ea3c9f68f0a12737b456c7860fc8b5e1c/internal/app/settings.go#L349-L366) 在尝试关闭之前就停 PAC；本地将其移到成功或跳过分支，但两边都有失败后清状态的问题。[上游守护](https://github.com/Souitou-iop/MyGO-Clash/blob/3505748ea3c9f68f0a12737b456c7860fc8b5e1c/internal/sysproxy/sysproxy.go#L95-L116) 读失败仍会写；[本地 reconcile](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/sysproxy/sysproxy.go#L289-L311) 遇读错即返回，写前持锁检查取消，`Stop` 等在途写。保留本地改进，补“关闭失败后再次关闭”和“系统状态未知时退出”用例，不能直接回退上游。

### 03 [Lanflow](https://github.com/Owlbay/lanflow) · MIT · MyGo

[启动清理](https://github.com/Owlbay/lanflow/blob/b3181a5b2e97dbb5416c5b3e9e3bc6ba39d82744/internal/app/proxyguard.go#L20-L61) 兼容旧端口标记，先判断当前值，优先恢复保存值，再读回，必要时区分 PAC 和手动清理。[Windows 拨号连接](https://github.com/Owlbay/lanflow/blob/b3181a5b2e97dbb5416c5b3e9e3bc6ba39d82744/internal/platform/sysproxy/winconn.go#L318-L352) 按名称找快照，逐连接检查手动或自动代理归属。基线只写 LAN，不应为模仿它扩大修改范围。值得借鉴的是每个写入对象独立记账。反例：首次读取出错也会删除标记，拨号恢复部分失败可能被忽略；本地应保留未决项并提示。

### 04 [myclash](https://github.com/zcg/myclash) · GPL-3.0 · MyGo

[watchUIHang](https://github.com/zcg/myclash/blob/1c5936412e767e03603501cb388fc813c6920744/internal/app/ui_watchdog.go#L29-L63) 每两秒检查心跳，隐藏、最小化、退出或尚无心跳时跳过，超阈值且经过冷却才抓协程栈。与本地常驻统计不同，这种可见性门控适合 UI 诊断和速度计算，不适合记账；隐藏仍有定时唤醒，生产环境不要默认持久化完整堆栈。

### 05 [Bowel](https://github.com/21stware/bowel) · PolyForm Noncommercial 1.0.0 · MyGo

[forwardCheck / forwards](https://github.com/21stware/bowel/blob/7aa9a5d07504d9c3a2e4a1d626cb50fc9b655e3f/internal/core/manager.go#L972-L1031) 用回环随机端口返回随机串，经专用代理监听与 DIRECT 探测组请求，核对状态码和响应。与[本地 Health + PID](https://github.com/tookdes/MyGO-Clash/blob/3ed8e94d872becc46f3e23418869efaa9ee7f5a7/internal/coremgr/manager.go#L320-L337) 互补，可测试控制端正常但数据端未接通。探测器为空时该实现返回真，不能视同验证成功；仅借鉴测试思路，不复制受限代码、不落盘本地内存配置、不切真实策略组。

### 06 [Hop](https://github.com/marukolibro/Hop) · GPL-3.0 · MyGo

[Follow / Disable / ProxyStatusOf](https://github.com/marukolibro/Hop/blob/95881ff945813158d6f49dc4b1265b089e993175/internal/service/sysproxy.go#L295-L346) 迁移前核对旧端口，关闭前读实际归属；HTTP、HTTPS、SOCKS 任一启用端点不符即判他人，自动配置也判他人。优于基线只看首个端点；本地支持 PAC，应比对完整自有 PAC URL，而非直接排除全部 PAC。端点一致仍需会话写入证据。

### 07 [Bettbox](https://github.com/appshubcc/Bettbox) · GPL-3.0

[ProxyManager](https://github.com/appshubcc/Bettbox/blob/fcc1df4ec1de218a6ab9f0bda739e683fa289b50/lib/manager/proxy_manager.dart#L19-L49) 监听组合状态变化，开启同时要求运行和系统代理开关；开启错误记警告，停止未等待。该层不保证慢开启先于随后关闭完成。可借鉴按状态差异触发，保留本地串行写与退出屏障，不把发出异步请求视为生效。

### 08 [Zephyr](https://github.com/Juwan-Hwang/Zephyr) · MIT

[暂停决策](https://github.com/Juwan-Hwang/Zephyr/blob/53c34a1b985379bd4d38efe85aee9546728cfeb0/apps/desktop/src-tauri/src/sys_proxy.rs#L1020-L1040) 综合磁盘标记、进程内已开启地址和当前地址，覆盖换端口后标记写失败；[Windows 关闭后判定](https://github.com/Juwan-Hwang/Zephyr/blob/53c34a1b985379bd4d38efe85aee9546728cfeb0/apps/desktop/src-tauri/src/sys_proxy.rs#L1163-L1169) 读错不放弃归属。适合本地关闭失败路径：保留上次确认值和待清理责任，但不能把旧值显示成新观测；单地址证据仍不涵盖绕过与 PAC。

### 09 [Clash Nyanpasu](https://github.com/libnyanpasu/clash-nyanpasu) · GPL-3.0

[变更计划](https://github.com/libnyanpasu/clash-nyanpasu/blob/0674987617da9329561e4c859f57e6e08bfe07ac/backend/nyanpasu-core/src/client/effects/plan.rs#L475-L508) 将系统写入和守护作为不同动作排序，[测试](https://github.com/libnyanpasu/clash-nyanpasu/blob/0674987617da9329561e4c859f57e6e08bfe07ac/backend/nyanpasu-core/src/client/effects/plan.rs#L701-L716) 断言仅改间隔只产生守护动作。基线 `sysProxySpecEqual` 含守护参数，应分别比较 OS 写入与守护规格；变更计划本身不证明执行成功，失败重试不能被去重挡掉。

### 10 [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev) · GPL-3.0

- [macOS 服务守护](https://github.com/clash-verge-rev/clash-verge-rev/blob/117bfb56d5e36635400dad21df295837b06a7c6e/src-tauri/src/core/proxy_control.rs#L266-L313)：先使旧代次失效，再串行排空；拿到执行权后复核代次、服务模式和持有会话，旧请求不能借用新会话。[屏障测试](https://github.com/clash-verge-rev/clash-verge-rev/blob/117bfb56d5e36635400dad21df295837b06a7c6e/src-tauri/src/core/proxy_control.rs#L865-L907) 先堵住队列、确认请求待执行、失效后放行，断言未发送 RPC。本地 `Guard` 已防在途旧写，新增网络回调和服务重连应共用该约束，不靠 `sleep` 验竞态。
- [清理重试](https://github.com/clash-verge-rev/clash-verge-rev/blob/117bfb56d5e36635400dad21df295837b06a7c6e/src-tauri/src/core/proxy_control.rs#L537-L566) 只对归类为系统调用失败的错误有限重试，其他停止。基线先修可重试状态，再区分权限、冲突和瞬时故障，每次写之前重新判归属。
- [网络变化](https://github.com/clash-verge-rev/clash-verge-rev/blob/117bfb56d5e36635400dad21df295837b06a7c6e/src-tauri/src/core/network_watch.rs#L29-L80)：通知触发任务，按配置、生命周期的顺序拿锁后重读已提交状态，无服务等后续变化。本地借鉴锁内重检，不直接照抄锁顺序；还需防止网络事件覆盖用户主动接管。

### 11 [Clash Verge](https://github.com/MetaCubeX/clash-verge) · GPL-3.0

[reset_sysproxy](https://github.com/MetaCubeX/clash-verge/blob/88b9d85e9c0d9e255d035d9bd35db23b481194be/src-tauri/src/core/sysopt.rs#L148-L177) 取出旧配置恢复，但端口相同或当前缓存缺失时会把原代理关掉。比基线直接关闭多了快照，但同端口异主机绝非同一代理；也不应在恢复成功前消费唯一备份。与 #10 的代次及错误分类不能混为一谈。

### 12 [Clash Party](https://github.com/mihomo-party-org/clash-party) · GPL-3.0

[helperRequest](https://github.com/mihomo-party-org/clash-party/blob/7926ddd8bc26e4a13f8657d607f83909bbf142f0/src/main/sys/sysproxy.ts#L287-L342) 默认最多两次追加尝试；连接拒绝或文件缺失后，检查进程、注册和套接字，区分启动、请求重建套接字和重启。基线 macOS `networksetup` 直调不存在相同 helper；可迁移的是分类与总预算，不应每次代理写失败都重启特权服务或反复弹授权。

### 13 [FlClash](https://github.com/concord-net/FlClash) · GPL-3.0

[SystemProxyQueue](https://github.com/concord-net/FlClash/blob/3bd22c49e67c1ae805a6278d102bd317435ad844/lib/common/proxy.dart#L166-L230) 关队列后拒绝旧开启，关闭失败保留 `_applied` 并提示；因开启前就置位，它代表可能需要清理，不代表开启成功。[统计](https://github.com/concord-net/FlClash/blob/3bd22c49e67c1ae805a6278d102bd317435ad844/lib/manager/core_manager.dart#L146-L169) 在 Android 由服务计时，桌面按连接和统计开关计时；[计数订阅](https://github.com/concord-net/FlClash/blob/3bd22c49e67c1ae805a6278d102bd317435ad844/lib/manager/core_manager.dart#L224-L238) 随需求撤销或增开。基线应区分清理责任和显示状态，区分记账与 UI 数据，不假设现有 Mihomo API 具备相同增量协议。

### 14 [FlClashX](https://github.com/flclashx/FlClashX) · GPL-3.0

[队列与标记](https://github.com/flclashx/FlClashX/blob/6d97dd5248884dc6a87440d0521610bcde3f8a89/lib/common/proxy.dart#L21-L88) 相比 #13 增加偏好持久化，先记录再启动，停止报错不清标记，跨次启动委托 `clearStaleProxy`。本地应存可比对的写入内容与原值，不仅是布尔值。[日志](https://github.com/flclashx/FlClashX/blob/6d97dd5248884dc6a87440d0521610bcde3f8a89/lib/manager/core_manager.dart#L76-L101) 随开关及核心重新连接同步启停；可将常驻错误诊断与按需详细日志分开，测试重启不重复订阅。

### 15 [FlClash-Patched](https://github.com/chenx-dust/FlClash-Patched) · GPL-3.0

[ProxyManager](https://github.com/chenx-dust/FlClash-Patched/blob/4bfd227cbd07117a7031c7fa8061ba0f9ccdb3b2/lib/manager/proxy_manager.dart#L18-L55) 对比 #7 的未等待调用，以 `_pendingUpdate` 串接并等待启停，失败记警告且不阻断后续任务；该层没有 #13 的关闭屏障。基线锁内重读最新配置更适合快速连点，保留并增加首次失败、下一次成功的断言。

### 16 [Rclash](https://github.com/2716190547/Rclash) · MIT OR Apache-2.0

[CrashSafeSystemProxy](https://github.com/2716190547/Rclash/blob/f2f65deaf4bf1ced282271cf0be9eca6f08d995f/crates/rclash_backend/src/sysproxy.rs#L311-L378) 首次接管才写版本化快照，Windows 始终基于原始绕过项合并，先写待恢复标记再操作系统。适合本地多次换端口、切换组网绕过规则；应防止本应用上次追加的条目永久累积。[启动恢复](https://github.com/2716190547/Rclash/blob/f2f65deaf4bf1ced282271cf0be9eca6f08d995f/crates/rclash_backend/src/sysproxy.rs#L273-L300) 在该层依据标记调用驱动恢复，缺备份也传空数组；不能仅凭标记认定当前仍属本应用，需另做冲突检查。

### 17 [Nyx](https://github.com/BX-Team/Nyx) · GPL-3.0

[stop](https://github.com/BX-Team/Nyx/blob/3152572478f6b7198094abc4b875676227089786/src/backend/core/process.rs#L88-L116) 从锁中取出子进程再等待，宽限到期后强停回收；遗留 PID 另走身份判断。[Windows 判断](https://github.com/BX-Team/Nyx/blob/3152572478f6b7198094abc4b875676227089786/src/backend/core/process.rs#L186-L209) 只要求完整映像路径小写含 `mihomo`，不足以排除 PID 复用或别家核心。保留本地 Health/PID 交叉检查和限时停止，遗留进程不能仅凭路径子串处理。

## 展示站补充：macOS / MyGo

- **[ClashX Go](https://github.com/Sakurasan/ClashX-Go) · AGPL-3.0**：[快照](https://github.com/Sakurasan/ClashX-Go/blob/3e4f6f4fea55df075d169436aba641a5b399d088/systemproxy_darwin.go#L38-L71) 保存活动服务、HTTP/HTTPS 和绕过；[恢复](https://github.com/Sakurasan/ClashX-Go/blob/3e4f6f4fea55df075d169436aba641a5b399d088/systemproxy_darwin.go#L105-L143) 按原服务操作，[单命令超时 3 秒](https://github.com/Sakurasan/ClashX-Go/blob/3e4f6f4fea55df075d169436aba641a5b399d088/systemproxy_darwin.go#L225-L230)。注意设置时重新选择活动服务，网络切换可能使快照与写入对象不同；禁用项只关开关，空绕过清理忽略错误。本地还写 SOCKS、PAC，需绑定服务身份、完整快照及总预算。
- **[Clash Go](https://github.com/charlzyx/clash-go) · MIT**：[System](https://github.com/charlzyx/clash-go/blob/0a0fd79a695b0e1e618f8728f1ef2a847046f394/internal/sysproxy/system.go#L24-L78) 注入命令执行器，`scutil` 读全局，逐服务串行写，首次失败就返回。适合本地模拟第 N 条命令失败；读全局不足以备份每个服务，串行也不等于回滚，保留本地错误聚合。
- **[Kumo](https://github.com/AstraFoundry/KumoApp) · AGPL-3.0**：[Release / Check](https://github.com/AstraFoundry/KumoApp/blob/4309c6ceffc4e149cfadeba95503471043042a08/internal/application/systemproxy.go#L138-L216) 分开处理外部接管和主动清空，前者仅在明确偏好且核心运行时夺回，后者关闭偏好并发状态事件。适合本地托盘展示冲突；但释放时读取失败仍尝试禁用，且未确认禁用成功就停 PAC，不应沿用。

## 建议按故障场景验收（尚未执行）

1. **关闭失败**：模拟系统仍指向本地 PAC、首次关闭失败、第二次成功。断言第二次确实调用系统，首次失败保留 PAC 与恢复记录，界面展示错误而非已关。读回失败时区分未知与已关。
2. **崩溃与接管**：原代理含同端口异主机、分协议串、禁用但有值的 PAC；接管后两次改端口并修改绕过。分别在备份后、写后、恢复后中断。系统未被他人改动才恢复首次原值；外部修改或读错不得盲写。
3. **网络竞态**：用通道屏障阻塞旧守护读或服务请求，期间关闭、换端口或退出，再释放。断言旧任务不再写、不发过期错误。只改守护间隔应为零次系统写入。
4. **macOS 部分成功**：模拟两服务，其中一个写到 HTTPS 后超时，另一个在恢复前被接管。只回滚仍可证明属于本应用的修改，保留失败项，核对总耗时边界。
5. **资源**：固定连接轨迹重放可见、隐藏、再可见和核心重连，核对短连接累计字节、速度恢复、日志订阅数；同时记录每轮分配和 CPU，不能用漏记换性能。

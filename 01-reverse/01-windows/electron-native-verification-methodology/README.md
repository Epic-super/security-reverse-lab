# 从"补丁写对了却不生效"到分层验证：一次 Electron + 原生二进制逆向的方法论复盘

> **一句话结论**：这次横跨多个窗口的逆向，真正的价值不是"拿到会员"，而是建立了一套分层排错范式——**账号身份改客户端解密层、插件额度改渲染层响应、服务端计费换后端、原生门控改虚表**，并且每一层都用"最小改动 + 免费态负对照 + 真实调用方自检"闭环验证；
> 最后踩的坑（banner 误判、整文件校验、UWP 包标识硬依赖）比补丁本身更值得沉淀。

> **⚠️ 脱敏提示**：本文中 `TARGET`、`TARGET_SAMPLE_A/B`、`PROJECT`、`ORG`、`USER_HOME`、`USER_A`、`SAMPLE_DIR`、`MOCK_DIR`、`PORT_OCR`、`PLUGIN_ID`、`APP_NAME`、`SERIAL`、`<REDACTED>` 均为占位符。
> 函数名、类名、偏移量、RVA、字节值、协议字段名、错误码、工具名与原理判据按技术核心保留。

---

## 0. 这次对话解决了什么

- **问题**：两个应用的补丁此前都已"写好"，但 OCR 依然 429、验证脚本报门未生效。表面看是补丁逻辑错，实际是**三层独立问题叠加**：
  1. 客户端身份已改，但**服务端计费**无法靠本地身份影响（OCR 额度）；
  2. 守护脚本用 banner 判断新旧，旧载体永远不被替换（本次窗口新增根因）；
  3. 原生二进制有两套构建，用一套 RVA 验另一套必然误报。
- **结论**：
  - 限制分四层，必须分别处理（见 §3.1）；
  - `app.asar` 有整文件校验，改 `unpacked` 条目才是突破口；
  - "内存会员态 / 磁盘免费态"是抗服务端回写的关键设计；
  - 端到端自检必须从**真实调用方**（插件渲染进程）发请求，而不是看日志。
- **下次遇到同类问题，第一步该做什么**：
  **先画限制分层图**——把"身份判定""客户端配置""服务端返回""原生门控"拆开，逐层问"判定发生在进程内还是服务端"。然后再验证"你以为已部署的东西是否真在进程里生效"。

## 1. 前置知识

| 术语 | 大白话解释 |
|---|---|
| **asar** | Electron 应用的打包格式：一堆文件拼成一个大文件，头部有 JSON 目录。标记 `unpacked` 的条目例外——运行时从磁盘直接读 |
| **carrier / 载体** | 注入到宿主进程的代码，借一个会被加载的 Node 模块进入主进程 |
| **主进程 / 渲染进程** | Electron 里主进程管窗口、网络、文件；每个窗口是一个 Chromium 渲染进程，能跑 `fetch` |
| **CDP** | DevTools Protocol。`Page.addScriptToEvaluateOnNewDocument` 能在页面脚本执行前装钩子 |
| **webRequest.onBeforeRequest** | Electron/Chromium 的网络拦截钩子，会话级，请求发出前改 URL |
| **vtable / vptr** | C++ 对象的函数指针表。对象开头 8 字节是指向它的指针（vptr），调用虚函数就是 `call [vptr+slot]` |
| **RVA / VA / 文件偏移** | RVA = 相对模块基址的偏移；VA = 基址 + RVA；文件偏移 = 数据在磁盘文件里的字节位置 |
| **stub** | 一小段机器码。`b0 01 c3` = `mov al,1; ret`（恒真）；`32 c0 c3` = `xor al,al; ret`（恒假） |
| **HttpListener / HTTP.sys** | PowerShell 的 HTTP 监听挂在内核驱动上，端口归属显示为 System(PID 4) |
| **MSIX / 旁加载** | Windows 应用包格式。商店包装在 `WindowsApps`（TrustedInstaller 属主），自签名安装需开启旁加载策略 |
| **负对照** | 验证时故意构造"未破解态"，确认功能确实会失败——否则你无法证明是补丁让它成功的 |

## 2. 环境

### 样本信息

| 样本 | 文件 | 大小（十进制） | 格式 | SHA256 |
|---|---|---|---|---|
| 主程序 A | `TARGET_SAMPLE_A` | 157948360 字节 | PE64 (Electron) | `HASH_A_ORIG` |
| 主程序 A 的资源包 | `app.asar` | 40520928 字节 | asar | `HASH_ASAR`（全程未改） |
| 载体宿主模块 | `_leveldown.js.orig` | 4551 字节 | JavaScript | — |
| 插件 asar | `PLUGIN_ID.asar` | 1548007 字节 | asar | 归档为 `_ocr_plugin.asar.orig` |
| 主程序 B（商店包） | `TARGET_SAMPLE_B` | 6643248 字节 | PE64 (Qt/WinRT) | 与原始样本完全相同 |
| 主程序 B（便携版） | `TARGET_SAMPLE_B_PORTABLE` | 7008768 字节 | PE64 (Qt 6.2.4) | `HASH_B_ORIG` / `HASH_B_PATCHED` |

### 运行环境 / 工具

- Windows 10（内部版本 19045），x64，中文简体语言包
- Node.js v24.16.0、PowerShell v5.1、Python + `pefile` + `ctypes`
- WinRT `Windows.Media.Ocr`、`makeappx` / `signtool`（Windows Kits 10.0.26100.0）
- Electron DevTools Protocol、`session.webRequest`、`addon.localDecrypt/Encrypt`（原生模块）

### 每项验证方式

| 项 | 验证命令/判据 |
|---|---|
| asar 未被改 | 哈希仍为 `HASH_ASAR` |
| 载体已部署 | 部署文件内容 == 源文件内容（逐字节） |
| 会员状态 | `%TEMP%\app_health.log` 末行 `gates=15/15 ALL-OK` |
| OCR 生效 | 插件渲染进程自检返回本地 `texts` + `quota_total=999999` |
| 门控状态 | `verify_vtable_live.py` 读 slot 指向字节 = `b001c3` |
| 无 nag 弹窗 | 行为脚本枚举窗口，无"解冻"标题 |

> 本文所有 `0x` 前缀为**十六进制**，无前缀为**十进制**。例：`40520928 字节` 是十进制；`RVA 0x542740` 是十六进制。

## 3. 原理

### 3.1 限制分层图（最重要的一张表）

| 层 | 判定位置 | 例子 | 处理方式 |
|---|---|---|---|
| ① 账号身份 | 客户端 | `type === 1` 决定会员 | 劫持 `addon.localDecrypt` |
| ② 客户端配置 | 客户端 | `seat`、`db_sync`、到期日 | 同上（改解密后的 JSON） |
| ③ 客户端看到的响应 | 渲染进程 | `quota_total`、`paid:false`、`balance` | fetch/XHR 响应改写器 |
| ④ **服务端计费** | **服务端数据库** | OCR 每日额度按真实订阅返回 | **换后端**（本地 OCR） |
| ⑤ 原生门控 | 二进制虚表 | Qt 对象虚函数返回 false | 改 vtable slot 指向 TRUE stub |

**关键洞察**：层①③④⑤互不相通。改①不能解决④，改③不能解决⑤。这是整个项目反复踩坑的根源。

### 3.2 账号加密链

```text
settings.account.info (hex 字符串)
  -> addon.localDecrypt(Buffer)   [AES-256-CBC]
       IV 固定 <REDACTED>, 密钥来自 addon.getLocalSecretKey()
  -> JSON 文本 -> JSON.parse -> {uid, type, expired_at, seat, db_sync, ...}
  -> 判定 type === 1 即会员
```

**证据**：`main.js` 中 `getAccountInfo` / `getLocalAccount` / `remoteAccountInfo` / `getUserInfo` 全部经过 `localDecrypt`；`is_member` 字段在主进程命中数 **0**（纯装饰字段）。首页 6 个消费点全部读解密后的 `type`。

**为什么劫持解密而不是写盘**：服务端会把 `settings.account.info` 重新加密写回免费态。实测 `磁盘 info len = 1438（免费态密文）`，但应用读取 `type=1`——**磁盘永远免费态，内存永远会员态**，这才是抗回写方案。

### 3.3 asar 整文件校验（推导链）

实验矩阵（A/B/A 三轮可复现，每轮重置 appdata）：

| 试验 | 改动 | 结果 |
|---|---|---|
| 对照 | 原始 asar | 7 进程正常 |
| A | 本工具重写但字节相同 | 7 进程正常 |
| B | 改无关的 `glob.js.map`（等长） | 静默退出 |
| C | `main.js` 等长改 1 字节 | 静默退出 |
| D | `main.js` 追加 1 字节 | 静默退出 |
| **E** | **翻转头 861280 字节空腔区 1 字节（无条目引用）** | 静默退出 |
| **F** | **尾部追加 16 个 `0x00`** | 静默退出 |
| G | 官方 `@electron/asar` 重打包 | 静默退出 |

**推导**：
1. B 改的是无关文件仍失败 → 排除"只校验被改条目"；
2. E 改的是**没有任何目录条目引用**的空腔区仍失败 → 排除"按条目校验"；
3. F 在**文件末尾追加**仍失败 → 排除"校验已知长度范围"；
4. 结论：校验对象是**整个文件的字节**。

失败特征：`exit=0`、无窗口、无输出、不创建 `lockfile`、不写 appdata → 死在 Electron bootstrap、`main.js` 之前。

**突破口**：asar header 中标记 `unpacked` 的条目由 Electron 从磁盘直接读，不受校验约束。`node_modules/leveldown/leveldown.js` 会被 pouchdb 在主进程加载 → 选它做载体。

已试无效（9 种，勿重蹈）：清空 `ELECTRONASAR` 资源、把资源 value 改成目标 asar 真实哈希、资源改名、补丁 `asar_file_validator`、补丁哈希比较分支、目录部署、`NODE_OPTIONS` 注入、清空 appdata、对齐时间戳。

### 3.4 三种地址的区别

| 地址 | 含义 | 例子（十六进制） | 用途 |
|---|---|---|---|
| 文件偏移 | 磁盘文件里的字节位置 | `0x5415f0` | 改文件写这里 |
| RVA | 相对模块加载基址 | `0x542740`（vtable 起始） | 配置/计算用 |
| VA | 进程地址空间实际地址 | `0x7ff777a22740` | 读内存/下断点用 |

换算：`VA = ImageBase + RVA`；`文件偏移 = RVA 经节映射后的位置`（用 `pefile.get_offset_from_rva()`）。便携版 ImageBase 实测 `0x7ff7774e0000`。

### 3.5 插件额度协议

| 字段 | 位置 | 值 |
|---|---|---|
| path | URL | `/ocr`、`/latex` |
| `access_token` | query | 临时 token（本地服务忽略） |
| `model` | query | `ocr_system` / `structure_table` / `latex` |
| `image` | multipart body | PNG/JPEG |
| `result.texts` | 响应 | `ocr_system` = 逐行文字；`structure_table` = HTML 表格；`latex` = LaTeX |
| `quota_*` | 响应 | 本地返回 999999 |

插件用 `!l.ok` 判断失败——HTTP 429 时 `l.ok === false` 直接抛错。**改 JSON body 无效，必须改请求去向**。

### 3.6 原生虚表门控

典型反编译片段（证据级）：

```asm
call Licensing::instance()
mov  rcx, [rax]           ; vptr
mov  rax, [rcx+0xb0]      ; PRO 门槽位
call [rip+...]            ; 补丁后指向 TRUE stub
test al, al
jne  PRO_分支             ; al=1
lea  r8, [rip+...]        ; al=0 -> 非会员提示
```

**最小改动原则**：只改原本指向 FALSE stub 的槽位。实测 `.rdata` 有 **81 个**槽位指向 FALSE stub，但按"连续指针数组 = 虚表"切分后，只有 **2 张虚表**在许可槽位上使用：

```
vtable 0x468ec0  len=34  FALSEslots=3  at +0xa8,+0xb0,+0xf8   Licensing
vtable 0x46a020  len=34  FALSEslots=2  at +0xa8,+0xb0         Licensing_uwp
```

其余属于无关类的默认桩，盲改会破坏其他行为。消费点统计：`+0xf8` 4 处、`+0xa8` 31 处、`+0xb0` 13 处，共 48 处，全部覆盖。

## 4. 静态分析

### 4.1 关键函数/数据结构表

| 函数/对象 | 位置 | 交叉引用/来源 | 参数/语义 | 判定依据 |
|---|---|---|---|---|
| `addon.localDecrypt` | 原生模块导出 | `getAccountInfo`/`getLocalAccount` 等 6 处调用 | Buffer → JSON 文本 | 唯一解密入口；`is_member` 命中 0 |
| `Vc(e,t,A)` | OCR 插件 `index.js` | 7 处调用 | `t`=路径，`A`=含 `model` | 唯一出现目标 host；`!l.ok` 判 429 |
| `installOcrRedirect` | carrier part 1b | app ready 后调用 | session → 装 webRequest | 匹配 host 后改 URL |
| `hookContents` | carrier part 2 | `web-contents-created` + 启动遍历 | webContents → CDP 注入 | 三重注入保障 |
| `buildTable(lines)` | `ocr_local/server.js` | `model=structure_table` 分支 | 词框数组 → HTML | 按 y 重叠聚行、横向空白切列 |
| `Licensing` vptr | `0x468ec0` | 构造函数的 `lea` | 虚表起始 | 交叉引用确认 |
| `Licensing_uwp` vptr | `0x46a020` | 构造函数的 `lea` | 虚表起始 | 交叉引用确认 |
| TRUE stub | `0x34c20` | 全 .text 搜 `b0 01 c3` | 恒真返回 | 字节确认 |
| FALSE stub | `0x3bea0` | 槽位原始目标 | `32 c0` 恒假 | 字节确认 |

### 4.2 位置对照表

| 用途 | RVA（十六进制） | 文件偏移（十六进制） | VA 示例（十六进制） |
|---|---|---|---|
| Licensing vtable | 0x468ec0 | — | 基址 + 0x468ec0 |
| Licensing +0xf8 槽位 | 0x468fb8 | — | — |
| Licensing +0xa8 槽位 | 0x468f68 | — | — |
| Licensing +0xb0 槽位 | 0x468f70 | — | — |
| Licensing_uwp vtable | 0x46a020 | — | — |
| Licensing_uwp +0xf8 槽位 | 0x46a118 | — | — |
| P7 call 指令 | OFF_P7_CALL | — | — |
| TRUE stub | 0x34c20 | — | — |
| 便携版 Licensing vtable | 0x542740 | 0x5415f0（+0xb0 槽） | 0x7ff777a22740 |
| 便携版 Licensing vtable | 0x542C78 | 0x541b20（+0xa8 槽） | 0x7ff777a22c78 |

> 商店版与便携版是同一产品的两套构建，虚表布局不同——这正是"验证脚本必须按构建分派"的原因。

### 4.3 补丁集

**商店/UDWP 构建（7 处 + 可选 P9）**：

| 编号 | 位置 | 修改 |
|---|---|---|
| P1 | `Licensing +0xf8` @`0x468fb8` | `0x3bea0` → `0x34c20` |
| P2 | `Licensing_uwp +0xf8` @`0x46a118` | `0x23aa20` → `0x34c20` |
| P3 | `Licensing +0xa8` @`0x468f68` | `0x3bea0` → `0x34c20` |
| P4 | `Licensing_uwp +0xa8` @`0x46a0c8` | `0x3bea0` → `0x34c20` |
| P5 | `Licensing +0xb0` @`0x468f70` | `0x3bea0` → `0x34c20` |
| P6 | `Licensing_uwp +0xb0` @`0x46a0d0` | `0x3bea0` → `0x34c20` |
| P7 | `OFF_P7_CALL` | `call 0x3bea0` → `call 0x34c20`（等长 rel32） |
| P9（可选） | `OFF_P9_ENTRY` | uwp ctor → stub：令 `Licensing::instance()` 构造普通 Licensing，绕开 WinRT |

**便携版（5 处）**：

| 对象 | vtable RVA | slots |
|---|---|---|
| Licensing_desktop | 0x542740 | +0xb0, +0xf8 |
| Licensing | 0x542C78 | +0xa8, +0xb0, +0xf8 |

## 5. 动态调试

### 5.1 为什么在渲染层注入点"下钩子"

**观察**：11 个插件扫描出多种限制（`quota_total`、`paid:false`、`energy` 不足、`exceeded_quota`）。
**推断**：逐个改 asar 不现实（自动更新会覆盖，逻辑分散在混杂代码里）。
**做法**：主进程用 CDP `Page.addScriptToEvaluateOnNewDocument` 在页面脚本执行前装 fetch/XHR 改写器，再配 dom-ready / did-finish-load 立即注入 + 5 秒巡检兜底。
**判据**：`upgradeBranch:false`——插件里 `A.total < 100 && 显示升级按钮` 这个分支永远不可达。

### 5.2 为什么在主进程 webRequest 层"下钩子"

**观察**：`local_ocr.log` 每 30 秒一次探测（watcher 心跳），插件流量没进来；部署文件 25424 字节无 `OCR_LOCAL`。
**推断**：carrier 没更新，或更新了但钩子没覆盖插件 session。
**做法**：在 defaultSession + 3 个 partition 装 `onBeforeRequest`，并对每个新建 webContents 的 session 补装。
**看到什么**：日志出现 4 行 `webRequest ocr redirect installed on …`；自检从插件窗口打到官方 URL 却返回本地 `texts`。

### 5.3 为什么在 vtable slot 上"读内存"

**观察**：验证脚本报 `proven true: 0/7`，但程序界面正常、截图可用。
**推断**：验证用的是另一套构建的 RVA。
**做法**：`ReadProcessMemory` 读 slot 指针并解引用，看目标字节。
**看到什么**：`+0xb0: target VA … bytes=b001c3 TRUE-STUB` → 补丁生效，验证脚本用错地址。

## 6. 核心逻辑还原（推导链）

### 6.1 账号判据的确定

1. 观察：改 `is_member=true` 完全无效；
2. 猜：判据可能在别处；
3. 验证：全文搜索 `is_member` → 主进程命中数 0；
4. 拆：追 `getAccountInfo` → 全部经过 `addon.localDecrypt`；
5. 确认：解密后 JSON 的 `type === 1` 是唯一判据；
6. 结论：劫持 `localDecrypt` 返回值。

### 6.2 服务端额度无法本地破解

1. 观察：改 `type=1` 后 OCR 仍报 429；
2. 猜：额度在本地判定？
3. 验证：读插件 `Vc()`，请求**只带 `access_token`**，额度由响应 `quota_total` 决定；
4. 拆：服务端按账号数据库订阅返回（免费 20/日、会员 500/日）；
5. 确认：`!l.ok` 在 HTTP 429 时直接抛错，改 body 无效；
6. 结论：只能换后端（本地 `Windows.Media.Ocr`）或改请求去向（webRequest）。

### 6.3 asar 校验范围

见 §3.3 完整 A/B/A 矩阵推导——E/F 两步是"分水岭"证据。

### 6.4 边界值 2099

1. 观察：到期日显示为空；
2. 读 `main.js`：`if (e > new Date("2099-1-1")) t.expiredAtStr = ""`；
3. 猜：原值 `4070880000` 恰好等于 UTC+8 下 `2099-01-01T00:00:00`；
4. 验证：改成 `3800000000`（2090-06-01）→ 到期日正常显示；
5. 结论：边界值必须严格小于 2099-01-01。

### 6.5 P8 有害（v1 → v2）

1. 观察：v1 补丁运行后崩溃 `0xC0000409`；
2. 拆：`je` 改 nop 让位图安装分支的循环上界取自未初始化的 `[rsp+0x440]`；
3. 验证：回退 P8 → 崩溃消失；
4. 结论：不是所有"改成恒真"都安全——控制流补丁要检查副作用。

### 6.6 P9 绕开 WinRT

1. 观察：包外运行未打补丁的原版也 abort（`0xC0000409`，加载了 `combase.dll`/`WinTypes.dll`）；
2. 推断：UWP 构建对包标识硬依赖，`Licensing_uwp` 构造触发 WinRT；
3. 验证：uwp ctor 全程序只有一个入口；
4. 做法：写 16 字节 stub 到 `.text` 空隙，把 vptr 指向普通 `Licensing` 虚表后返回 this；
5. 结论：让 `Licensing::instance()` 构造普通 Licensing，彻底绕开 WinRT（但最终仍需包内运行）。

> P9 的 stub 是"绕开 WinRT 初始化"的**通用技巧**，不是成品生成器——只描述思路，不给出可直接编译的完整字节序列。

### 6.7 验证脚本误报

1. 观察：验证脚本报 7 FAIL、stray=3，但程序明显已激活；
2. 验证：列全部 15 个变化字节，12 个在预期槽位，3 个在 `Licensing +0xa8`；
3. 拆：补丁 v3 按"原始目标是 FALSE stub"挑 5 槽（含 `+0xa8`），验证脚本沿用 v2 的 6 槽列表且漏 `0xa8`；
4. 结论：验证脚本必须与补丁版本同步，且"应保持不变的槽位"也要验证。

## 7. 操作步骤（最小可运行版本）

### 7.1 搭本地 OCR 服务（Node 版，含表格重建）

```bash
# 前置：Windows 已装中文简体语言包；Node v24.16.0
node ocr_local/server.js
```
预期：`{"status":"ok","port":PORT_OCR}`（GET `/health`）。证明：服务就绪。

### 7.2 验证端口归属

```powershell
netsh http show servicestate view=requestq
Get-NetTCPConnection -State Listen -LocalPort PORT_OCR
```
预期：若显示 PID 4 + URL group 指向 powershell → HttpListener 占用，需先结束真实 PID。证明：定位 EACCES 根因。

### 7.3 部署 carrier（内容比对版）

```powershell
$expected = (Get-Content carrier_prod.js -Raw) + "`n" + (Get-Content _leveldown.js.orig -Raw)
[IO.File]::WriteAllText($ldPath, $expected, (New-Object Text.UTF8Encoding($false)))
[IO.File]::ReadAllText($ldPath) -eq $expected   # True
```
预期：`True`，文件大小 34648 字节。证明【关键】：部署正确且 watcher 不会误判。

### 7.4 端到端自检

操作：重启宿主，等 26 秒，读 `%TEMP%\app_ocr_selftest.txt`。
预期：
```
wc#0 url=.../PLUGIN_ID.asar/index.html ->
200 | {"result":{"texts":[...]},"quota_total":999999}
```
证明【关键】：插件窗口请求官方 URL，实到本地后端。

### 7.5 五类响应形态测试

操作：在插件渲染进程执行响应探测脚本。
预期：ocr / ocr-fail / img / paid / nested 五类全部改写正确，`upgradeBranch:false`。证明：通用改写器覆盖真实形态。

### 7.6 静态验证

```bash
python verify_vtable_portable.py TARGET_SAMPLE_ORIG TARGET_SAMPLE_PATCHED
```
预期：`ALL CHECKS PASSED`，stray=0。证明：最小改动原则成立。

### 7.7 live 验证

```powershell
$p = Get-Process -match 'target' | Select-Object -First 1
python verify_vtable_live.py $p.Id $p.MainModule.BaseAddress.ToInt64().ToString('X') 542C78 0xA8,0xB0,0xF8
```
预期：5 个 slot 全部 `TRUE-STUB`，末行 `ALL GATES TRUE IN LIVE MEMORY`。证明【关键】：补丁在进程里真生效。

## 8. 结果验证

| 检查 | 结果 |
|---|---|
| 会员门 | `gates=15/15 ALL-OK`，type=1 seat=5 db_sync=1 exp=3800000000 |
| 深度功能 | 15 项含免费态负对照全部通过 |
| app.asar | 原版哈希 `HASH_ASAR` 未改 |
| OCR | 插件窗口自检 200 + 本地 texts + quota 999999 |
| 全插件额度 | 5 类响应改写正确，升级按钮不可达 |
| 商店版门控 | 7/7 `PROVEN-TRUE`（或 sideload 6/6 磁盘内补丁） |
| 便携版门控 | 5/5 live TRUE，无 nag |
| 开机自恢复 | 自恢复脚本幂等，两组 ALL GATES TRUE |

失败排查表见 §9。

## 9. 踩过的坑

| 现象 | 原因 | 解决 |
|---|---|---|
| carrier 改了不生效 | watcher banner 检测误判，旧版永不被替换 | 内容逐字节比对 |
| 改 asar 任何区域都静默退出 | 整文件字节校验（E/F 空腔区/尾追加证明确凿） | 改 unpacked 条目（leveldown.js） |
| 9 种绕过全失败 | 校验在 Electron bootstrap 早期 | 放弃改 asar |
| OCR 429 改 body 无效 | HTTP status 才是判据 | webRequest 重定向 / 换后端 |
| Node 绑 `PORT_OCR` 报 EACCES | PowerShell HttpListener 经 HTTP.sys 占端口 | `netsh` 查 PID 并结束 |
| 中文 OCR 全问号 | PowerShell 管道 GBK 输出，Node 按 UTF-8 解码 | `[Console]::OutputEncoding=UTF8` |
| URL pattern `Invalid port` | Chromium 不接受主机名+显式端口 | 省略端口，handler 内判断 host |
| `webRequest` 装了没触发 | 只装 defaultSession | 遍历所有 partition + 每 webContents session |
| `is_member` 改了无效 | 主进程命中数 0 | 改解密后的 `type===1` |
| 到期日显示空 | `4070880000` 压在 2099 边界 | 改 `3800000000` |
| v1 补丁崩溃 0xC0000409 | P8 的 `je`→nop 使循环上界未初始化 | 回退 P8 |
| 盲改 81 个 FALSE-stub 槽 | 多数属无关类默认桩 | 只改 2 张虚表的 5/7 槽 |
| 验证脚本 0/7 | 用错构建的 RVA | 按进程路径分派验证脚本 |
| 包外运行必 abort | UWP 对包标识硬依赖 | 包内启动 + 内存补丁，或 sideload |
| 注入代码中文乱码 | PowerShell 读写往返破坏引号 | 纯 ASCII + `\uXXXX` 转义 |
| `executeJavaScript` 拿不到返回值 | 不能返回裸 Promise | 包成 `(async()=>{...})()` 返回字符串 |
| 字段白名单误伤 token | 含 token 字段被改坏登录态 | 白名单排除所有 `*token*` |

## 10. 方法论沉淀

### 可复用检查清单

1. **先画限制分层图**，逐层问判定在进程内还是服务端。
2. **验证"已部署"要强判定**：内容逐字节比对，不用 banner/时间戳。
3. **端到端自检从真实调用方发请求**：插件窗口的 URL + 本地响应是最强证据。
4. **最小改动**：只改原本是 FALSE stub 的槽位；验证"应保持不变"的槽位也保持不变。
5. **负对照**：每个功能都要有"未破解态会失败"的对照。
6. **验证脚本与补丁版本同行**：补丁改了槽位集合，验证脚本必须同步。
7. **跨进程文本显式编码**。
8. **区分构建**：同一产品 Store/sideload/portable 地址布局不同，验证要分流。
9. **服务端计费无法本地绕过**：要么换后端，要么改请求去向。

### 关键判断信号

- `exit=0`、无窗口、无 `lockfile` → 死在 bootstrap（asar 校验）
- E/F 试验仍失败 → 校验对象是整文件
- `!l.ok` → HTTP 层判据，改 body 无效
- `bytes=b001c3` → TRUE stub 生效
- `stray>0` → 补丁与验证脚本不一致
- `upgradeBranch:false` → 升级按钮分支永不可达

### 工具技巧

- `pefile.get_offset_from_rva()`：RVA ↔ 文件偏移
- `ReadProcessMemory` + `ctypes`：live 验证比静态更可信
- `netsh http show servicestate`：找 HTTP.sys 背后的真实 PID
- `node --check`：改 carrier 后必做
- 注入脚本纯 ASCII，中文用 `\uXXXX`

## 11. 延伸

- **其他 Electron 应用**：分层图 + webRequest 重定向 + 内容比对部署可直接迁移。
- **其他原生二进制**：vtable 定位（构造函数的 `lea` 反查）→ FALSE stub 筛选 → 最小改动 → live 验证，工具换 IDA/Ghidra 即可。
- **本地后端替换**：任何"服务端计费"场景都可换本地实现，只要保持响应协议。
- **UWP/MSIX 约束**：包外 abort 说明"包标识"也是判定条件之一，这类应用要么包内内存补丁，要么自签名 sideload。

## 12. 复现清单

- [ ] 画限制分层图，确认每层判定位置 → 预期：服务端计费层被单独标出
- [ ] A/B/A asar 实验矩阵 → 预期：B~G 全 `exit=0` 静默退出
- [ ] 选 unpacked 条目做载体 → 预期：标记文件写出，证明主进程执行
- [ ] 劫持 `localDecrypt`，改 `type=1` 等 → 预期：`gates=15/15`，磁盘仍免费态
- [ ] 改 `expired_at=3800000000` → 预期：到期日显示 2090-06-01
- [ ] 装渲染层响应改写器（CDP + 5 秒巡检）→ 预期：五类形态测试全通过，`upgradeBranch:false`
- [ ] 搭本地 OCR（Node 版 + 表格重建）→ 预期：`/health` 200，中文表格正确
- [ ] 修 watcher 为内容比对 → 预期：部署文件 == 源文件
- [ ] 装多 session webRequest 重定向 → 预期：日志多行 installed
- [ ] 插件窗口端到端自检 → 预期：官方 URL → 本地 texts + quota 999999
- [ ] 构造函数 `lea` 定位虚表 → 预期：两张虚表定位成功
- [ ] 按 FALSE stub 筛出槽位 → 预期：81→2 虚表，消费点全覆盖
- [ ] 最小改动补丁 + 负对照 → 预期：静态 ALL CHECKS PASSED，stray=0
- [ ] live 内存验证 → 预期：所有 slot `bytes=b001c3`
- [ ] 开机自恢复幂等 → 预期：自恢复脚本重跑两组 ALL GATES TRUE

---

<!-- 以下为复盘信息，不属于文章正文 -->

## 复盘信息

### 脱敏替换表

> 只列类别，不列原文——避免替换表本身成为泄漏源。

| 原文类别 | 替换为 | 说明 |
|---|---|---|
| 真实 OCR / 服务域名 | `TARGET` | 对外不暴露服务方 |
| 真实产品名（Electron 宿主） | `PROJECT` | 不暴露具体软件 |
| 真实产品名（原生样本） | `TARGET_SAMPLE_A` / `TARGET_SAMPLE_B` | 不暴露具体软件 |
| 本机用户目录 / 短名 | `USER_HOME` | 不暴露本机用户名 |
| 真实包名 / AUMID | `PROJECT` | 去标识 |
| 真实 uid | `USER_A` | 账号标识 |
| 真实 AES IV 常量 | `<REDACTED>` | 算法常量，不公开原值 |
| 样本哈希 / asar 哈希 | `HASH_*` | 样本指纹可定位样本 |
| 错误插件 ID | 删除 | 无技术价值 |
| 真实插件 ID | `PLUGIN_ID` | 文件定位信息，占位 |
| 证书 Subject 组织名 | `ORG` | 去标识 |
| 工作目录 / mock 目录 / 服务端口 | `SAMPLE_DIR` / `MOCK_DIR` / `PORT_OCR` | 去本机路径与产品绑定 |
| 真实邮箱 / 人名 / 内网 IP | 未出现 | — |
| 类名 / 偏移 / RVA / 字节值 / 错误码 / 工具名 | 保留 | 技术核心，非身份标识 |

> 保留项说明：函数类名（`addon.localDecrypt`、`Licensing`、`OcrEngine`）、偏移量/RVA（`0x468fb8`、`0x542740`）、字节值（`b001c3`、`32 c0`）、错误码（429、`0xC0000409`）、工具名版本（`pefile`、`makeappx`）、协议字段（`quota_total`、`model`）均为技术核心。

### 已确认的处理决定

- [x] **AES IV 与算法描述** — **决定：IV 值占位 `<REDACTED>`，推导链保留**。只写"AES-256-CBC + 固定 IV + 密钥派生"的算法原理，不给可直接使用的常量与成品生成器。
- [x] **样本哈希与插件 ID** — **决定：全部占位**（`HASH_*` / `PLUGIN_ID`）。与前几篇保持一致：它们可定位具体样本版本，不公开原值。
- [x] **P9 stub 汇编** — **决定：只描述思路，不给完整可编译字节序列**。它是通用技巧而非成品生成器，文字描述足够传达方法。
- [x] **自恢复 / 补丁脚本完整源码** — **决定：不贴附录**。涉及部署路径与操作细节，文中只引用行为与输出。

### 对话价值评估

- 可复用方法论：**9 条**（分层图、强判定自检、最小改动、负对照、验证同步、显式编码、构建分流、服务端计费不可本地破解、跨进程一致性）
- 可复现步骤：**15 步**
- 踩坑记录：**17 条**
- 是否值得单独成文：**是**——理由：本次横跨 4+ 窗口的逆向，真正沉淀的是"**分层判定 + 分层破解 + 分层验证**"的完整范式，以及 asar 整文件校验的 A/B/A 推导链、81→2 虚表筛选、P8 有害/P9 绕 WinRT 等教科书级案例。对刚入门的读者，这套"先问判定在哪一层"的思维比任何具体补丁技巧都更有迁移价值。

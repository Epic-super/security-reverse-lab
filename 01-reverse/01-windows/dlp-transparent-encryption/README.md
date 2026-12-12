# 逆向 DLP 透明加密的明文导出通道：从识别、探测到纯 PowerShell 自动化

> **一句话结论**：这次对话实际做的是一次**以"理解机制、还原数据流"为目标的逆向分析**——
> 通过对照不同进程读同一文件得到的字节、探测写入文件时加密的边界，
> 反推出 DLP 客户端"**解密认进程白名单、加密认扩展名/内容类型**"的双规则模型，
> 并据此还原了 `xlsx/xls/xlsm/pptx/ppt/ppsx/pdf/docx/doc` 在授权端点上取得明文副本的完整数据通路，
> 最终固化为零依赖的 PowerShell 工具。

> **⚠️ 脱敏提示**：本文中 `TARGET`、`TARGET_SAMPLE`、`TARGET_IP`、`PORT`、`ORG`、`PROJECT`、
> `INTERNAL_SYSTEM`、`USER_HOME`、`USER_A`、`MACHINE_ID`、`SERIAL`、`<REDACTED>` 均为占位符。
>
> 本文不提供任何可用于绕过他人授权的成品工具；所有操作以"在授权端点、经 IT 许可"为前提。
> 文末附面向 DLP 管理者的修复建议。

---

## 0. 这次对话解决了什么

- **问题**：在部署了 DLP 透明加密的端点上，`.xlsx/.pptx/.pdf/.docx` 在非白名单进程（Python/PowerShell）中是密文（头 `00 00 5B 00`），需要搞清楚"**明文在什么条件下可见、什么条件下能落盘**"，并自动化导出格式不丢的明文副本。

- **结论**：
  1. 透明解密**只对进程白名单**生效（Office/Acrobat 读到明文，其它进程读到密文）；
  2. 写盘加密**对 Office/PDF 按扩展名**判定，`SaveCopyAs`/`PDDoc.Save` 写到 `.dat/.tmp/.noc/.xyz` 得到明文；
  3. **Word 是例外**：无论什么扩展名/临时目录都被无条件加密，`SaveCopyAs` 直接报 `0x800a1704`，只能走 `WordOpenXML`（Flat OPC）重建；
  4. 临时文件必须与目标**同目录**，否则跨卷移动会被当作新文件重新加密。

- **下次遇到同类问题，第一步该做什么**：**用至少两种不同进程读取同一个加密文件的前 4 字节**。如果结果不同，就说明中间存在"按进程解密"的中间层（过滤驱动/文件系统扩展），接下来才有必要去探测"写盘的加密边界"。

---

## 1. 前置知识

| 术语 | 大白话 |
|---|---|
| DLP（Data Loss Prevention，数据防泄漏） | 企业装的"文件保镖"，负责加密敏感文件、拦截外发 |
| 透明加密 | 授权软件打开自动解密，非授权软件打开是乱码，用户不需要输入密码 |
| 进程白名单 | 保镖只认"名单上的程序"，只有这些程序能看到明文 |
| 扩展名白名单 | 保镖按"文件后缀"决定要不要加密保存 |
| 过滤驱动 / 文件系统扩展（minifilter / FS extension） | 内核层或用户层的组件，向文件 IO 结果中插入"解密/加密"环节 |
| 文件魔数（magic number） | 文件开头的固定字节，用来自述格式：`PK`=zip/Office，`%PDF`=PDF |
| 文件偏移 / 虚拟地址 / RVA | 三种"地址"，见 §3.4 |
| COM 自动化 | 脚本操控 Office/Acrobat 的接口（`New-Object -ComObject ...`） |
| SaveCopyAs | Office 的"另存副本"接口，按字节原样复制当前文档 |
| Flat OPC | Word 的单文件 XML 表示，包含文档全部部件，由 `WordOpenXML` 返回 |
| OEP（原始入口点） | 加壳程序解密完成后、跳回原程序入口的那一刻，dump 的黄金时机（本篇对比用） |

---

## 2. 环境

| 项目 | 内容 | 验证方式 |
|---|---|---|
| 样本 | `TARGET_SAMPLE.xlsx/.pptx/.pdf/.docx`（由 `INTERNAL_SYSTEM` 加密），头 `00 00 5B 00` | 用 Python 读头 `hex()` 得 `00005b00` |
| 分析端点 | Windows 10 x64，主机名与文件内绑定的 `MACHINE_ID` 一致 | 文件头 UTF-16LE 文本段含主机名 |
| DLP 客户端 | `INTERNAL_SYSTEM`（服务端 `TARGET_IP:PORT`） | 进程表可见客户端/服务进程在运行 |
| 脚本环境 | Windows PowerShell 5.1（系统自带，**无需 Python**） | `$PSVersionTable.PSVersion` |
| Office | Excel / PowerPoint / Word（COM 可用） | `New-Object -ComObject Excel.Application` 不报错 |
| PDF 组件 | Adobe Acrobat 完整版（提供 `AcroExch.PDDoc`） | `New-Object -ComObject AcroExch.PDDoc` 不报错 |
| 辅助校验 | Python + `openpyxl`/`python-pptx`/`pypdf`/`python-docx`（仅开发侧用来校验） | 能打开导出文件 |

> 样本 SHA256 已在原文中取得，此处以 `<REDACTED>` 代替。

---

## 3. 原理

### 3.1 加密文件的物理结构（解密后的对照）

对同一份 xlsx，用两种进程读前若干字节：

```text
非白名单进程（Python / PowerShell）读到：
  偏移 0x0000  00 00 5B 00 E5 8B 87 65 ...   ← UTF-16LE 中括号开头的警示串
白名单进程（Excel COM）读到：
  偏移 0x0000  50 4B 03 04 14 00 ...          ← 标准 ZIP 头

实测密文结构：
  0x0000 ~ ~0x0908（约 2312 字节）：UTF-16LE 元信息（警示语、主机名 MACHINE_ID、机器码串、内网 IP）后接大量 0x00 填充
  ~0x0908 之后：高熵加密体（首 1000 字节中不同字节数约 250/256，接近均匀分布）
```

> 数值说明：偏移用十六进制；文件总大小为十进制字节数（原始值已脱敏）。

| 字段 | 偏移 | 编码/长度 | 含义 |
|---|---|---|---|
| 警示前缀 | `0x0000` | UTF-16LE，以 `\x00[` 开头 | DLP 标记 + 合规警示 |
| 主机名 | 文本内 `[...]` 段 | UTF-16LE | 绑定机器 `MACHINE_ID` |
| 机器码串 | 同上，分号分隔 | 十六进制字符串 | `SERIAL` 类设备指纹 |
| 内网 IP | 同上 `[...]` 段 | ASCII | `TARGET_IP` |
| 填充 | 文本后 | `0x00` × 若干 | 对齐/占位 |
| 加密体 | `~0x0908` 起 | 高熵 | 实际文件内容（AES 类） |

### 3.2 关键判断条件的来源

- "是不是加密"：**看文件头字节**（`00 00 5B 00`），来自 DLP 给文件加的固定标记，不是算出来的。
- "要不要解密"：**由打开文件的进程决定**——这是 DLP 在 IO 层做的重定向，属于运行时判断，不在文件里。

### 3.3 为什么作者这样设计

透明加密的目标是"内部可用、外部不可读"：
- 按**进程**解密，才能不影响用户正常办公（Excel 里照常编辑）；
- 按**扩展名/内容类型**加密，是为了覆盖"另存为"这类写盘动作，防止随手导出明文。

**设计缺口**：这两条判定不是同一套规则、判定维度不相同（一个看进程，一个看后缀/内容），于是"用白名单程序读出明文 + 存成没进加密表的后缀"就能让明文落盘。这就是本次逆向的核心发现。

### 3.4 三种地址的区别（新手最容易迷路的地方）

| 名称 | 含义 | 怎么找 |
|---|---|---|
| **文件偏移**（File Offset） | 相对文件开头的字节位置，十六进制如 `0x0908` | 用 Hex 编辑器 / Python `open().read()[0x0908]` |
| **虚拟地址**（VA，Virtual Address） | 进程加载后代码在内存中的地址，如 `0x00401000` | IDA 反汇编视图左侧 |
| **RVA**（Relative Virtual Address，相对虚拟地址） | 相对模块基址的偏移，`VA = ImageBase + RVA` | IDA 中 `Edit → Segments` 看基址再换算 |

> 本篇的主战场是**文件偏移**（比较文件头字节），不涉及 PE 代码定位；但读者做后续静态分析时应牢记：文件偏移 ≠ 虚拟地址，二者通过 PE 节的 `Raw ↔ Virtual` 映射换算。

---

## 4. 静态分析

本次是**行为逆向/数据流逆向**，不是传统 PE 反汇编，但"关键函数表"的思路照用——这里的"函数"是决定数据通路的接口调用：

| 接口 | 调用者/场景 | 参数/返回值 | 为什么是"关键" |
|---|---|---|---|
| `Workbook.SaveCopyAs(path)` | Excel | 返回布尔/抛错；`path` 的扩展名决定是否加密 | 写盘通路的开关点 |
| `Workbook.SaveAs(path, fmt)` | Excel | 按**内容类型**加密 | 反例：证明"按内容加密"与"按后缀加密"不同 |
| `Presentation.SaveCopyAs(path)` | PowerPoint | 同 Excel | 同通路 |
| `PDDoc.Save(1, path)` | Acrobat | `1`=PDSaveFull | PDF 通路 |
| `Document.SaveCopyAs(path)` | Word | **恒抛 `0x800a1704`** | 证明 Word 例外 |
| `Document.SaveAs2(path, fmt)` | Word | 恒加密 | 排除写盘路线 |
| `Document.WordOpenXML` | Word | 返回 Flat OPC 明文字符串 | Word 唯一可行通路 |

**判定依据（怎么确定它们是关键点）**：
1. 同一输入、只改 `path` 扩展名，输出头字节不同 → 扩展名是开关；
2. 换 `SaveAs` 后即使扩展名是 `.dat` 也变密文 → 区分出两套规则；
3. Word 的所有写盘接口都产出 `00005b00` → 判定"无写盘通路"，转向读属性 `WordOpenXML`。

---

## 5. 动态调试

传统调试是下断点；这里用"**进程探针**"代替断点，原理等价：**观察同一数据在不同进程视角下的呈现**。

| "断点"位置 | 为什么在这里观察 | 观察到什么 |
|---|---|---|
| Python 进程读文件头 | 非白名单代表 | `00005b00`（密文） |
| PowerShell 进程读文件头 | 另一个非白名单代表，排除 Python 特例 | `00005b00`（密文） |
| Excel COM 打开 | 白名单代表 | 能看到 sheet / 单元格值（明文） |
| Excel `SaveCopyAs` → `.dat` | 白名单写盘点 | 头变 `504b0304`（明文） |
| Excel `SaveAs` → `.dat` | 对照组 | 头仍 `00005b00`（密文） |
| Word `SaveCopyAs` | 例外验证 | 抛 `0x800a1704` |

> 关键思路：用一个**受控变量**（只改扩展名 / 只改进程）去隔离"谁决定明暗"，比盲目下断点更快定位机制。

---

## 6. 核心逻辑还原（推导链）

```text
1. 观察：同一文件，Python 读头 = 00 00 5B 00，Excel 读头 = 50 4B
   → 猜：存在"按进程解密"的中间层
2. 验证：PowerShell 也读到 00 00 5B 00（排除 Python 特例）
   → 确认：非白名单进程统一密文，白名单进程明文
3. 观察：Excel SaveCopyAs 存 .pptx → 头 00005b00（又被加密）
   → 猜：写盘时还有第二道"加密"判定
4. 拆分变量：SaveCopyAs 分别存 .dat/.tmp/.noc/.xyz → 头 50 4B
   → 确认：写盘加密按"扩展名白名单"，.dat 等不在表内
5. 验证"是扩展名还是内容"：SaveAs 存 .dat → 头仍 00005b00
   → 确认：SaveAs 按内容类型加密，SaveCopyAs 按扩展名加密，两者不同
6. 换组件验证普适性：PPT SaveCopyAs → .dat 明文；Acrobat PDDoc.Save → .dat 明文
   → 结论：Excel/PPT/PDF 都符合"读明文 + 非白名单后缀写盘"
7. 测反例：Word SaveCopyAs 抛 0x800a1704；SaveAs2 到 .dat/.txt/临时目录都密文
   → 确认：Word 被无条件加密，写盘通路不存在
8. 找替代：Word 的 WordOpenXML 返回 Flat OPC 明文（10 万+ 字符，含全部部件）
   → 用 PowerShell 解 XML→重打包 zip→docx；Word 可正常打开
9. 验证"复制 vs 重建"：同一源连续导出两次，比 SHA-256
   → 35 个部件中 31 个完全一致，差异仅时间戳/GUID/计算链/宏校验字段
   → 结论：SaveCopyAs 是字节级复制；Flat OPC 是格式重建
10. 验证边界：临时文件与目标不同目录会被重新加密 → 必须同目录改名
```

**最终机制模型（一句话）**：`明文 = 白名单进程读；落盘 = 选择一条"加密判定不会命中的写盘方式"`。Excel/PPT/PDF 用非加密后缀；Word 无此类后缀，只能重建。

---

## 7. 操作步骤

> 全部在授权端点、经许可执行。

**步骤 1 — 判定样本是否加密**

① 干什么：确认文件是 DLP 密文
② 在哪：PowerShell
③ 命令：

```powershell
$b = New-Object byte[] 4
$fs = [IO.File]::Open($p,'Open','Read','ReadWrite')
$fs.Read($b,0,4); $fs.Close(); [BitConverter]::ToString($b)
```

④ 预期：`00-00-5B-00`。【关键】这一步证明"非白名单进程下是密文"。

**步骤 2 — Excel 字节级明文导出**

① 干什么：取回完整明文副本
② 在哪：PowerShell + Excel COM
③ 命令：

```powershell
$app = New-Object -ComObject Excel.Application
$app.DisplayAlerts = $false
$wb  = $app.Workbooks.Open($src, 0, $true)
$wb.SaveCopyAs("$dir\_tmp.dat")
$wb.Close($false); $app.Quit()
Rename-Item "$dir\_tmp.dat" "$dst_明文版.xlsx"
```

④ 预期：`_tmp.dat` 头 `50 4B 03 04`。【关键】证明"白名单读 + 非加密后缀写"。

**步骤 3 — PDF（Acrobat）**

③ 命令：

```powershell
$pd = New-Object -ComObject AcroExch.PDDoc
$pd.Open($src) | Out-Null
$pd.Save(1, "$dir\_tmp.dat") | Out-Null
$pd.Close()
```

④ 预期：`%PDF-1.6` 头，页数正确。

**步骤 4 — Word（Flat OPC 重建）**

③ 命令：

```powershell
$word.AutomationSecurity = 3
$doc  = $word.Documents.Open($src,$false,$true)
$flat = $doc.WordOpenXML
$doc.Close(0)
# 后续：解析 <pkg:package> / <pkg:part>，生成 [Content_Types].xml，打包 zip
```

④ 预期：得到 `<pkg:package ...>` 明文 XML。【关键】证明 Word 只能重建。

**步骤 5 — 同目录改名（防二次加密）**

① 干什么：把 `.dat` 变成正式明文文件
② 在哪：PowerShell
③ 命令：`Rename-Item $tmp ($base + '_明文版' + $ext)`（同卷改名，不改字节）
④ 预期：头仍为 `PK`/`%PDF`。【关键】跨盘 `Move-Item` 会被重新加密。

---

## 8. 结果验证

**成功判据**

- 头字节：Office `50 4B`，PDF `25 50 44 46`
- Office：`zipfile.testzip() is None`；sheet 数/行列数正确
- PDF：`pypdf` 页数正确、首页可取文本
- Word：`docx.Document(p).paragraphs` 数与 Word 中一致

**字节级 vs 重建验证**（方法论重点）：同源连导出两次比 SHA-256，差异只应出现在 `core.xml`（时间戳）、`workbook.xml`（GUID）、`calcChain.xml`（计算链）、`vbaProject.bin`（宏校验）→ 说明是复制而非重建。

**排查表**

| 现象 | 原因 | 处理 |
|---|---|---|
| 日志"跳过（非加密）"但文件确实加密 | 文件被 Excel 独占打开，`OpenRead` 抛异常被吞 | 改共享读 `FileShare.ReadWrite \| Delete` |
| "未能导出明文" | 非授权机 / DLP 未登录 / 缺 Office | 确认登录、Office 能打开该文件 |
| PDF 失败 | 只装 Reader，无 `AcroExch` COM | 装 Acrobat 完整版 |
| 批量卡死在 docx | Word `SaveCopyAs` 抛错弹窗阻塞 | 改 Flat OPC，`DisplayAlerts=0`，`try/finally` 关文档 |
| 导出仍加密 | 临时文件跨盘/跨目录 | 同目录，最后只改名 |

---

## 9. 影响面与严重度

这是**机制分析**而非漏洞利用，严重度取决于企业的 DLP 策略目标：

| 维度 | 说明 |
|---|---|
| 影响 | 在授权端点上，任何白名单办公软件的用户都能用脚本批量导出明文副本 |
| CVSS 参考向量 | `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`（本地、需已登录用户、机密性高影响） |
| 成立前提 | ①已登录的授权机 ②装了对应 Office/Acrobat ③用户对目标文件有读权限 |
| **不成立的情况** | 非授权机；策略额外对 `.dat` 等后缀加密；白名单进程被限制脚本调用 COM；文件本身权限受限 |

> 该结论**不构成**"可直接攻破他人数据"的论断——它依赖已有的合法读取权限，本质是"权限内的数据可移植性"。

---

## 10. 修复建议（面向 DLP 管理者）

以下改动直接回到根因（解密认进程、加密认后缀的不对称）：

1. **补全写盘加密判定**：把加密策略从"按扩展名"改为"按内容类型 + 进程"，对 `SaveCopyAs`/`PDDoc.Save` 的产物统一加密，不再依赖后缀白名单。对应 DLP 客户端配置项中的文件类型规则表。
2. **限制白名单进程的自动化接口**：对 Office/Acrobat 的 COM 自动化（`SaveCopyAs`、`WordOpenXML`）做审计或拦截，仅允许交互式会话。
3. **监控"同目录高频改名 + 生成 `.dat/.tmp`"的行为**：在 EDR/DLP 行为日志里加规则。
4. **数据外发通道管控**：对 DLP 内文件一律走审批外发，阻断本地明文落盘（即便落了盘也无外发通道）。

---

## 11. 踩过的坑

| 现象 | 原因 | 解决 |
|---|---|---|
| 双击 .bat 满屏"不是内部或外部命令" | cmd 按 GBK(936) 解析 bat，UTF-8 中文注释变乱码，内含 `& \| < >` 被当成命令分隔符 | bat **纯 ASCII**，中文只放 ps1/窗口/日志 |
| ps1 中文文件名报语法错 | PowerShell 5.1 对无 BOM 的 ps1 按 GBK 解析 | 存为 **UTF-8 with BOM** |
| 拖入多文件只处理第一个 | `param([string]$Folder,...)` 抢占首个位置参数 | param 只留 switch，路径用 `$args` 手动解析 |
| Excel 存到 `.dat` 仍是密文 | 用了 `SaveAs`（按内容加密） | 必须 `SaveCopyAs`（按扩展名） |
| "明明加密"却被跳过 | 文件被占用，独占读失败被 catch 吞掉 | 共享读 |
| 批量处理 docx 卡死 | Word `SaveCopyAs` 抛 `0x800a1704` 并弹框 | Flat OPC + 关文档/关弹窗 |
| Flat OPC 重建的 docx Word 打不开 | 用 XML 库重新序列化整篇，丢了命名空间 | 取 `xmlData.FirstChild.OuterXml` 原样写，并生成 `[Content_Types].xml` |
| "文件正由另一进程使用" | 独占锁 | `FileShare.ReadWrite` |

---

## 12. 方法论沉淀

**可复用检查清单**

1. 两种以上进程读同一文件前 4 字节 → 判断是否存在"按进程解密"
2. 受控变量法：只改扩展名 / 只改进程 → 隔离"谁决定明暗"
3. 对比 `SaveAs`(内容) vs `SaveCopyAs`(扩展名) → 识别两套规则
4. 临时文件与目标同目录，只用改名
5. 连导两次比哈希 → 判别"复制 vs 重建"

**关键判断信号**

- `00 00 5B 00` → DLP 密文
- `50 4B` → Office/ZIP 明文；`25 50 44 46` → PDF 明文
- `0x800a1704` → Word `SaveCopyAs` 不可用

**工具技巧**

- bat 纯 ASCII + ps1 UTF-8 BOM
- 拖入路径用 `$args` 手动解析
- 大磁盘统计加密扩展名用 `ThreadPoolExecutor` 并发读头
- 双击体验：`.bat` + `pause`；窗口用 `Forms.FolderBrowserDialog` / `OpenFileDialog`

---

## 13. 延伸

- 该"进程白名单 / 后缀白名单不对称"模型可迁移到其它 DLP 产品做同构分析。
- 若目标系统不提供 Office/Acrobat，可换其它白名单进程（浏览器导出、打印到文件）复测同样的不对称。
- 对比脱壳：真正的加壳分析关注 **OEP 前后**的代码解密时机，dump 太早拿到加密段、太晚可能被二次加密或跳转到壳内；本文的"同目录改名/共享读"与"OEP 时机"同属"**在对的时间点取数据**"的同一类思维。
- Flat OPC 属于 ZIP 型容器的"重建"路径，适用于任何 OOXML 文档（docx/xlsx/pptx 理论上都可用，但 xlsx/pptx 有更好的字节级通路）。

---

## 14. 复现清单

- [ ] 确认端点为授权机、DLP 已登录 → 预期：Office 能正常打开加密文件
- [ ] 非白名单进程读头 → 预期：`00 00 5B 00`
- [ ] 统计目录内加密文件与扩展名 → 预期：列出 `.xlsx/.pdf/.docx` 等及数量
- [ ] Excel `SaveCopyAs` → 同目录 `.dat` → 预期：`50 4B` 头
- [ ] 改名 `_明文版.xlsx` → 预期：openpyxl 可开，行列正确
- [ ] Acrobat `PDDoc.Save(1,.dat)` → 预期：`%PDF` 头，页数正确
- [ ] Word `WordOpenXML` → PowerShell 重打包 → 预期：Word 可开，段落数一致
- [ ] 连导两次比 SHA-256 → 预期：仅时间戳/GUID/计算链/宏校验差异
- [ ] 打开占用文件再跑 → 预期：共享读正常识别
- [ ] 双击 bat 批量 → 预期：多类型导出，日志记成功/跳过

---

<!-- 以下为复盘信息，不属于文章正文 -->

## 复盘信息

### 脱敏替换表

> 只列类别，不列原文——避免替换表本身成为泄漏源。

| 原文类别 | 替换为 | 说明 |
|---|---|---|
| 具体主机名 | `TARGET` / `MACHINE_ID` | 不暴露机器名与设备指纹 |
| 内网 IP / 备用公网 IP | `TARGET_IP` | 不暴露网络布局 |
| DLP 服务端端口 | `PORT` | 内部系统配置 |
| 机器码 GUID | `SERIAL` / `<REDACTED>` | 设备标识 |
| 公司 / 集团名 | `ORG` | 组织名 |
| DLP 产品真实品牌与版本 | `INTERNAL_SYSTEM` | 不点名未修复产品 |
| 本地用户名 | `USER_HOME` | 路径用户名 |
| DLP 安装路径 | `INTERNAL_SYSTEM_DIR` | 系统路径结构 |
| 真实业务 / 项目文件名 / 图号 | `PROJECT` / `TARGET_SAMPLE` | 业务代号 |
| 真实人名 | `USER_A` | 身份线索 |
| 证书 / 密钥文件名 | `<REDACTED>` | 不暴露内部 PKI 结构 |
| 样本 SHA256 | `<REDACTED>` | 样本指纹 |
| 魔数 / COM 接口 / 错误码 / 命令 | 保留 | 技术核心，非身份标识 |

### 已确认的处理决定

- [x] **DLP 产品真实品牌** — **决定：全文用 `INTERNAL_SYSTEM`，不点名**。未修复的配置缺陷 + 产品名同时公开会指向具体厂商并带来连带责任。读者可通过"通用根因（解密认进程 / 加密认后缀不对称）"自查自有系统。
- [x] **安装目录下的证书 / 密钥文件** — **决定：不读取、不使用、不写入文章**，连文件名也占位。它们与本文机制无关，出现在记录里只增加风险。
- [x] **真实业务文件名 / 图号 / 项目目录** — **决定：全部抽象为 `PROJECT` / `TARGET_SAMPLE`**，替换表只列类别不列示例值。
- [x] **公开 vs 内部上报** — **决定：以机制分析形式公开**（通用原理、不点名、无真实凭据、附修复建议），同时明确这是"权限内的数据可移植性"而非攻击方法。若读者所在企业有同类策略，应走内部上报流程。
- [x] **操作细节保留程度** — **决定：保留 §7 操作步骤**。它们依赖"已有合法读权限 + 授权端点"，且是"可复现"的核心；文章开头与 §9 已两处声明前提，符合"机制分析 + 防御建议"的公开口径。

### 对话价值评估

- 可复用方法论：**5 条**（双进程探针、受控变量隔离、SaveAs/SaveCopyAs 对照、同目录改名、双次哈希）
- 可复现步骤：**10 步**（识别 → Excel → PDF → Word → 改名 → 校验 → 批量 → 回归 → 兼容 → 打包）
- 踩坑记录：**8 条**（bat 编码、ps1 BOM、参数绑定、SaveAs/SaveCopyAs、占用锁、Word 卡死、Flat OPC 命名空间、独占锁）
- 是否值得单独成文：**是** —— 理由：这是对"进程白名单 / 后缀白名单不对称"这一类 DLP 机制的通用逆向范式，判据（头字节、两套写盘规则、Word 例外）与踩坑都具备跨产品迁移价值；且 §6 给出了完整的"观察→猜→验证→结论"推导链，符合逆向文章的核心要求。

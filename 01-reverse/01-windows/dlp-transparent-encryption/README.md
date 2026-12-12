# 企业 DLP 透明加密：本地明文导出机制分析与工具化实践

> **一句话结论**：通过实测发现，DLP 客户端按"进程白名单解密 + 扩展名白名单加密"两套规则工作；
> 借助 Office/Acrobat COM 读取明文，再把文件写到非白名单扩展名，即可导出明文版，
> 并可工具化处理 xlsx、xls、xlsm、pptx、ppt、ppsx、pdf、docx、doc。

> **⚠️ 脱敏提示**：本文中 `TARGET`、`TARGET_IP`、`PORT`、`USER_HOME`、`ORG`、`PROJECT`、
> `INTERNAL_SYSTEM`、`USER_A`、`INTERNAL_SYSTEM_DIR`、`<REDACTED>` 均为占位符。
>
> 本文讨论的是**在企业授权的受控端点、经 IT 许可**的前提下进行的数据可移植性分析与自动化工具开发，
> 面向 DLP 管理者给出修复建议，不提供可直接滥用的成品工具。

---

## 0. 这次对话解决了什么

- **问题**：企业端点部署了 DLP 透明加密后，`.xlsx/.pptx/.pdf/.docx` 等文件在非白名单进程（如 Python、PowerShell）中读到的是密文（文件头 `00 00 5B 00`），需要在授权机器上、自动化地还原为明文，且格式不丢。

- **结论**：DLP 的透明解密**只对进程白名单生效**，写盘加密**按扩展名白名单**。两者规则不对称，就产生了"读明文 → 写非白名单扩展名 → 改名回来"的可行路径；不同 Office 组件的写盘策略不同（Excel/PPT/PDF 按扩展名，Word 无条件加密），需分别处理。

- **下次遇到同类问题，第一步该做什么**：先用不同进程读同一个加密文件的**前 4 字节**，确认"哪些进程看到的是明文"；再测"同一进程把内容写到不同扩展名时是否被加密"。这两个实验就能画出 DLP 的解密/加密边界。

---

## 1. 前置知识

| 术语 | 大白话解释 |
|---|---|
| DLP（Data Loss Prevention，数据防泄漏） | 企业装的"文件保镖"，加密敏感文件、限制外发 |
| 透明加密 | 你不需要输密码，授权软件打开自动解密，非授权软件打开是乱码 |
| 进程白名单 | 保镖只认"名单上的程序"，只有它们能看到明文 |
| 扩展名白名单 | 保镖按"文件后缀"决定要不要加密保存 |
| 文件魔数（magic number） | 文件开头的几个固定字节，用来说明"我是什么格式"，如 `PK` 表示 zip/Office、`%PDF` 表示 PDF |
| COM 自动化 | Windows 下让脚本操控 Office/Acrobat 的接口（`New-Object -ComObject Excel.Application`） |
| SaveCopyAs | Office 的"另存副本"接口，按字节原样复制当前文档 |
| Flat OPC | Word 的一种单文件 XML 表示法，包含文档全部部件（样式、图片等），由 `WordOpenXML` 属性返回 |
| 回环（round-trip） | 把内容读出来再写回去，检查是否与原来一致的过程 |

---

## 2. 环境

| 项目 | 内容 |
|---|---|
| 系统 | Windows 10 x64（`TARGET` 端点），主机名为 DLP 绑定机 |
| DLP 客户端 | `INTERNAL_SYSTEM`（企业内网服务端 `TARGET_IP:PORT` 策略下发） |
| 脚本环境 | Windows PowerShell 5.1（系统自带，**无需 Python**） |
| Office | Microsoft Excel / PowerPoint / Word（COM 可用） |
| PDF 组件 | Adobe Acrobat 完整版（提供 `AcroExch.PDDoc` COM；Reader 不提供） |
| 加密文件特征 | 文件头 `00 00 5B 00` + UTF-16LE 的警示文本 |
| 验证方式 | 输出文件头应为 `PK`（Office）或 `%PDF`（PDF）；用 `zipfile.testzip()` / `pypdf` 校验结构完整 |

---

## 3. 原理

### 3.1 加密文件的物理结构

对同一份 xlsx 观察不同进程读到的字节：

```text
Python/PowerShell 读到（密文）：
  00 00 5B 00 E5 8B 87 65 ...        ← 偏移 0 起是 UTF-16LE 的警示串
Office 读到（明文）：
  50 4B 03 04 14 00 ...               ← 标准 ZIP 头

密文结构（实测）：头部 ~2312 字节为元信息（主机名、机器码、IP），其后为高熵加密体。
```

**判据**：同一文件、不同进程读到的前 4 字节不同 → 说明中间有一层"按进程"解密的重定向（DLP 的过滤驱动 / 文件系统扩展）。

### 3.2 为什么"读明文 → 写 .dat"能绕过

DLP 的两套规则并不对称：

| 行为 | 规则 | 实测结果 |
|---|---|---|
| 白名单进程（Excel/PPT/Word/Acrobat）**读** | 透明解密 | 读到明文 ✅ |
| 非白名单进程（Python/PowerShell）**读** | 不处理 | 读到密文 |
| Excel `SaveCopyAs` → `.pptx/.xlsx` | 扩展名在加密表 | 被加密 |
| Excel `SaveCopyAs` → `.dat/.txt/.xyz` | 扩展名不在加密表 | **明文** ✅ |
| Excel `SaveAs` → `.dat` | 按**内容类型**加密 | 被加密 ❌ |
| Word `SaveAs2` → 任意扩展名 / 临时目录 | 按**内容类型**加密 | 被加密 ❌ |

根因一句话：**解密认"哪个程序在读"，加密认"存成什么后缀"**。两者不是同一套判定，于是"用白名单程序读出明文、存成没被加密的后缀"就能让明文落盘。

### 3.3 三种组件的差异（关键）

| 组件 | 可用导出接口 | 写 `.dat` 是否明文 | 结论 |
|---|---|---|---|
| Excel | `Workbook.SaveCopyAs` | 是 | 字节级原样导出 |
| PowerPoint | `Presentation.SaveCopyAs` | 是 | 字节级原样导出 |
| Acrobat | `PDDoc.Save(1, path)` | 是 | 字节级原样导出 |
| Word | `SaveCopyAs` 报 `0x800a1704`；`SaveAs2` 恒加密 | 否 | 只能走 Flat OPC 重建 |

Word 分支的实测错误：

```text
pywintypes.com_error: (-2146822396, 'OLE error 0x800a1704', ...)
```

> 注意：Excel 的 `SaveAs` 与 `SaveCopyAs` 表现不同——前者按内容类型加密，后者按扩展名。这是一个容易踩的坑（见第 9 节）。

### 3.4 临时文件必须与目标同目录

跨盘/跨目录"移动"文件时，DLP 视为"新建文件"并重新加密。因此临时 `.dat` 必须写在**目标同目录**，最后用 `Rename-Item` 纯改名（同一卷，不改内容）。

---

## 4. 怎么找到的

### 阶段 1：确认加密状态与类型

- **目的**：分清哪些文件被加密、哪些本来明文
- **命令**（Python 读文件头，自己写的脚本属非白名单进程，读到的是密文，正好用来判断）：
  ```python
  print(open(p,'rb').read(4).hex())
  ```
- **输出特征**：`00005b00` 为该 DLP 加密；`504b0304` 为 Office 明文；`25504446` 为 PDF 明文
- **判断**：文件头 `00 00 5B 00` 即目标

### 阶段 2：摸清 DLP 实际加密哪些扩展名

- **目的**：不要靠猜，直接统计真实分布
- **命令**：多线程遍历磁盘，统计加密文件的扩展名

  ```python
  # 伪代码：ThreadPoolExecutor 并发，open 读 4 字节比对 b'\x00\x00\x5b\x00'
  ```
- **输出特征**（某次实测，约 28 万文件中 1003 个加密）：
  ```text
  .xlsx  463   .pdf 386   .docx 80   .xls 21   .pptx 16   .csv 8 ...
  ```
- **判断**：PDF 是最大缺口；`.catpart`（CATIA）等**不在** DLP 范围，无需处理

### 阶段 3：定位白名单进程

- **目的**：找出"哪个程序能看到明文"
- **方法**：分别用 Python、PowerShell、Excel COM 打开同一文件，比较读到的内容
- **判断**：Office/Acrobat COM 能读到正常文档内容（页数、单元格值）→ 它们就是白名单进程

### 阶段 4：探测写盘加密边界

- **目的**：确定"存成什么后缀不加密"
- **命令**：`SaveCopyAs` 分别存成 `.dat/.tmp/.noc/.xyz`，每次读头
- **判断**：出现 `50 4B` / `25 50 44 46` 的那个后缀就是"逃生后缀"

---

## 5. 复现步骤

> 以下步骤均在**授权端点**、经 IT 许可后执行。

**步骤 1 — 识别加密文件**

① 目的：确认文件确实被 DLP 加密
② 位置：PowerShell
③ 命令：

```powershell
$b = New-Object byte[] 4
$fs = [IO.File]::Open($p, 'Open','Read','ReadWrite')
$fs.Read($b,0,4); $fs.Close(); [BitConverter]::ToString($b)
```

④ 预期：`00-00-5B-00`；这步证明"该文件在非白名单进程下是密文"。

**步骤 2 — 用 Excel 导出字节级明文**

① 目的：拿回明文副本
② 位置：PowerShell + Excel COM
③ 命令：

```powershell
$app = New-Object -ComObject Excel.Application
$app.DisplayAlerts = $false
$wb  = $app.Workbooks.Open($src, 0, $true)      # UpdateLinks=0, ReadOnly
$wb.SaveCopyAs("$dir\_tmp.dat")                  # 关键：.dat 不在加密表
$wb.Close($false); $app.Quit()
Rename-Item "$dir\_tmp.dat" "$base_明文版.xlsx"   # 同目录改名
```

④ 预期：`_tmp.dat` 头部为 `50 4B 03 04`；这步证明"白名单进程读明文 + 非加密后缀写盘"路径成立。

**步骤 3 — PDF（Acrobat）**

③ 命令：

```powershell
$pd = New-Object -ComObject AcroExch.PDDoc
$pd.Open($src) | Out-Null
$pd.Save(1, "$dir\_tmp.dat") | Out-Null   # PDSaveFull=1
$pd.Close()
```

④ 预期：`_tmp.dat` 头为 `%PDF-1.6`；证明 Acrobat 同样满足该路径。

**步骤 4 — Word（Flat OPC 重建）**

③ 命令：

```powershell
$word.AutomationSecurity = 3          # 强制禁用宏
$doc  = $word.Documents.Open($src,$false,$true)
$flat = $doc.WordOpenXML              # 明文完整格式 XML
$doc.Close(0)
```

④ 预期：拿到 `<pkg:package ...>` 开头的 XML；说明 Word 写盘路线不可行，只能重建。

---

## 6. 结果验证

**成功判据**

- 文件头：Office 为 `50 4B`，PDF 为 `25 50 44 46`
- Office：`zipfile.ZipFile(p).testzip() is None`，sheet 数/行列数正确
- PDF：`pypdf.PdfReader(p)` 页数正确、首页 `extract_text()` 非空
- Word：`docx.Document(p).paragraphs` 数量与 Word 中段落数一致

**字节级一致性验证**（重要方法论）：对同一加密源连续导出两次，比对 SHA-256：

```text
两次导出 35 个内部部件中 31 个完全一致；
差异仅：docProps/core.xml（时间戳）、xl/workbook.xml（协作 GUID）、
        xl/calcChain.xml（公式计算链顺序）、vbaProject.bin（宏校验字段）
```

结论：SaveCopyAs 是**字节级复制**（用户格式、宏、图片全保留），差异仅 Office 每次打开必然刷新的元数据，不是"重建"。

**失败排查表**

| 现象 | 原因 | 处理 |
|---|---|---|
| 日志"跳过（非加密）"，但文件确实加密 | 文件被 Excel 独占打开，`OpenRead` 抛异常被吞 | 改共享读 `FileShare.ReadWrite \| Delete` |
| 日志"未能导出明文" | 非授权机 / DLP 未登录 / 缺对应 Office | 确认 DLP 客户端登录、Office 可正常打开该文件 |
| PDF 失败 | 只装了 Reader，无 `AcroExch` COM | 安装 Acrobat 完整版 |
| 批量卡死在 docx | Word 的 `SaveCopyAs` 抛错并弹窗阻塞 | 改用 Flat OPC；`DisplayAlerts=0`、`try/finally` 关文档 |
| 导出文件仍被加密 | 临时文件与目标不同盘/不同目录 | 临时文件放同目录，最后只改名 |

---

## 7. 影响面与严重度

这是**机制分析**而非漏洞利用，严重度取决于企业的 DLP 策略目标：

| 维度 | 说明 |
|---|---|
| 影响 | 在授权端点上，任何白名单办公软件的用户都能用脚本批量导出明文副本 |
| CVSS 参考向量 | `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`（本地、需已登录用户、机密性高影响） |
| 成立前提 | ①已登录的授权机 ②装了对应 Office/Acrobat ③用户对目标文件有读权限 |
| **不成立的情况** | 非授权机；策略额外对 `.dat` 等后缀加密；白名单进程被限制脚本调用 COM；文件本身权限受限 |

> 该结论**不构成**"可直接攻破他人数据"的论断——它依赖已有的合法读取权限，本质是"权限内的数据可移植性"。

---

## 8. 修复建议（面向 DLP 管理者）

以下改动直接回到根因（解密认进程、加密认后缀的不对称）：

1. **补全写盘加密判定**：把加密策略从"按扩展名"改为"按内容类型 + 进程"，对 `SaveCopyAs`/`PDDoc.Save` 的产物统一加密，不再依赖后缀白名单。对应 DLP 客户端配置项中的文件类型规则表。
2. **限制白名单进程的自动化接口**：对 Office/Acrobat 的 COM 自动化（`SaveCopyAs`、`WordOpenXML`）做审计或拦截，仅允许交互式会话。
3. **监控"同目录高频改名 + 生成 `.dat/.tmp`"的行为**：在 EDR/DLP 行为日志里加规则。
4. **数据外发通道管控**：对 DLP 内文件一律走审批外发，阻断本地明文落盘（即便落了盘也无外发通道）。

---

## 9. 踩过的坑

| 现象 | 原因 | 解决 |
|---|---|---|
| 双击 .bat 报一堆"不是内部或外部命令" | cmd 按 GBK(936) 解析 bat，UTF-8 中文注释变乱码，含 `& \| < >` 被当命令分隔符 | bat **纯 ASCII**，中文只放 ps1/窗口/日志 |
| PowerShell 读 ps1 中文文件名/字符串报语法错 | PowerShell 5.1 对无 BOM 的 ps1 按 GBK 解析 | ps1 存为 **UTF-8 with BOM** |
| 拖入多个文件只处理第一个 | `param([string]$Folder,...)` 抢占第一个位置参数，多值绑定不稳定 | param 只留 switch，拖入路径用 `$args` 手动解析 |
| Excel 存到 `.dat` 仍被加密 | 用了 `SaveAs`（按内容类型加密） | 必须用 `SaveCopyAs` |
| 文件"明明是加密的"却跳过 | 文件被 Excel 占用，独占读失败被 catch 吞掉 | 共享读 `FileShare.ReadWrite` |
| 批量处理 docx 卡死 | Word `SaveCopyAs` 抛错弹 COM 错误框 | 改用 `WordOpenXML`（Flat OPC），并关文档/关弹窗 |
| Flat OPC 重建的 docx Word 打不开（"文件可能已损坏"） | 用 .NET XmlDocument 重新序列化整篇文档，丢了命名空间 | 取 `xmlData.FirstChild.OuterXml` 原样写入，并生成 `[Content_Types].xml` |
| 加密文件提示"正由另一进程使用" | 独占锁 | 共享读打开 |

---

## 10. 方法论沉淀

**可复用检查清单**

1. 先用不同进程读同一文件的前 4 字节 → 判断"谁看得到明文"
2. 用同一白名单进程把内容写到 `.dat/.tmp/.noc/.xyz` → 判断"哪种后缀不加密"
3. 临时文件必须与目标同目录，最后只改名
4. 优先用 `SaveCopyAs`/`PDDoc.Save(1,..)`（字节级），不要 `SaveAs`（会重编码）
5. 连续导出两次比对哈希 → 判断"复制还是重建"

**关键判断信号**

- `00 00 5B 00` 头 → DLP 密文
- `50 4B` → Office/ZIP 明文；`25 50 44 46` → PDF 明文
- `0x800a1704` → Word `SaveCopyAs` 不可用

**工具技巧**

- bat 纯 ASCII + ps1 UTF-8 BOM
- PowerShell 拖入路径用 `$args` 手动解析
- 遍历大磁盘统计扩展名用 `ThreadPoolExecutor` 并发读头
- 双击体验：`.bat` + `pause`；窗口用 `Forms.FolderBrowserDialog`/`OpenFileDialog`

---

## 11. 延伸

- 同类思路适用于其他"进程白名单 + 扩展名白名单"不对称的 DLP 产品（原理通用）。
- 若目标系统不提供 Office/Acrobat，可换其他白名单进程（浏览器导出、打印到文件）验证同样的不对称。
- 反向思考：如果 DLP 把加密判定改为"内容类型"，这条路径即失效——这也是修复建议的核心。
- 字节级 vs 重建：SaveCopyAs 适用于 ZIP 型容器（docx/xlsx/pptx）；Word 需 Flat OPC 重建，属格式重建而非原样。

---

## 12. 复现清单

- [ ] 确认端点为本机授权机，DLP 客户端已登录 → 预期：日志可登录、Office 能正常打开加密文件
- [ ] 读出加密文件头 → 预期：`00 00 5B 00`
- [ ] 统计目标目录加密文件与扩展名 → 预期：列出 `.xlsx/.pdf/.docx` 等及数量
- [ ] Excel `SaveCopyAs` 到同目录 `.dat` → 预期：`50 4B` 明文头
- [ ] 改名成 `_明文版.xlsx` → 预期：可被 openpyxl 打开，行列数正确
- [ ] Acrobat `PDDoc.Save(1, .dat)` → 预期：`%PDF` 明文头，页数正确
- [ ] Word `WordOpenXML` → Flat OPC → PowerShell 重打包 → 预期：Word 可打开，段落数一致
- [ ] 连续导出两次比对 SHA-256 → 预期：仅时间戳/GUID/计算链/宏校验差异
- [ ] 打开被占用文件再运行 → 预期：共享读正常识别，不误判"非加密"
- [ ] 双击 bat 弹窗选文件夹 → 预期：全部类型批量导出，日志记录成功/跳过

---

<!-- 以下为复盘信息，不属于文章正文 -->

## 复盘信息

### 脱敏替换表

> 只列类别，不列原文——避免替换表本身成为泄漏源。

| 原文类别 | 替换为 | 说明 |
|---|---|---|
| 具体主机名 | `TARGET` | 不暴露机器名 |
| 内网 IP / 备用公网 IP | `TARGET_IP` | 不暴露网络布局 |
| DLP 服务端端口 | `PORT` | 内部系统配置 |
| 机器码 GUID / 设备标识 | `<REDACTED>` | 设备指纹 |
| 公司 / 集团名 | `ORG` | 组织名 |
| DLP 产品真实品牌与版本 | `INTERNAL_SYSTEM` | 不点名未修复产品 |
| 本地用户名 | `USER_HOME` | 路径用户名 |
| DLP 安装路径 | `INTERNAL_SYSTEM_DIR` | 系统路径结构 |
| 真实业务文件 / 项目名 / 图号 | `PROJECT` | 业务代号 |
| 真实人名 | `USER_A` | 身份线索 |
| 证书 / 密钥文件名 | `<REDACTED>` | 不暴露内部 PKI 结构 |
| 魔数 / COM 接口 / 错误码 / 命令 | 保留 | 技术核心，非身份标识 |

### 已确认的处理决定

- [x] **DLP 产品真实品牌** — **决定：全文用 `INTERNAL_SYSTEM`，不点名**。理由与同目录其他案例一致：未修复的配置缺陷 + 产品名同时公开会指向具体厂商并带来连带责任。读者可通过"通用根因（解密认进程 / 加密认后缀不对称）"自查自有系统。
- [x] **安装目录下的证书 / 密钥文件** — **决定：不读取、不使用、不写入文章**，连文件名也占位。它们与本文机制无关，出现在记录里只增加风险。
- [x] **真实业务文件名与图号** — **决定：全部抽象为 `PROJECT`**，替换表只列类别不列示例值。
- [x] **内部目录结构** — **决定：占位为 `USER_HOME` / `INTERNAL_SYSTEM_DIR`**，不保留本机路径层级。
- [x] **公开 vs 内部上报** — **决定：以机制分析形式公开**（通用原理、不点名、无真实凭据、附修复建议），同时明确这是"权限内的数据可移植性"而非攻击方法。若读者所在企业有同类策略，应走内部上报流程。

### 对话价值评估

- 可复用方法论：**5 条**（进程白名单探测、扩展名边界探测、同目录改名、字节级 vs 重建、双次哈希比对）
- 可复现步骤：**9 步**（识别 → 写出明文 → PDF → Word → 批量 → 兼容路径 → 4 类验证）
- 踩坑记录：**8 条**（bat 编码、ps1 BOM、参数绑定、SaveAs vs SaveCopyAs、文件占用、Word 卡死、Flat OPC 命名空间、独占锁）
- 是否值得单独成文：**是** —— 理由：这是 DLP 透明加密的通用机制（解密认进程 / 加密认后缀不对称），方法论可迁移到其他 DLP 产品，踩坑记录对"在受限环境用纯 PowerShell 自动化"有普遍价值。

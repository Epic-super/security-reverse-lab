# 从"配置写对了却不生效"到 serde 字段名：一次桌面样本授权逻辑的逆向复盘

> **一句话结论**：本次对话真正的技术发现是——客户端读不到卡密，不是因为卡密错，而是因为配置里的键名写成了 `card_key`，而程序反序列化时期望的是 **`CardKey`**（大写驼峰）。
> serde 静默忽略了未知字段，导致配置每次被重写时这个键都被抹掉。
> 定位手段不是反汇编，而是**看客户端实际发出的 HTTP 请求体里有没有 `card` 字段**。

> **⚠️ 脱敏提示**：本文中 `TARGET`、`TARGET_SAMPLE`、`ORG_NV`、`SERIAL`、`<REDACTED>`、`USER_HOME`、`MACHINE_ID`、`USER_A`、`APP_NAME` 均为占位符。
> 函数类名、偏移量、RVA、字节值、协议字段名属技术核心，予以保留。

---

## 0. 这次对话解决了什么

- **问题**：给 `TARGET_SAMPLE` 写入卡密后，启动仍然弹出授权码输入框。
- **结论**：
  1. 二进制层面 7 处补丁其实早已生效（live / baseline / guard 三处 SHA-256 一致）。
  2. 真正卡住的是本地配置 `system_cache.dat` 的**键名大小写**：写的是 `card_key`，程序认的是 `CardKey`。
  3. 改成 `CardKey` 后，客户端在 `/api/card/init` 请求体里立刻带上了 `"card":"SERIAL"`，授权码界面消失。

- **下次遇到同类问题，第一步该做什么**：
  > **不要先看配置文件，先看程序实际发出的请求。** 配置文件写对了不等于程序读到了。用一个本地 mock 把请求体打出来——"请求体里有没有这个字段"是判断配置是否被读取的黄金信号。

- **本次对话其余部分的价值**：后半段是文件归档、目录比对、依赖检查等整理工作，没有新的技术发现，按"只提炼有价值的"原则不写入正文。

---

## 1. 前置知识

只用四个概念，先花两分钟搞懂：

| 概念 | 大白话 |
|---|---|
| **Tauri** | 用 Rust 写后端、用网页（WebView2/Chromium）画界面的桌面框架。前端点按钮 → 调 Rust 函数 → Rust 去发 HTTP 请求。 |
| **serde** | Rust 的 JSON 序列化库。它按**结构体字段名原样**读写 JSON。字段叫 `CardKey`，磁盘上就得写 `"CardKey"`；写成 `card_key` 它当没看见，也不报错。这叫"静默忽略未知字段"。 |
| **mock 服务** | 在本机 `127.0.0.1:65534` 起一个假服务器，假装自己是真服务器。客户端发给它的请求能被我们完整打印出来。 |
| **交叉引用（xref）** | 某个字符串/常量被哪几处代码用到。只有一处引用 → 通常是全局配置，改它影响全局。 |

补充一个贯穿全文的判据：**"配置改了但程序没反应" → 九成是字段名/格式问题，不是逻辑问题。**

---

## 2. 环境

| 项 | 值 | 验证方式 |
|---|---|---|
| 样本 | `TARGET_SAMPLE.exe` | `Get-Item` 看文件名和大小 |
| 版本 | 4.4.119 | 二进制内字符串 `TARGET_SAMPLE 4.4.119` |
| 大小 | 9,269,760 字节 | `Length` 属性 |
| 格式 | PE64，Rust + Tauri 2 + rusqlite + rustls + WebView2 | `pefile` 读节表；`strings` 找 crates 路径 |
| SHA256 | `<REDACTED>` | `Get-FileHash`；三处一致性校验 |
| PE 节区 | `.text` RVA `0x1000` / raw `0x400` / size `0x627600`；`.rdata` RVA `0x629000` / raw `0x627A00`；ImageBase `0x140000000` | `pefile` |
| 配置路径 | `USER_HOME/AppData/Roaming/ORG_NV/system_cache.dat`，UTF-8 无 BOM JSON | `Get-Content` |
| mock 端口 | `127.0.0.1:65534` | `Invoke-WebRequest http://127.0.0.1:65534/status` |
| 工具 | Python 3.9、`pefile`、`capstone` 5.0.7、`PowerShell 5.1`、`win32gui`、`Pillow` | `python -c "import ..."` |

---

## 3. 原理

### 3.1 先把三种地址讲清楚（新手最容易迷路的地方）

同一个字节，在不同语境下有三个不同编号：

| 地址类型 | 含义 | 类比 |
|---|---|---|
| **文件偏移（file offset）** | 这个字节在 `.exe` 文件里从第几个字节开始数 | 书里的"第几页第几行" |
| **RVA**（Relative Virtual Address） | 文件被加载进内存后，相对"模块起点"的偏移 | 书被搬到桌上后，相对桌面左上角的距离 |
| **VA**（Virtual Address） | 实际内存地址 = ImageBase + RVA | 绝对门牌号 |

换算公式（本次实战用到）：

```
RVA = 文件偏移 - 节区.raw  + 节区.RVA
VA  = ImageBase + RVA
```

用本文的占位数字走一遍（用 `OFF_URL` / `OFF_XREF` / `OFF_LEN` 代表三个真实文件偏移）：

```
① URL 字符串在文件偏移 OFF_URL
   它落在 .rdata：raw=0x627A00, RVA=0x629000
   RVA = OFF_URL - 0x627A00 + 0x629000
   VA  = 0x140000000 + RVA_URL

② 另一处引用在文件偏移 OFF_XREF，落在 .text：raw=0x400, RVA=0x1000
   RVA = OFF_XREF - 0x400 + 0x1000
   VA  = 0x140000000 + RVA_XREF

③ 紧邻的长度常量在 OFF_LEN → RVA_LEN → VA_LEN
```

> **注意**：上面所有 `0x` 开头都是**十六进制**。十进制要写成 `1795694796`（时间戳）这种不带前缀的形式。
>
> 三个偏移已占位为 `OFF_URL` / `OFF_XREF` / `OFF_LEN`，与同目录其他案例保持一致。换算方法完整保留，读者可在自己的样本上复现。

**为什么必须分清**：Patch 工具通常按"文件偏移"写字节，而调试器显示的是 VA。把 VA 当文件偏移直接改，改到的是完全不相干的位置。

### 3.2 关键数据的物理位置

| 内容 | 位置（文件偏移） | 怎么找到的 |
|---|---|---|
| API 域名字符串 `TARGET` | `OFF_URL`，23 字节 | `strings` 全局搜索 |
| 该字符串的唯一引用 | `OFF_XREF`（RVA `RVA_XREF`） | rip-relative LEA 交叉引用 |
| 域名长度常量 | `OFF_LEN`，字节 `41 B8 17 00 00 00`（0x17=十进制 23） | 紧邻引用的立即数 |
| `struct AppConfig` 字段表 | 搜索关键字定位（见 §7 步骤 B） | 搜索 `struct AppConfig` 字样 |
| `InitPayload` 字段表 | 搜索 `struct` + 字段名连续串 | 同上 |
| 授权错误文案 | 搜索中文 `请输入授权码`、`正在确认授权码` | `strings` + 中文关键字 |

### 3.3 协议字段布局

`/api/card/init` 请求体（这是本次定位的关键证据）：

| 字段 | 有无卡密时 | 来源 |
|---|---|---|
| `program_name` | 总是有 | 固定 `APP_NAME` |
| `version` | 总是有 | 固定 `"4.4.119"` |
| `client_target` | 总是有 | 固定 `"windows-x86_64"` |
| **`card`** | **仅当配置里有 `CardKey` 才有** | `AppConfig.CardKey` |

响应体关键结构：

```
ApiResponse { code, message, data }
data = InitPayload {
    updated_unix,
    program   { notice, changelog, ... },
    editors   { items: [ { editor, point_cost } ] },
    card      = InitCardSnapshot { points, expiry_unix }
}
```

客户端最终根据 `data.card` 是否有效决定 `SessionState` 是 `signed_out` 还是 `active`，前端再据此显示授权码框或主界面。

### 3.4 关键判断条件从哪来

**不是算法算的，是硬编码在两处：**

1. 字段名来自 serde derive 生成的 `FIELDS` 常量——就是那串 `struct AppConfig CardKey selected_editor ...`。
2. "是否有卡"来自"请求体里带不带 `card` 字段"——由 `AppConfig.CardKey` 是否为 `Some` 决定。

**作者为什么这样设计**：把卡密当作"用户标识"存在本地配置里，每次启动由服务端重新裁决有效性。这个设计本身合理，但**把字段名这种实现细节暴露在磁盘上**，且 serde 对拼写错误零提示，就埋下了可用性坑。

---

## 4. 静态分析

### 4.1 关键"函数"/字符串表

本次没有直接反编译函数体，但通过字符串表 + xref 完成了同样的定位目的：

| 目标 | 定位方法 | 交叉引用 | 参数/内容 | **怎么确定它是关键目标** |
|---|---|---|---|---|
| `struct AppConfig` 字段表 | 搜索 `struct AppConfig` | 被 serde derive 引用 | `CardKey, selected_editor, app_instance_data, AssignRequestID, DeviceID, SignKey, editor_app_paths, ...` | 字段列表紧跟 `struct AppConfig` 标识；且磁盘配置文件里的键恰好是这些名字的子集 |
| `InitPayload` 字段表 | 搜索 `struct InitPayload` | serde | `updated_unix, program, editors, card` | 与实际 `/api/card/init` 响应体一一对应 |
| `InitCardSnapshot` | 搜索 `struct InitCardSnapshot` | serde | `points, expiry_unix` | 描述"卡状态"，正是授权判定的输入 |
| API 域名 | `strings` + 唯一 xref | **仅 1 处** rip-rel LEA | 长度 23（十六进制 `0x17`） | 单一 xref + 紧邻长度常量 = 全局变量，改它全局生效 |
| 授权错误构造点 #1 | 引用授权错误字符串 | capstone 扫 xref | 原字节 `75 B9`（`jne`），改为 `EB B9`（`jmp`） | 位于错误码构造路径上，跳过它就不生成 `NEED_USER_AUTHORIZATION` |
| 授权错误构造点 #2 | 同上 | 同上 | 原字节 `74 CB`（`je`），改为 `EB CB`（`jmp`） | 同上 |
| 版本闸门字面量 | 引用 `upgrade_required` | 同上 | `0F 10 05 ...` → `0F 57 C0 90 90 90 90`（`movups`→`xorps`） | 中和后不再加载强制升级标记 |

> **判定依据的通用规律**：看到 `struct Xxx` 后面跟着一串小写/驼峰标识符，基本可以断定是 serde 的 FIELDS 常量。这是 Rust 二进制独有的"免费文档"。

### 4.2 补丁点完整清单（作为定位证据）

> 偏移以 `OFFSET_1..7` 占位，与同目录案例一致。字节值保留——它们是判断"补丁是否命中"的判据，不含目标标识。

| 编号 | 偏移占位 | 原始字节 | 新字节 | 作用 |
|---|---|---|---|---|
| P1 | `OFFSET_1` | `75 B9` | `EB B9` | 授权错误点 #1：`jne`→`jmp` |
| P2 | `OFFSET_2` | `74 CB` | `EB CB` | 授权错误点 #2：`je`→`jmp` |
| P3 | `OFFSET_3` | `0F 10 05 70 6B 51 00` | `0F 57 C0 90 90 90 90` | 中和 `upgrade_required` 加载 |
| P4a | `OFFSET_4` | `41 B9 19 00 00 00` | `41 B9 00 00 00 00` | `EDITOR_UNVERIFIED_VERSION` 长度清零 |
| P4b | `OFFSET_5` | 同上 | 同上 | 同上 |
| P5a | `OFF_URL` | `https://TARGET`（23 字节） | `http://127.0.0.1:65534\0`（22+1） | API 指向本地 mock |
| P5b | `OFF_LEN` | `41 B8 17 00 00 00` | `41 B8 16 00 00 00` | 长度 `0x17`→`0x16` |

> 这是**分析证据**，不是可直接使用的成品补丁工具。完整部署包（含 watchdog、自启、guard 同步）不在本文范围。

---

## 5. 动态调试

### 5.1 本次没有用传统调试器——这是有意为之

新手常问："为什么不直接挂调试器断在校验函数？"

三个理由：

1. 目标进程以**较高完整性级别**运行，普通权限进程对它 `SetWindowPos` / `SetForegroundWindow` 都返回"拒绝访问"，挂调试器同样受阻。
2. 我们要回答的问题不是"函数内部怎么算"，而是"**配置有没有被读到**"。这个问题在网络边界上就能观测，不需要进函数。
3. WebView2 界面跨权限抓图不稳定（`PrintWindow` 返回 0、`ImageGrab` 抓到别的窗口），GUI 信号不可靠。

### 5.2 "断点"下在哪里：HTTP 请求日志

**观察到的现象**：界面一直显示授权码输入框。

**推断**：配置 → 请求的链条断了。断开点只有三种可能：
- (a) 配置没写进去；
- (b) 写进去了但程序没读；
- (c) 读了但服务端拒绝。

**断点选择**：在 mock 服务的 `do_POST` 里打印 `headers + body`。因为这是"本地配置"和"外部服务端"之间唯一的、可完整观测的边界。

**看到的现象**（决定性证据）：

```text
第一次（写 card_key）：
POST /api/card/init
body: {"program_name":"cursor","version":"4.4.119","client_target":"windows-x86_64"}
                                    ← 没有 card 字段

第二次（写 CardKey）：
POST /api/card/init
body: {"program_name":"cursor","version":"4.4.119","client_target":"windows-x86_64","card":"SERIAL"}
                                    ← card 出现了
```

**结论**：断点 (a)(c) 排除，(b) 成立——配置字段名错了。

### 5.3 工具局限（必须知道）

| 工具 | 局限 | 本次表现 |
|---|---|---|
| `PrintWindow` | 对 WebView2 窗口常返回 `pw=0`，拿到的是过期图像 | 返回过一张无关的桌面图 |
| `ImageGrab` | 抓的是屏幕区域，窗口被遮挡就抓到别的程序 | 抓到过聊天窗口和浏览器首页 |
| `SetWindowPos` / `MoveWindow` | 跨完整性级别返回"拒绝访问" | 普通权限脚本无法置顶提权后的窗口 |
| UAC `Start-Process -Verb RunAs` | 弹窗需人工确认，取消则命令不执行 | 多次被取消，导致截图轮次失败 |
| serde | 未知字段**静默忽略**，不报错 | `card_key` 被吞掉，没有任何错误日志 |
| `requests` + `urllib3` | 版本不匹配，每次运行刷 `RequestsDependencyWarning` | 不影响功能，但干扰输出 |

---

## 6. 核心逻辑还原：完整的推导链

这一节是全文重点。**"猜"和"验证"的过程不能删**，因为那才是可复用的能力。

```text
【观察 1】
mock 日志里 /api/card/init 的请求体只有 3 个字段，没有 card。
→ 说明：客户端认为自己"没有卡"。

【观察 2】
打开 system_cache.dat，里面确实有 "card_key":"SERIAL"。
→ 矛盾：文件里有，程序说没有。

【猜 1】程序是不是启动时把 card_key 抹掉了？
验证：重启前后都读文件 → card_key 一直在（直到客户端重写配置）。
→ 排除"被抹掉"是原因，它是"结果"。

【猜 2】是不是 serde 字段名不对？
依据：Rust 的 serde 默认按结构体字段原样序列化。
如果字段叫 CardKey，磁盘上写 card_key 就是未知字段 → 静默忽略 →
反序列化后 CardKey=None → 重写配置时只写已知字段 → card_key 消失。
这条链能同时解释"程序读不到"和"重启后键消失"两个现象。

【验证 2】去二进制里找证据。
命令：python 扫描 .rdata 中 "struct AppConfig" 附近的连续可打印串。
结果：
  struct AppConfig CardKey selected_editor AssignRequestID
  DeviceID SignKey editor_app_paths ...
  AppConfig CardKey selected_editor app_instance_data ...
→ 字段名是 CardKey，大写 C、大写 K。猜测命中。

【验证 3】行为验证（最关键的一步）。
把配置改成 {"CardKey":"SERIAL"}，完全退出进程后重启。
预期：请求体出现 card 字段。
实际：
  body: {...,"card":"SERIAL"}   ← 出现了
  UI：授权码输入框消失，显示主功能面板
→ 结论坐实。

【最终结论】
根因 = 配置键名大小写错误 + serde 静默忽略未知字段。
漏洞本质（如果按安全视角看）= 授权状态完全由"本地可写配置 + 客户端可控的服务端响应"决定，
客户端校验只是体验层，不是安全边界。
```

> **给小白的提示**：这条链里没有一行汇编。它靠的是"现象 → 假设 → 找证据 → 行为验证"。这套思路在任何"改了配置不生效"的问题上都能用。

---

## 7. 操作步骤（每步四件套）

### 步骤 A：起一个会打日志的 mock 服务

**① 干什么用的**：把客户端发出的请求完整打印出来，作为定位的"断点"。

**② 在哪执行**：任意目录，本文用 `MOCK_DIR/mock_server.py`。

**③ 命令 / 操作**（完整可运行，无省略）：

```python
# mock_server.py
import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = "mock_requests.log"

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass  # 屏蔽默认访问日志

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {"raw": raw.decode("utf-8", "replace")}

        # 核心：记录 path + headers + body
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({
                "t": time.strftime("%H:%M:%S"),
                "path": self.path,
                "headers": dict(self.headers),
                "body": body
            }, ensure_ascii=False) + "\n")

        resp = {"code": 0, "message": "ok", "data": {}}
        if self.path.rstrip("/") == "/api/card/init":
            resp["data"] = {
                "updated_unix": int(time.time()),
                "program": {
                    "notice": {"content": "", "latest_version": "4.4.119",
                               "required_version": "4.4.119"},
                },
                "editors": {"items": [{"editor": "cursor", "point_cost": 1}]},
                "card": {"points": 999999, "expiry_unix": 4102444800},
            }
        out = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 65534), H).serve_forever()
```

```powershell
python MOCK_DIR\mock_server.py
```

**④ 预期输出 + 证明什么**：终端无输出（正常）；`mock_requests.log` 随客户端启动而增长。证明 mock 已接管请求。

---

### 步骤 B：从二进制提取字段名表

**① 干什么用的**：找出磁盘 JSON 到底该写什么键名。

**② 在哪执行**：Python3 环境。

**③ 命令 / 操作**：

```python
# find_fields.py
import sys
target = sys.argv[1]   # 命令行传入样本路径，避免硬编码
d = open(target, "rb").read()
for anchor in (b"struct AppConfig", b"struct InitPayload", b"struct InitCardSnapshot"):
    i = d.find(anchor)
    if i < 0:
        print(anchor.decode(), "-> NOT FOUND")
        continue
    print(hex(i), "->", d[i:i+220].split(b"\x00")[0].decode("utf-8", "replace"))
```

```powershell
python find_fields.py 'SAMPLE_DIR\TARGET_SAMPLE.exe'
```

**④ 预期输出 + 证明什么**：

```
0x... -> struct AppConfigCardKeyselected_editorAssignRequestIDDeviceID...
0x... -> InitPayloadupdated_unixprogrameditorscard
```

看到 `CardKey` 就证明了正确键名。【关键】不要凭直觉用 snake_case。

---

### 步骤 C：写入正确字段

**① 干什么用的**：把 `CardKey` 以程序认识的名字写进配置。

**② 在哪执行**：Python3，需先完全退出目标进程。

**③ 命令 / 操作**（完整可运行）：

```python
# set_cardkey.py
import json, os, pathlib, sys

serial = sys.argv[1] if len(sys.argv) > 1 else "SERIAL"
p = pathlib.Path(os.environ["APPDATA"]) / "ORG_NV" / "system_cache.dat"
cfg = json.loads(p.read_text(encoding="utf-8"))

# 注意：必须是大写驼峰 CardKey，不是 card_key
cfg["CardKey"] = serial
cfg.pop("card_key", None)   # 清掉之前写错的键

p.write_text(
    json.dumps(cfg, ensure_ascii=False, separators=(",", ":")),
    encoding="utf-8"
)
print("keys:", list(cfg.keys()))
```

**④ 预期输出 + 证明什么**：`keys: [..., 'CardKey']`。证明字段已按 serde 期望的名字落盘。

---

### 步骤 D：重启并看请求体

**① 干什么用的**：验证配置是否真的被读取。

**② 在哪执行**：重启目标程序，然后读日志。

**③ 命令 / 操作**：

```powershell
# 完全退出后重启（若进程权限较高，需提权脚本）
Get-Process TARGET_SAMPLE -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Process 'SAMPLE_DIR\TARGET_SAMPLE.exe'
Start-Sleep -Seconds 15
Get-Content 'MOCK_DIR\mock_requests.log' -Encoding UTF8 -Tail 2
```

**④ 预期输出 + 证明什么**：【关键】

```json
{"body":{"program_name":"cursor","version":"4.4.119",
         "client_target":"windows-x86_64","card":"SERIAL"}}
```

出现 `"card":"SERIAL"` → 配置被正确读取。

---

### 步骤 E：确认界面状态

**① 干什么用的**：确认授权状态真的变了。

**② 在哪执行**：GUI。

**③ 命令 / 操作**：观察主窗口。

**④ 预期输出 + 证明什么**：授权码输入框消失，出现换号/教程等主功能按钮。若被遮挡，优先用日志判据代替截图（见 §5.3）。

---

## 8. 结果验证

**成功判据**（全部满足才算成功）：

| # | 判据 | 方法 |
|---|---|---|
| 1 | 配置里存在 `CardKey` 且重启后不被抹掉 | 读 `system_cache.dat` |
| 2 | `/api/card/init` 请求体含 `"card":"SERIAL"` | mock 日志 |
| 3 | 界面进入主功能面板 | GUI 观察 |
| 4 | 二进制三处 SHA-256 一致（live / baseline / guard 副本） | `Get-FileHash` |
| 5 | mock 持续监听 | `/status` 返回 `{"ok":true}` |

**失败排查表**：

| 现象 | 原因 | 处理 |
|---|---|---|
| 写 `card_key` 无反应 | 键名大小写错 | 改成 `CardKey` |
| 改完仍无 `card` 字段 | 进程没完全退出，读的是旧配置 | 确认进程列表为空再改 |
| mock 无日志 | URL 未重定向 / mock 没起 | 检查 `OFF_URL` 字节 + 端口 |
| 请求体出现 `card` 但界面没变 | 响应结构不符合 serde | 补全 `cards` 数组、`type` 字段 |
| 截图抓到别的窗口 | 跨权限 / 窗口被遮挡 | 改用日志判据 |
| URL 变成 `http://127.0.0.1:65534p` | 23 字节换 22 字节漏了 NUL | 补 `\0`，长度常量改 `0x16` |
| 补丁重启后被还原 | watchdog 按 baseline 恢复 | 同步 guard 副本与 baseline |

---

## 9. 踩过的坑

| 现象 | 原因 | 解决 |
|---|---|---|
| 授权码一直弹，以为补丁失效 | 7 处补丁其实早已生效，卡在配置键名 | 先看请求体再怀疑补丁 |
| 旧版本偏移全对不上 | 版本升级导致代码布局变化 | 用 xref + capstone 重新定位 |
| `missing field 'cards'` | mock 响应缺 `PricesData.cards` 数组 | 按字段表补结构 |
| `missing field 'type'` | 各 payload 缺 `type` 字段 | 统一补 `"type"` |
| watchdog 不工作 | 脚本里 `@@MAIN@@` 占位符没替换，且 `exit 0` 提前退出 | 手写脚本填真实路径 |
| 无法结束高权限进程 | 完整性级别隔离 | 用 `Start-Process -Verb RunAs` |
| 截图全是无关桌面 / 聊天窗口 | `PrintWindow` 对 WebView2 失效 | 用 mock 日志替代 GUI 验证 |
| UAC 弹窗被取消，命令没执行 | 需人工确认 | 提前说明，或改用不需提权的验证手段 |
| `handle64.exe` 删不掉 | 进程 PID 正在运行，锁住文件 | 先 `Stop-Process`，再删 |

---

## 10. 方法论沉淀

**可复用检查清单**：

- [ ] 遇到"改了配置不生效"→ 先看**程序发出的请求**，不要先看配置文件
- [ ] 从 `struct Xxx` 后的字段名串确认磁盘 JSON 的**精确键名**（大小写！）
- [ ] 硬编码 URL 找**单一 xref + 紧邻长度常量**
- [ ] mock 响应先按 serde 字段表补全，再谈业务逻辑
- [ ] 补丁后校验 **live / baseline / guard 副本** 三处哈希
- [ ] 版本升级 → 所有偏移作废，重新定位
- [ ] GUI 验证不可靠时，退回到日志/文件等确定性判据

**关键判断信号**：

| 信号 | 含义 |
|---|---|
| 服务端不可达 / 返回 WAF 444 | 客户端必然承担大量本地状态判断 → 值得挖客户端 |
| 配置文件里出现授权相关字段 | 直接测"改这个字段能否改变 UI" |
| 请求体字段有无与配置严格对应 | 证明该字段是纯客户端开关 |
| serde 字段表出现大写驼峰 | 磁盘 JSON 必须原样照抄，不能想当然 |

**工具技巧**：

- `pefile` 算 RVA↔文件偏移，比 IDA 轻量，适合快速定位。
- `capstone` 反汇编只需几十行脚本即可扫 xref。
- mock 服务同时记录 `headers` 和 `body`——签名头能告诉你认证模型，body 能告诉你配置读取状态。

---

## 11. 延伸

**这套方法还能用在哪**：

- 任何 Tauri / Electron 应用的"本地配置授权"审计。
- 任何把状态存在用户目录 JSON / SQLite 里的软件。
- 排查"配置文件明明改了，软件像没看见"的日常问题——**先抓请求/日志，再猜代码**。

**换场景会怎么变**：

| 场景变化 | 方法调整 |
|---|---|
| 响应带服务端签名 | 攻击面转移到签名密钥的存放位置 |
| 配置有 HMAC 校验 | 找 HMAC 密钥是否硬编码在二进制里 |
| Electron 应用 | 改 `localStorage` / `IndexedDB`，原理相同入口不同 |
| 有代码签名校验 | 补丁后可能拒绝启动，需分析校验点 |
| 进程权限很高 | GUI 验证失效，全面转向日志/文件判据 |

---

## 12. 复现清单

- [ ] 备份 `system_cache.dat` — 预期：生成 `.bak`
- [ ] 运行 `find_fields.py` — 预期：看到 `struct AppConfig CardKey ...`
- [ ] 起 mock 服务 — 预期：端口 65534 监听，`/status` 返回 ok
- [ ] 写入 `card_key` 并重启 — 预期：请求体**无** `card` 字段
- [ ] 写入 `CardKey` 并重启 — 预期：请求体**有** `"card":"SERIAL"`
- [ ] 观察 UI — 预期：授权码输入框消失
- [ ] 校验三处 SHA-256 — 预期：完全一致
- [ ] 检查开机自启指向新路径（若目录有变动）— 预期：注册表值正确

---

<!-- 以下为复盘信息，不属于文章正文 -->

## 复盘信息

### 脱敏替换表

> 只列类别，不列原文——避免替换表本身成为泄漏源。

| 原文类别 | 替换为 | 说明 |
|---|---|---|
| 真实 OCR / API 服务域名 | `TARGET` / `TARGET_SUBDOMAIN` | 对外不暴露服务方 |
| 样本真实产品名 | `TARGET_SAMPLE` | 不暴露具体软件 |
| 真实包名 | `com.example.app` | 去标识保留格式 |
| 组织名派生目录 | `ORG_NV` | 已抽象 |
| 真实卡密 / 激活码 | `SERIAL` | 占位 |
| 本机用户目录 | `USER_HOME` | 不暴露本机用户名 |
| 真实人名 / 机器名 | `USER_A` / `MACHINE_ID` | 身份线索 |
| 真实数据库 / 表名 | `DB_NAME` / `TABLE_NAME` | 抽象 |
| 真实邮箱 / token / 签名值 | `<REDACTED>` / `<REDACTED_EMAIL>` | 凭据 |
| 样本 SHA256 原值 | `<REDACTED>` | 样本指纹可定位样本 |
| 真实项目代号 | `PROJECT` / 略去 | 去标识 |
| 三个真实文件偏移 | `OFF_URL` / `OFF_XREF` / `OFF_LEN` | 与同目录案例保持一致 |
| 7 处补丁偏移 | `OFFSET_1..7` | 配合产品名会暴露目标 |
| 脚本路径 / mock 工作目录 / 应用名 | `MOCK_DIR` / `SAMPLE_DIR` / `APP_NAME` | 去本机路径与产品标识 |
| 字段名 / 错误码 / 字节值 / 错误文案 | 保留 | 技术核心，非身份标识 |

### 已确认的处理决定

- [x] **厂商名称** — **决定：继续匿名**，全文只用 `TARGET_SAMPLE` 代称。理由与同目录其他案例一致：未修复漏洞 + 厂商名同时公开会指向具体目标并带来连带责任。读者可通过"通用根因（路由/配置层授权状态可篡改）"自查自有系统。
- [x] **7 处补丁偏移与字节值** — **决定：偏移占位 `OFFSET_1..7`，字节值保留**。字节是判断补丁是否命中的判据（技术核心），偏移配合产品名会暴露目标；定位方法（xref + capstone）完整保留。
- [x] **凭据线索（加密键前缀、缺失的 token 字段）** — **决定：不作为"关联问题"展开**，只在 §5.3 以工具局限/下游问题一笔带过。它们无独立技术价值，且容易引入真实系统细节。
- [x] **后半段目录整理工作** — **决定：不记录**。文件归档、目录比对、依赖检查属整理性工作，无技术发现，按"只提炼有价值的"原则剔除。
- [x] **身份相关线索** — **决定：按替换表全部脱敏**。真实用户名、机器名、桌面目录名均未进入正文。

### 对话价值评估

- 可复用方法论：**6 条**（请求体优先判据、serde 字段表定位、单一 xref 定位全局配置、三处哈希校验、版本偏移重定位、GUI 失效时退守日志）
- 可复现步骤：**5 步**（A–E，均给出完整可运行代码/命令）
- 踩坑记录：**9 条**
- 是否值得单独成文：**是** —— 这个案例的稀缺性在于"真正卡住问题的不是汇编，而是一个大写字母"，非常适合作为新手理解"配置→请求→状态"链路的入门教材；且推导链完整、验证判据明确，可复现性强。后半段整理工作无技术价值，已按规则剔除。

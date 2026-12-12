# CONTRIBUTING

## 加什么

| 目录 | 收什么 | 不收什么 |
|---|---|---|
| `01-reverse/` | 分析笔记、可复用脚本、脱壳流程 | 商业软件的完整破解包、成品 keygen |
| `02-pentest/` | 方法论、真实案例（脱敏后）、测试清单 | 未授权目标的完整利用链、真实凭据 |
| `03-labs/` | 靶场环境与解题记录 | 直接复制他人 writeup |
| `04-tools/` | 自研脚本 | 第三方工具的破解版 |
| `05-writeups/` | 完整复盘 | 未脱敏的报告原文 |

## 硬性要求

1. **脱敏**：所有真实目标域名 → `TARGET` / `example.com` / `TARGET_IP`
2. **凭据**：任何 token / cookie / key / 密码 → `<REDACTED>`
3. **可复现**：写清楚前置环境，读者能照着跑
4. **结论先行**：README 开头就给结论，别让人猜
5. **有产物**：每个主题至少留一个可运行脚本或可核对的数据

## 提交流程

```bash
git checkout -b feat/<topic>
# 编辑、提交
git commit -m "rev(01-reverse/02-android): 描述"
git push origin feat/<topic>
```

## 排版规范（视觉易读）

技术文章的价值一半在内容，一半在**读者能不能顺畅读下去**。

1. **一句话结论 / 脱敏提示**：超过 150 字符必须拆成多行 `>` 引用，按句号/分号断行：
   ```markdown
   > **一句话结论**：第一层意思。
   > 第二层意思。
   > 第三层意思。
   ```
2. **代码块必须标语言**，GitHub 才有语法高亮：` ```python ` / ` ```powershell ` /
   ` ```http ` / ` ```json ` / ` ```bash ` / ` ```csharp ` / ` ```nginx ` / ` ```asm `。
   纯文本（ASCII 流程图、strings 输出、邮件头、推导链）用 ` ```text `，不要硬套语言。
3. **长列表项**（>160 字符）拆成悬挂缩进的两行。
4. **表格**保持单行一行，列内容长是允许的——表格本身就该结构化。
5. **章节层级**：一个文件只有一个 `#` 标题；二级用 `##`，三级用 `###`，不要跳级。
6. **章节之间**用 `---` 分隔，给眼睛喘息点。

> 已有排版脚本 `_format_articles.py`（自动补语言标记 + 拆长引用），
> 新增文章后可跑一遍：`python _format_articles.py`。
> 脚本只做排版，不改技术内容，且保留原有行尾符。

## 提交前自检

```bash
# 敏感信息扫描（CI 也会跑）
grep -rInE "(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)" . \
  --exclude-dir=.git
```

任何一项命中就先处理再提交。

## 目录内固定结构

```
<主题>/
├── README.md      # 结论先行的主文档
├── notes.md       # 过程、坑点、命令
└── artifacts/     # 脚本、样本哈希、辅助文件
```

## 模板

新写笔记从 `_templates/` 复制：

- 逆向笔记 → `_templates/reverse-note.md`
- 漏洞分析 → `_templates/vuln-analysis.md`
- 靶场记录 → `_templates/lab-record.md`

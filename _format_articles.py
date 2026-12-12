"""Cosmetic-only markdown polish, preserving original line endings.

1. Add language hints to bare ``` fences (syntax highlighting on GitHub).
2. Wrap overlong blockquotes (>150 chars) into readable multi-line quotes.
No technical content is touched. Tables and code bodies are left as-is.
"""
import os
import re

ROOT = os.path.dirname(os.path.abspath(__file__))

FILES = [
    "02-pentest/01-web/unauthenticated-mail-api/README.md",
    "01-reverse/01-windows/client-auth-bypass-tauri/README.md",
    "01-reverse/01-windows/electron-native-verification-methodology/README.md",
    "01-reverse/01-windows/serde-field-name-debugging/README.md",
]


def guess_lang(block):
    t = "\n".join(block[:40])
    # Structured ASCII diagrams / data-flow chains -> plaintext.
    # Must run BEFORE language checks: these often contain "()", "=>" or "::".
    if re.search(r'^\s*\w[\w.]*\s*\(hex 字符串\)|^\s*->\s|^\s*【', t, re.M):
        return "text"
    if re.match(r'^\s*(From|To|Return-Path|Message-ID|Received|Subject|Host):', t, re.M):
        return "text"
    # A prose line first (e.g. "第一次（写 card_key）：") then requests -> text
    if re.match(r'^\s*第一次（', t):
        return "text"

    checks = [
        (r'^\s*(GET|POST|PUT|DELETE|HTTP/1\.[01])|HTTP/1\.1', "http"),
        (r'\b(def |import |from \w+ import|class \w+|print\(|self\.)', "python"),
        (r'\b(Get-|Set-|New-|Start-|Stop-|Invoke-|\$[A-Za-z_]|Write-Host|ForEach-Object)', "powershell"),
        (r'^\s*(const |let |var |await |JSON\.|fetch\()|=>\s*\{', "javascript"),
        (r'^\s*(location |server |listen |proxy_pass|auth_request)', "nginx"),
        (r'\b(public |private |namespace |using System)', "csharp"),
        (r'\b(mov |jmp |call |lea |test |xor |ret |push |pop )', "asm"),
    ]
    for pat, lang in checks:
        if re.search(pat, t, re.M):
            return lang
    if re.match(r'^\s*[{\[]', t.strip()) and ":" in t:
        return "json"
    if re.search(r'^\s*# .*', t, re.M) and "curl" in t:
        return "bash"
    return ""


def reflow(lines):
    out, in_code, changed = [], False, 0
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip("\r\n")
        eol = "\r\n" if raw.endswith("\r\n") else ("\n" if raw.endswith("\n") else "")

        if not in_code and re.match(r'^```\s*$', line):
            j = i + 1
            block = []
            while j < len(lines) and not re.match(r'^```', lines[j].rstrip("\r\n")):
                block.append(lines[j].rstrip("\r\n"))
                j += 1
            lang = guess_lang(block)
            if lang:
                out.append("```" + lang + eol)
                changed += 1
            else:
                out.append(raw)
            in_code = True
            i += 1
            continue

        if line.startswith("```"):
            in_code = not in_code
            out.append(raw)
            i += 1
            continue

        if not in_code and line.startswith("> ") and len(line) > 150:
            content = line[2:]
            parts = re.split(r'(?<=[。；！？])\s*|(?<=;\s)\s*', content)
            parts = [p for p in parts if p.strip()]
            if len(parts) >= 2:
                out.append("> " + parts[0] + eol)
                for p in parts[1:]:
                    out.append("> " + p + eol)
                changed += 1
                i += 1
                continue

        out.append(raw)
        i += 1
    return out, changed


for rel in FILES:
    path = os.path.join(ROOT, rel)
    with open(path, "r", encoding="utf-8", newline="") as f:
        lines = f.readlines()
    out, changed = reflow(lines)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.writelines(out)
    print(f"{rel}: {changed} tweaks")

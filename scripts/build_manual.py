#!/usr/bin/env python3
"""由 docs/manual.src.html 產生根目錄的 manual.html（僅使用 Python 標準函式庫）。

資料來源：
- docs/manual.src.html：手冊模板
- version.json：網頁版與 netmap.exe 版本號
- racktrace-mark.svg：頁籤 favicon（Base64）
- tools/netmap-snmp/netmap_vendors.py：附錄 A 各廠牌設定教學
- index.html：附錄 D 版本紀錄（CHANGELOG）
"""
import ast
import base64
import html
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _sub_vendor(text):
    s = html.escape(text)
    return (
        s.replace("{IP}", "<b>{IP}</b>")
        .replace("{NF}", "2055")
        .replace("{SF}", "6343")
        .replace("{COMM}", "netmap-ro")
    )


def render_vendors():
    sys.path.insert(0, str(ROOT / "tools" / "netmap-snmp"))
    import netmap_vendors

    out = []
    for v in netmap_vendors.VENDORS:
        parts = [
            f'<details class="vend"><summary><b>{html.escape(v["name"])}</b> '
            f'<span style="color:var(--ink2);font-size:13px">'
            f'{html.escape(v["kind"])} · 流量匯出：{html.escape(v["flow"])}</span></summary>'
        ]
        if v.get("snmp") or v.get("snmp_cli"):
            parts.append("<p><b>開啟 SNMP</b></p>")
            if v.get("snmp"):
                parts.append("<ol>" + "".join(f"<li>{_sub_vendor(s)}</li>" for s in v["snmp"]) + "</ol>")
            if v.get("snmp_cli"):
                parts.append("<pre>" + _sub_vendor(v["snmp_cli"]) + "</pre>")
        if v.get("flow_steps") or v.get("flow_cli"):
            parts.append("<p><b>流量匯出</b></p>")
            if v.get("flow_steps"):
                parts.append("<ol>" + "".join(f"<li>{_sub_vendor(s)}</li>" for s in v["flow_steps"]) + "</ol>")
            if v.get("flow_cli"):
                parts.append("<pre>" + _sub_vendor(v["flow_cli"]) + "</pre>")
        if v.get("doc"):
            parts.append(
                f'<p style="font-size:13px"><a href="{html.escape(v["doc"])}" '
                f'target="_blank" rel="noopener">原廠說明 ↗</a></p>'
            )
        parts.append("</details>")
        out.append("".join(parts))

    common = netmap_vendors.COMMON
    out.append(
        '<div class="tip"><b>💡</b>'
        + _sub_vendor(common["snmp_tip"])
        + "<br>"
        + _sub_vendor(common["flow_tip"])
        + "</div>"
    )
    return "\n".join(out)


def parse_changelog(index_html):
    m = re.search(r"const CHANGELOG=(\[[\s\S]*?\n\]);", index_html)
    if not m:
        raise ValueError("找不到 index.html 中的 CHANGELOG 陣列")
    raw = m.group(1)
    # 將 JS 物件的未加引號鍵名（v / exe / d / t / i）轉為 Python dict 語法後用 ast.literal_eval 解析
    # 僅替換在字串外部的鍵名，避免誤動字串內容
    tokens = []
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch in ("'", '"'):
            q = ch
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == q:
                    j += 1
                    break
                j += 1
            tokens.append(raw[i:j])
            i = j
        else:
            j = i
            while j < n and raw[j] not in ("'", '"'):
                j += 1
            seg = raw[i:j]
            seg = re.sub(r"([{,]\s*)([a-zA-Z_]\w*)(\s*:)", r'\1"\2"\3', seg)
            tokens.append(seg)
            i = j
    return ast.literal_eval("".join(tokens))


def render_changelog(entries):
    out = []
    for idx, c in enumerate(entries):
        d = c.get("d", "")
        date_tag = (
            f'<span class="tag new">最新 · {html.escape(d)}</span>'
            if idx == 0
            else f'<span class="tag">{html.escape(d)}</span>'
        )
        exe_tag = f'<span class="tag">netmap.exe {html.escape(c["exe"])}</span>' if c.get("exe") else ""
        items = "".join(f"<li>{html.escape(x)}</li>" for x in c["i"])
        out.append(
            f'<div class="clog"><div class="v"><b>v{html.escape(c["v"])}　{html.escape(c["t"])}</b>'
            f"{date_tag}{exe_tag}</div><ul>{items}</ul></div>"
        )
    return "\n".join(out)


def build():
    ver = json.loads((ROOT / "version.json").read_text(encoding="utf-8"))
    src = (ROOT / "docs" / "manual.src.html").read_text(encoding="utf-8")
    idx_html = (ROOT / "index.html").read_text(encoding="utf-8")
    fav = base64.b64encode((ROOT / "racktrace-mark.svg").read_bytes()).decode("ascii")

    entries = parse_changelog(idx_html)
    out = (
        src.replace("__FAVICON__", fav)
        .replace("__WEBV__", ver["web"])
        .replace("__EXEV__", ver["exe"])
        .replace("__VENDORS__", render_vendors())
        .replace("__CHANGELOG__", render_changelog(entries))
    )

    leftover = re.findall(r"__[A-Z]+__", out)
    if leftover:
        raise ValueError(f"手冊模板尚有未替換的佔位符：{leftover}")

    target = ROOT / "manual.html"
    target.write_text(out, encoding="utf-8", newline="\n")
    print(f"已產生 {target.name}（v{ver['web']} / exe v{ver['exe']}，共 {len(entries)} 筆版本紀錄）")


if __name__ == "__main__":
    build()

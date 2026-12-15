#!/usr/bin/env python3
"""C2H6O 站点协作修改的沙箱校验 worker。

它只做两件事：
1. 轮询 workshop_changes 里 status=validating 的修改；
2. 在受 systemd 限制的进程里做结构 / 脚本 / 外联 / 敏感信息检查，把结果写回库。

不做网络请求、不执行提交的 HTML、不写生产站点。node --check 只做语法解析。
"""
from __future__ import annotations

import html.parser
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone

import psycopg

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
DATA = os.environ.get("C2H6O_DATA", "/data")
STAGING = os.path.join(DATA, "workshop", "staging")
MAX_BYTES = 512 * 1024

ALLOWED = {
    "index.html", "features.html", "download.html", "docs.html", "open.html",
    "changelog.html", "thanks.html", "things.html",
    "assets/site.css", "assets/status.js",
}

FORBIDDEN_TAGS = {"iframe", "object", "embed", "base", "applet", "frame", "frameset"}
DANGER_TEXT = [
    "<?php", "<?=", "<%@", "<%=", "#include", "#!/",
    "process.start", "system.diagnostics.process", "runtime.getruntime",
    "subprocess.", "os.system", "child_process", "wscript.shell",
    "shell.application", "new activexobject",
]
MINER = ["coinhive", "cryptonight", "webminepool", "stratum+tcp", "minero.cc"]


class Audit(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.errors: list[str] = []
        self.scripts: list[str] = []
        self.in_script = False
        self.script_buf: list[str] = []
        self.script_has_src = False

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in FORBIDDEN_TAGS:
            self.errors.append(f"禁止标签 <{tag}>")
        if tag == "script":
            self.in_script = True
            self.script_buf = []
            self.script_has_src = False
        for name, value in attrs:
            name = (name or "").lower()
            value = value or ""
            if name.startswith("on"):
                self.errors.append(f"禁止内联事件属性 {name}")
            if name in ("href", "src", "action", "formaction", "xlink:href"):
                low = value.strip().lower()
                if low.startswith("javascript:"):
                    self.errors.append(f"禁止 javascript: URI（{name}）")
                if name in ("src", "action", "formaction") and low.startswith(("http://", "https://", "//")):
                    self.errors.append(f"禁止外部资源/表单 {name}={value[:80]}")
            if name == "src" and tag == "script":
                self.script_has_src = True
                low = value.strip()
                if not low.startswith("/") or low.startswith("//"):
                    self.errors.append("脚本只允许站内绝对路径 /assets/...")
        if tag == "meta":
            attrs_d = {k.lower(): (v or "") for k, v in attrs}
            if attrs_d.get("http-equiv", "").lower() == "refresh" and "url=" in attrs_d.get("content", "").lower():
                self.errors.append("禁止 meta refresh 跳转")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag.lower() == "script":
            if self.in_script and not self.script_has_src:
                self.scripts.append("".join(self.script_buf))
            self.in_script = False
            self.script_buf = []
            self.script_has_src = False

    def handle_data(self, data):
        if self.in_script:
            self.script_buf.append(data)


def check(name: str, ok: bool, detail: str = "") -> dict:
    return {"name": name, "ok": bool(ok), "detail": detail[:500]}


def node_check(code: str, label: str) -> dict:
    node = shutil.which("node")
    if not node:
        return check("脚本语法", False, "校验机没有 node，无法做 JS 语法检查")
    tmp = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(code)
            tmp = f.name
        p = subprocess.run([node, "--check", tmp], capture_output=True, text=True, timeout=8)
        if p.returncode == 0:
            return check("脚本语法", True, label + " 语法通过")
        msg = (p.stderr or p.stdout or "").strip().splitlines()
        return check("脚本语法", False, label + "：" + (msg[0] if msg else "node --check 失败"))
    except Exception as exc:  # noqa: BLE001
        return check("脚本语法", False, f"{label} 检查异常：{type(exc).__name__}")
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def validate(path: str, content: str) -> list[dict]:
    checks: list[dict] = []
    checks.append(check("大小", len(content.encode("utf-8")) <= MAX_BYTES,
                        f"{len(content.encode('utf-8'))} / {MAX_BYTES} bytes"))
    checks.append(check("编码", "\x00" not in content, "不含 NUL；按 UTF-8 解码"))
    checks.append(check("文件白名单", path in ALLOWED, path))

    low = content.lower()
    hits = [x for x in DANGER_TEXT if x in low]
    checks.append(check("服务端代码/执行器", not hits, "、".join(hits) if hits else "未发现"))
    miner = [x for x in MINER if x in low]
    checks.append(check("挖矿特征", not miner, "、".join(miner) if miner else "未发现"))

    secrets = []
    for pattern, label in [
        (r"-----begin [a-z ]*private key-----", "私钥"),
        (r"(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{3,}", "明文密码"),
        (r"(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]{6,}", "密钥/令牌"),
        (r"(?:C2H6O_TOKEN|SMTP_PASS|CDRIVE_PASS)\s*[:=]\s*['\"]?(?![<])[A-Za-z0-9_\-]{8,}", "内部凭据值"),
    ]:
        if re.search(pattern, content, re.I):
            secrets.append(label)
    checks.append(check("敏感信息", not secrets, "、".join(secrets) if secrets else "未发现明文凭据"))

    if path.endswith(".html"):
        audit = Audit()
        try:
            audit.feed(content)
            audit.close()
        except Exception as exc:  # noqa: BLE001
            audit.errors.append(f"HTML 解析异常：{type(exc).__name__}")
        checks.append(check("HTML 结构", not audit.errors, "；".join(audit.errors[:6]) or "标签结构可解析"))
        checks.append(check("主动内容", not audit.errors, "；".join(audit.errors[:6]) or "无 iframe/object/embed/base"))

        inline = "\n;\n".join(audit.scripts)
        if audit.scripts:
            checks.append(node_check(inline, "内联脚本"))
        else:
            checks.append(check("内联脚本", True, "无内联脚本"))
        if re.search(r"\beval\s*\(|new\s+Function\s*\(", inline):
            checks.append(check("动态执行", False, "检测到 eval / new Function"))
        else:
            checks.append(check("动态执行", True, "未发现 eval / new Function"))
        if re.search(r"\b(?:WebSocket|EventSource)\s*\(", inline):
            checks.append(check("外联通道", False, "检测到 WebSocket / EventSource"))
        else:
            checks.append(check("外联通道", True, "未发现 WebSocket / EventSource"))
        if re.search(r"https?://", inline):
            checks.append(check("脚本外联", False, "内联脚本包含 http(s) 绝对地址"))
        else:
            checks.append(check("脚本外联", True, "脚本只使用站内相对地址"))
    elif path.endswith(".js"):
        checks.append(node_check(content, path))
    elif path.endswith(".css"):
        bad = []
        if re.search(r"@import\s+(?:url\()?['\"]?(?:https?:)?//", content, re.I):
            bad.append("@import 外链")
        if re.search(r"url\(\s*['\"]?(?:https?:)?//", content, re.I):
            bad.append("url() 外链")
        if re.search(r"expression\s*\(", content, re.I):
            bad.append("expression()")
        checks.append(check("CSS 外联/表达式", not bad, "、".join(bad) if bad else "未发现"))

    return checks


def run() -> None:
    os.makedirs(STAGING, exist_ok=True)
    while True:
        try:
            with psycopg.connect(PG, connect_timeout=5) as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        select id, change_no, file_path, revision
                          from workshop_changes
                         where status = 'validating'
                           and (validation_started_at is null
                                or validation_started_at < now() - interval '10 minutes')
                         order by updated_at
                         limit 1
                         for update skip locked
                    """)
                    row = cur.fetchone()
                    if not row:
                        conn.commit()
                        time.sleep(3)
                        continue
                    change_id, change_no, path, revision = row
                    cur.execute("""
                        update workshop_changes set validation_started_at = now(), updated_at = now()
                         where id = %s
                    """, (change_id,))
                    cur.execute("""
                        select content from workshop_revisions
                         where change_id = %s and revision = %s
                    """, (change_id, revision))
                    rev = cur.fetchone()
                    conn.commit()

                if not rev:
                    result = [check("版本", False, "找不到对应 revision")]
                    ok = False
                else:
                    content = rev[0]
                    started = time.time()
                    try:
                        result = validate(path, content)
                    except Exception as exc:  # noqa: BLE001
                        result = [check("校验器", False, f"{type(exc).__name__}: {exc}")]
                    ok = all(x["ok"] for x in result)
                    payload = {
                        "ok": ok,
                        "engine": "sandbox-html-v1",
                        "checks": result,
                        "durationMs": int((time.time() - started) * 1000),
                        "checkedAt": datetime.now(timezone.utc).isoformat(),
                        "revision": revision,
                    }
                    staging = os.path.join(STAGING, str(change_id), f"r{revision}")
                    os.makedirs(staging, exist_ok=True)
                    with open(os.path.join(staging, os.path.basename(path)), "w", encoding="utf-8") as f:
                        f.write(content)
                    with open(os.path.join(staging, "validation.json"), "w", encoding="utf-8") as f:
                        json.dump(payload, f, ensure_ascii=False, indent=2)

                with psycopg.connect(PG, connect_timeout=5) as conn:
                    with conn.cursor() as cur:
                        cur.execute("""
                            update workshop_changes
                               set validation = %s::jsonb, validation_at = now(),
                                   status = case when %s then 'validated' else 'needs_fix' end,
                                   updated_at = now()
                             where id = %s and revision = %s and status = 'validating'
                        """, (json.dumps(payload if rev else {"ok": False, "checks": result},
                                         ensure_ascii=False), ok, change_id, revision))
                        cur.execute("""
                            update workshop_revisions
                               set validation = %s::jsonb, validation_status = %s
                             where change_id = %s and revision = %s
                        """, (json.dumps(payload if rev else {"ok": False, "checks": result},
                                         ensure_ascii=False), "ok" if ok else "failed", change_id, revision))
                        conn.commit()
                print(f"[{datetime.now().strftime('%H:%M:%S')}] {change_no} {path} r{revision} -> {'ok' if ok else 'needs_fix'}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[validator] {type(exc).__name__}: {exc}", flush=True)
            time.sleep(5)


if __name__ == "__main__":
    run()

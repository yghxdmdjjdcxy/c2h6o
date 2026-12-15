#!/usr/bin/env python3
"""把官网前端的旧版本从 git 历史导出成 /older 快照。

用法：python3 scripts/archive-older.py
- VERS 里每项是 (目录名, 提交号, 日期, 标题)，按代际登记；
- 每个快照会自包含 assets，并把绝对资源路径改成相对，离线打开也不串味；
- 生成完用 playwright 截图到 cloud/site/older/shots/ 后，再 rsync 到 /srv/c2h6o-site/older/。

新增一代：先在 git 里找到该代最新的提交，把 (v11, <sha>, <日期>, <标题>) 加进 VERS，
再在 cloud/site/older/index.html 里补一张卡片，并给 nginx 无需改动（/older/ 已是通配）。
"""

import subprocess, os, re, shutil, pathlib
REPO="/home/user/Doubao/chats/38453821722495234/c2h6o"
SITE=pathlib.Path(REPO)/"cloud/site"
OUT=SITE/"older"

VERS=[
 ("v1","d9a25bf","2026-11-28","单页官网（初版）"),
 ("v2","ecaab72","2026-11-28","多页面架构"),
 ("v3","4ad64f2","2026-11-28","浅色主题"),
 ("v4","cc2b69c","2026-11-28","服务状态条"),
 ("v5","4cc7d39","2026-11-29","云端静态分析"),
 ("v6","01f0450","2026-12-05","开放平台账号体系"),
 ("v7","a144aaf","2026-12-05","控制台侧边栏"),
 ("v8","5989a02","2026-12-05","管理后台上线"),
 ("v9","be7ee99","2026-12-06","控制台重做"),
 ("v10","f2abb41","2026-12-07","0.5.7 存档"),
]

def run(args):
    return subprocess.run(args,cwd=REPO,capture_output=True,text=True,check=True).stdout

if OUT.exists(): shutil.rmtree(OUT)
OUT.mkdir(parents=True)
(OUT/"shots").mkdir()

for slug,commit,date,title in VERS:
    files=[f for f in run(["git","ls-tree","-r","--name-only",commit,"--","cloud/site"]).splitlines() if f]
    dst=OUT/slug; dst.mkdir()
    for f in files:
        rel=f.replace("cloud/site/","",1)
        if not rel or rel.startswith("older/"): continue
        content=run(["git","show",f"{commit}:{f}"])
        target=dst/rel; target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(content)
    # self-contain: absolute asset refs -> relative
    existing={str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file()}
    for p in dst.rglob("*.html"):
        s=p.read_text()
        s=s.replace('href="/assets/','href="assets/').replace('src="/assets/','src="assets/')
        s=s.replace('url(/assets/','url(assets/')
        # internal page links -> relative within snapshot when the file exists
        def fix(m):
            target=m.group(1)
            cand={target.lstrip('/'), target.lstrip('/')+'.html'}
            for c in cand:
                if c in existing and not c.startswith('assets/'):
                    return 'href="'+c+'"'
            return m.group(0)
        s=re.sub(r'href="(/[A-Za-z0-9_\-]+(?:\.html)?)"',fix,s)
        p.write_text(s)
    # archive pill (bottom-right, non-intrusive)
    pill=('<div style="position:fixed;right:14px;bottom:14px;z-index:2147483647;'
          'font:500 11.5px/1 -apple-system,BlinkMacSystemFont,\'Segoe UI\',\'PingFang SC\',sans-serif;">'
          f'<a href="/older/" style="display:inline-flex;align-items:center;gap:6px;padding:8px 12px;'
          'background:rgba(15,23,41,.88);color:#e8eefb;border-radius:999px;text-decoration:none;'
          'box-shadow:0 8px 22px rgba(15,23,41,.28);backdrop-filter:blur(8px);">'
          f'<span style="opacity:.55;font-size:10px;letter-spacing:.08em;">ARCHIVE</span>'
          f'<span>{slug.upper()} · {date}</span><span style="opacity:.6">· 全部版本 ›</span></a></div>')
    for p in dst.rglob("*.html"):
        s=p.read_text()
        s=re.sub(r'</body>',pill+'</body>',s,count=1,flags=re.I)
        p.write_text(s)
    print(slug,commit,date,len(files),"files")

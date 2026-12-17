#!/usr/bin/env python3
"""生成「软件 UI 自定义」的目录（屏幕 / 可绑定数据源 / 可绑定动作）。

产物：cloud/C2H6O.Cloud/uistudio-catalog.json
服务端下发给在线编辑器，同时生成器只认这份目录里的 key（白名单），
所以编辑器里能选的东西 = 生成器能处理的全部，不存在任意代码注入。

用法：python3 cloud/tools/gen_ui_catalog.py [gui目录]
"""
import json
import os
import sys
import xml.etree.ElementTree as ET

X = "{http://schemas.microsoft.com/winfx/2006/xaml}"
GUI = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "..", "gui", "C2H6O.UI")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "C2H6O.Cloud",
                   "uistudio-catalog.json")

APP_VERSION = "0.6.2"

# 主窗口的 7 个页面：key / 页面 x:Name / 中文名
MAIN_PAGES = [
    ("main.home", "PageHome", "首页"),
    ("main.scan", "PageScan", "扫描"),
    ("main.verdict", "PageVerdict", "待决"),
    ("main.quarantine", "PageQuarantine", "隔离区"),
    ("main.history", "PageHistory", "历史"),
    ("main.policy", "PagePolicy", "策略"),
    ("main.tools", "PageTools", "工具与病毒库"),
]

# 独立窗口：key / 文件 / 类名 / 中文名 / 画布尺寸（含 SizeToContent 窗口的兜底高度）
DIALOGS = [
    ("dlg.decision", "DecisionDialog.xaml", "DecisionDialog", "待决倒计时弹窗", 680, 520),
    ("dlg.deepcheck", "DeepCheckWindow.xaml", "DeepCheckWindow", "深度检查窗口", 520, 600),
    ("dlg.notice", "NoticeWindow.xaml", "NoticeWindow", "通知弹窗", 520, 500),
    ("dlg.onboarding", "OnboardingWindow.xaml", "OnboardingWindow", "首次运行引导", 640, 640),
    ("dlg.protection", "ProtectionAlertWindow.xaml", "ProtectionAlertWindow", "防护告警弹窗", 560, 620),
    ("dlg.suspicious", "SuspiciousScanWindow.xaml", "SuspiciousScanWindow", "沙箱复核进度窗", 520, 460),
    ("dlg.threat", "ThreatAlertWindow.xaml", "ThreatAlertWindow", "威胁拦截弹窗", 560, 660),
    ("dlg.toast", "ToastWindow.xaml", "ToastWindow", "右下角轻提示", 396, 250),
    ("dlg.upload", "UploadWindow.xaml", "UploadWindow", "上传进度窗", 520, 460),
]

# 主窗口的“全局”数据源（侧栏/标题栏上，任何一页都能绑）
MAIN_GLOBALS = ["ModePillText", "RailEngineText", "RailServiceText", "RailVersionText", "NavVerdictCount"]

TEXT_LABELS = {
    # 首页
    "ModePillText": "模式徽章（audit / block）",
    "RailEngineText": "侧栏 · 引擎状态",
    "RailServiceText": "侧栏 · 服务状态",
    "RailVersionText": "侧栏 · 版本号",
    "NavVerdictCount": "侧栏 · 待决角标",
    "HeroTitle": "主标题结论",
    "HeroSubtitle": "副标题说明",
    "HeroEngineText": "引擎状态文案",
    "HeroServiceText": "服务状态文案",
    "VersionText": "版本号",
    "ProtectionLine": "防护能力明细",
    "HeroScoreText": "防护评分数字",
    "HeroScoreLabel": "评分后缀（/ 100）",
    "StatEvents": "今日事件数",
    "StatBlocked": "今日拦截数",
    "StatPending": "待决数",
    "HomeEventHint": "事件流提示",
    "EventEmpty": "事件流空状态文案",
    "EventList": "事件流列表",
    # 扫描
    "ScanPhaseText": "扫描阶段",
    "ScanPercentText": "扫描进度（%）",
    "ScanFileText": "当前扫描文件",
    "ScanDetailText": "扫描详情",
    "ScanIndexText": "扫描进度（计数）",
    "ScanMaliciousText": "恶意命中数",
    "ScanSuspiciousText": "可疑文件数",
    "ScanRuleText": "规则命中文件数",
    "ScanMlText": "模型标记数",
    "ScanCacheText": "缓存跳过数",
    "ScanElapsedText": "已用时间",
    "ScanFindingsHint": "命中列表提示",
    "ScanFindings": "命中列表",
    "ScanEmpty": "命中空状态文案",
    # 待决
    "VerdictSubtitle": "待决页说明",
    "PendingList": "待决列表",
    "EmptyPending": "待决空状态文案",
    # 隔离区
    "QuarantineSubtitle": "隔离区说明",
    "QuarantineList": "隔离区列表",
    "EmptyQuarantine": "隔离区空状态文案",
    # 历史
    "HistorySubtitle": "历史页说明",
    "HistorySearch": "历史搜索框",
    "HistorySearchHint": "搜索占位提示",
    "HistoryCountText": "历史条数",
    "HistoryList": "历史列表",
    "HistoryEmpty": "历史空状态文案",
    # 策略
    "MlCaption": "模型说明",
    "CacheChipText": "缓存命中数",
    "RuleChipText": "规则条数",
    "EngineChipText": "引擎状态",
    "RuleCaption": "规则说明",
    "RollbackCaption": "回滚说明",
    "TimeoutBox": "待决超时秒数（输入框）",
    "SettingsStatus": "设置保存状态",
    # 工具
    "DefsVersionText": "病毒库版本",
    "DefsCaption": "病毒库说明",
    "AboutText": "关于信息",
    # 弹窗
    "CountdownText": "倒计时",
    "FileNameText": "文件名",
    "PathText": "路径",
    "HashText": "哈希",
    "ScoreText": "分数",
    "ReasonList": "理由列表",
    "SandboxOutputText": "沙箱输出",
    "BodyText": "正文",
    "CloseCountdown": "关闭倒计时",
    "PathDetail": "路径详情",
    "HashDetail": "哈希详情",
    "VerdictDetail": "判定详情",
    "CloudDetail": "云端详情",
    "ScopeText": "作用域文案",
    "HeadlineText": "大标题",
    "DetailText": "详情正文",
    "IssueList": "问题列表",
    "FooterText": "页脚文案",
    "PathHint": "路径提示",
    "StageDetail": "阶段详情",
    "SubText": "副标题",
    "ToggleText": "展开按钮文案",
    "ThreatNameText": "威胁名称",
    "ProcessText": "进程",
    "DetectorText": "检出方",
    "StateText": "处置状态",
    "TitleText": "标题",
    "MessageText": "消息正文",
    "FileText": "文件名",
    "UploadText": "上传状态文案",
    "PercentText": "百分比",
    "PhaseText": "阶段文案",
}

# 带 x:Name 的按钮 → 中文说明
ACTION_LABELS = {
    "ScanStartButton": "开始快速查杀",
    "DefsCheckBtn": "检查病毒库更新",
    "DefsInstallBtn": "下载并安装病毒库",
    "NavHome": "切到首页",
    "NavScan": "切到扫描页",
    "NavVerdict": "切到待决页",
    "NavHistory": "切到历史页",
    "NavQuarantine": "切到隔离区",
    "NavPolicy": "切到策略页",
    "NavTools": "切到工具页",
    "ModeToggle": "切换 audit / block 模式",
    "SandboxToggle": "切换沙箱复核开关",
    "PreScanToggle": "切换预扫描开关",
    "MlToggle": "切换模型打分开关",
    "RollbackToggle": "切换回滚保护开关",
    "MoreBtn": "更多选项",
    "DetailsToggle": "展开 / 收起详情",
    "ToggleButton": "展开 / 收起详细信息",
    "PrimaryButton": "主按钮（弹窗默认动作）",
    "SecondaryButton": "次按钮",
    "CloseButton": "关闭提示",
    "CloseCountdown": "立即关闭（不等倒计时）",
    "OpenFolderButton": "打开数据目录",
    "EnterButton": "进入主界面",
    "ActionButton": "操作按钮",
}

# 未命名但文案唯一的按钮（直接按 Content 文案找）
CONTENT_ACTIONS = {
    "扫描单个文件": ("MainWindow.xaml", "ScanFile_Click"),
    "扫描目录": ("MainWindow.xaml", "ScanDirectory_Click"),
    "全盘扫描": ("MainWindow.xaml", "ScanFull_Click"),
    "重新扫描": ("MainWindow.xaml", "Rescan_Click"),
    "一键消毒": ("MainWindow.xaml", "Clean_Click"),
    "查询": ("MainWindow.xaml", "HistoryQuery_Click"),
    "保存": ("MainWindow.xaml", "SaveSettings_Click"),
    "重新读取": ("MainWindow.xaml", "Refresh_Click"),
    "阻止": ("DecisionDialog.xaml", "Block_Click"),
    "仅本次": ("DecisionDialog.xaml", "AllowOnce_Click"),
    "始终允许": ("DecisionDialog.xaml", "AllowAlways_Click"),
    "继续观察": ("DecisionDialog.xaml", "Observe_Click"),
    "打开隔离区": ("DeepCheckWindow.xaml", "OpenQuarantine_Click"),
    "复制文件哈希": ("DeepCheckWindow.xaml", "CopyHash_Click"),
    "查看判定详情": ("DeepCheckWindow.xaml", "Details_Click"),
}


def inside_template(el_parents):
    return any(p.tag.endswith("}DataTemplate") for p in el_parents)


def walk(el, parents, out):
    """收集 (tag, name, attrs, inside_template)。"""
    out.append((el, parents))
    for ch in el:
        walk(ch, parents + [el], out)


def collect_file(fname):
    path = os.path.join(GUI, fname)
    root = ET.parse(path).getroot()
    nodes = []
    walk(root, [], nodes)

    # 元素名 → 是否在模板里
    in_tpl = {id(el): inside_template(ps) for el, ps in nodes}

    text_names, list_names, input_names, btn_names, content_btns = [], [], [], [], []
    for el, _ in nodes:
        tag = el.tag.split("}")[1]
        nm = el.get(X + "Name")
        if nm and nm.startswith("__"):
            continue
        if in_tpl[id(el)]:
            continue
        if tag == "TextBlock" and nm:
            text_names.append(nm)
        elif tag in ("ItemsControl", "ListBox", "ListView") and nm:
            list_names.append(nm)
        elif tag == "TextBox" and nm:
            input_names.append(nm)
        elif tag in ("Button", "ToggleButton"):
            if nm:
                btn_names.append(nm)
            else:
                c = (el.get("Content") or "").strip()
                if c in CONTENT_ACTIONS and CONTENT_ACTIONS[c][0] == fname:
                    content_btns.append(c)
    return {
        "root": root,
        "texts": text_names, "lists": list_names, "inputs": input_names,
        "buttons": btn_names, "content_buttons": content_btns,
    }


def subtree_names(root, page_name):
    """主窗口某一页（Grid x:Name=page_name）内部命名的 TextBlock / ItemsControl / TextBox。"""
    target = None
    for el in root.iter():
        if el.get(X + "Name") == page_name:
            target = el
            break
    texts, lists, inputs, buttons, content_btns = [], [], [], [], []
    if target is None:
        return texts, lists, inputs, buttons, content_btns
    stack = [(target, [])]
    while stack:
        el, ps = stack.pop()
        stack.extend((c, ps + [el]) for c in el)
        if inside_template(ps):
            continue
        tag = el.tag.split("}")[1]
        nm = el.get(X + "Name")
        if nm and nm.startswith("__"):
            continue
        if tag == "TextBlock" and nm:
            texts.append(nm)
        elif tag in ("ItemsControl", "ListBox", "ListView") and nm:
            lists.append(nm)
        elif tag == "TextBox" and nm:
            inputs.append(nm)
        elif tag in ("Button", "ToggleButton") and nm:
            buttons.append(nm)
        elif tag in ("Button", "ToggleButton"):
            c = (el.get("Content") or "").strip()
            if c in CONTENT_ACTIONS and CONTENT_ACTIONS[c][0] == "MainWindow.xaml":
                content_btns.append(c)
    return texts, lists, inputs, buttons, content_btns


def label_of(name, kind):
    if kind == "list":
        return TEXT_LABELS.get(name, "列表 " + name)
    if kind == "input":
        return TEXT_LABELS.get(name, "输入框 " + name)
    return TEXT_LABELS.get(name, "文本 " + name)


def sources_of(texts, lists, inputs):
    out = []
    for n in texts:
        out.append({"key": "txt:" + n, "label": label_of(n, "text"), "kind": "text"})
    for n in lists:
        out.append({"key": "list:" + n, "label": label_of(n, "list"), "kind": "list"})
    for n in inputs:
        out.append({"key": "in:" + n, "label": label_of(n, "input"), "kind": "input"})
    return out


def actions_of(buttons, content_btns, is_main):
    out = []
    if is_main:
        for nav, lab in (("NavHome", "切到首页"), ("NavScan", "切到扫描页"), ("NavVerdict", "切到待决页"),
                         ("NavHistory", "切到历史页"), ("NavQuarantine", "切到隔离区"),
                         ("NavPolicy", "切到策略页"), ("NavTools", "切到工具页")):
            out.append({"id": "click:" + nav, "label": lab})
        out.append({"id": "win.minimize", "label": "最小化窗口"})
        out.append({"id": "win.maximize", "label": "最大化 / 还原窗口"})
    out.append({"id": "win.close", "label": "关闭这个窗口"})
    for n in buttons:
        if n in ("NavHome", "NavScan", "NavVerdict", "NavHistory", "NavQuarantine", "NavPolicy", "NavTools") and is_main:
            continue
        out.append({"id": "click:" + n, "label": ACTION_LABELS.get(n, "点击「" + n + "」")})
    for c in content_btns:
        out.append({"id": "content:" + c, "label": "点击「" + c + "」"})
    return out


def main():
    main_collected = collect_file("MainWindow.xaml")
    mroot = main_collected["root"]
    screens = []

    for key, page, label in MAIN_PAGES:
        t, l, i, b, cb = subtree_names(mroot, page)
        # 全局（标题栏/侧栏）的数据源附到每一页上
        gtexts = [n for n in MAIN_GLOBALS if n not in t]
        screens.append({
            "key": key, "group": "主界面", "label": label,
            "file": "MainWindow.xaml", "cls": "MainWindow", "page": page,
            "width": 1180, "height": 760, "bg": "#F4F6FA",
            "sources": sources_of(t + gtexts, l, i),
            "actions": actions_of(b, cb, True),
        })

    for key, fname, cls, label, w, h in DIALOGS:
        c = collect_file(fname)
        screens.append({
            "key": key, "group": "独立窗口", "label": label,
            "file": fname, "cls": cls, "page": "",
            "width": w, "height": h, "bg": "#F4F6FA",
            "sources": sources_of(c["texts"], c["lists"], c["inputs"]),
            "actions": actions_of(c["buttons"], c["content_buttons"], False),
        })

    # 组件清单：编辑器左侧组件库 + 服务端校验共用
    components = [
        {"type": "text", "label": "文本", "desc": "标题、说明、数字都行；可绑定实时数据",
         "props": {"text": "文本内容", "size": 16, "bold": False, "color": "#1B2130", "align": "left"}},
        {"type": "button", "label": "按钮", "desc": "可绑内置动作、网址或本地程序",
         "props": {"text": "按钮", "icon": "", "size": 14, "bg": "#2F6BEA", "fg": "#FFFFFF",
                   "border": "#2F6BEA", "radius": 10}},
        {"type": "panel", "label": "卡片 / 面板", "desc": "带底色和圆角的容器，可加左上角小标题",
         "props": {"title": "", "bg": "#FFFFFF", "border": "#E6EAF0", "radius": 14}},
        {"type": "icon", "label": "图标", "desc": "系统 Fluent 图标字形或任意 emoji",
         "props": {"glyph": "\ue7ba", "size": 28, "color": "#2F6BEA"}},
        {"type": "image", "label": "图片", "desc": "填 https 图片地址或本机绝对路径",
         "props": {"src": ""}},
        {"type": "progress", "label": "进度条 / 进度环", "desc": "绑定百分比或计数类数据源",
         "props": {"style": "bar", "color": "#2F6BEA", "track": "#E6EAF0", "thickness": 8}},
        {"type": "badge", "label": "状态徽章", "desc": "胶囊 + 小圆点，可绑实时状态文案",
         "props": {"text": "状态", "bg": "#EAF1FE", "fg": "#2F6BEA", "dot": "#2F6BEA", "size": 12}},
        {"type": "divider", "label": "分割线", "props": {"color": "#E6EAF0"}, "desc": "一条细线"},
        {"type": "list", "label": "数据列表", "desc": "绑定事件流 / 待决 / 隔离区 / 历史 / 命中列表",
         "props": {"bg": "transparent"}},
        {"type": "input", "label": "输入框", "desc": "绑定原界面里的输入框（搜索、超时秒数）",
         "props": {"bg": "#FFFFFF", "fg": "#1B2130", "border": "#E6EAF0", "radius": 8,
                   "placeholder": "输入…", "size": 13}},
    ]

    icons = [
        {"glyph": "\ue72e", "name": "盾牌"},
        {"glyph": "\ue83d", "name": "警告"},
        {"glyph": "\ue7ba", "name": "盾牌(实)"},
        {"glyph": "\ue7b8", "name": "锁"},
        {"glyph": "\ue74e", "name": "搜索"},
        {"glyph": "\ue721", "name": "历史"},
        {"glyph": "\ue7b5", "name": "文件"},
        {"glyph": "\ue74d", "name": "设置"},
        {"glyph": "\ue72c", "name": "刷新"},
        {"glyph": "\ue896", "name": "下载"},
        {"glyph": "\ue898", "name": "上传"},
        {"glyph": "\ue711", "name": "关闭"},
        {"glyph": "\ue70d", "name": "返回"},
        {"glyph": "\ue734", "name": "收藏"},
        {"glyph": "\ue735", "name": "收藏(实)"},
        {"glyph": "\ue77b", "name": "用户"},
        {"glyph": "\ue770", "name": "消息"},
        {"glyph": "\ue713", "name": "云"},
        {"glyph": "\ue762", "name": "终端"},
        {"glyph": "\ue783", "name": "信息"},
        {"glyph": "\ue72a", "name": "闪电"},
        {"glyph": "\ue945", "name": "时钟"},
        {"glyph": "\ue77f", "name": "文档"},
        {"glyph": "\ue74c", "name": "勾"}
    ]

    cat = {
        "version": 1,
        "appVersion": APP_VERSION,
        "product": "C2H6O.UI",
        "screens": screens,
        "components": components,
        "icons": icons,
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(cat, f, ensure_ascii=False, indent=1)
    print("catalog ->", os.path.normpath(OUT))
    print("screens:", len(screens), "sources:", sum(len(s["sources"]) for s in screens),
          "actions:", sum(len(s["actions"]) for s in screens))


if __name__ == "__main__":
    main()
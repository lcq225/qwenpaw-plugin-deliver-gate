# -*- coding: utf-8 -*-
"""交付闸门 Deliver Gate — QwenPaw 插件。

设计约束（全部为了「评委在自己电脑上也能跑」）：
  * 只用标准库：zipfile / re / json / html / pathlib / shutil
  * 不联网、不上传任何数据
  * 原文件只读；所有写入都在 temp 副本上
  * 不写死绝对路径：工作目录由 qwenpaw.constant.WORKING_DIR 解析，兜底环境变量
  * 无法解析时返回 status=degraded + 原因，绝不编造「已扫干净」
"""

from __future__ import annotations

import html
import json
import logging
import os
import re
import shutil
import sys
import zipfile
from pathlib import Path

try:  # 插件在 QwenPaw 内运行时可用；本地单测时降级
    from qwenpaw.plugins.api import PluginApi  # noqa: F401
except Exception:  # pragma: no cover
    PluginApi = object  # type: ignore

logger = logging.getLogger(__name__)
PLUGIN_VERSION = "0.1.4"
HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- 规则加载

HDR_SENSITIVE = re.compile(
    r"(密码|口令|password|passwd|pwd|secret|token|兑换码|充值码|密钥|app_?secret|api_?key)",
    re.I,
)


def _load_json(name: str):
    p = HERE / "rules" / name
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def load_rules(packs=("L2", "credential"), rules_dir=None):
    """返回 [(layer, rule_dict)]；deprecated 规则自动跳过。"""
    d = Path(rules_dir) if rules_dir else (HERE / "rules")
    l1 = json.loads((d / "L1_common.json").read_text(encoding="utf-8"))
    l2 = json.loads((d / "L2_org.template.json").read_text(encoding="utf-8"))
    l3 = json.loads((d / "L3_industry_packs.json").read_text(encoding="utf-8"))

    out = [("L1", r) for r in l1["rules"]]
    if "L2" in packs:
        for key, ent in l2["entities"].items():
            e = dict(ent)
            e["id"] = key
            if e.get("pattern"):
                out.append(("L2", e))
    for p in packs:
        if p in l3["packs"]:
            for r in l3["packs"][p]["rules"]:
                if not r.get("deprecated_by"):
                    out.append(("L3-" + p, r))
    return out


# ---------------------------------------------------------------- 校验位

def _cn_id_ok(s: str) -> bool:
    s = str(s).strip().upper()
    if not re.fullmatch(
        r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dX]", s
    ):
        return False
    w = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    m = "10X98765432"
    return m[sum(int(c) * w[i] for i, c in enumerate(s[:17])) % 11] == s[17]


def _luhn_ok(s: str) -> bool:
    d = [int(c) for c in str(s) if c.isdigit()]
    if not 16 <= len(d) <= 19:
        return False
    tot = 0
    for i, x in enumerate(reversed(d)):
        if i % 2 == 1:
            x *= 2
            if x > 9:
                x -= 9
        tot += x
    return tot % 10 == 0


# ---------------------------------------------------------------- 单条匹配


# 记录本轮扫描中因正则写坏而失效的规则（配置坏了要说出来，不能静默跳过）
INVALID_RULES: set = set()
_MATCH_ORD = [0]  # 最近一次 match_rule 命中的序号（同一规则内第 n 次）
_LAST_MATCHES = [[]]  # 兼容保留
_OCC_CACHE = {}  # text -> {值: [每次出现的起始偏移]}

def match_rule(rule, text: str, want_offset: bool = False, occurrence: int = 0):
    """返回命中的原文（默认）或 (命中原文, 起始偏移, 结束偏移)。

    want_offset / occurrence 只给脱敏定位用：
      * 偏移必须取自 match 对象本身；用 str.find 永远返回第一处 —— 实测
        P109 的 10.1.2.3、P118 的 10.1.2.4 就是这样漏脱的；
      * occurrence 是「该值在整块文本里的第 n 次出现」，跨规则统一计数。
    """
    try:
        res = _match_rule_inner(rule, text)
    except Exception:
        res = None
    if not want_offset or not res:
        return res
    # 复用同一份候选（不同规则可能在同一文本上重复扫描，但不影响正确性）
    cand = _OCC_CACHE.get(text)
    if cand is None or res not in cand:
        cand = {}
        for mm in re.finditer(re.escape(res), text):
            cand.setdefault(res, []).append(mm.start())
        _OCC_CACHE.clear()
        _OCC_CACHE[text] = cand
    starts = cand.get(res) or []
    if not starts or not (0 <= occurrence < len(starts)):
        return (res, -1, -1)
    s = starts[occurrence]
    return (res, s, s + len(res))



def _match_rule_inner(rule, text: str):
    det = rule.get("detector") or rule
    pat = det.get("pattern")
    if not pat or not text:
        return None
    if det.get("neg_context") and re.search(det["neg_context"], text):
        return None
    for ctx in det.get("exclude_context") or ():
        if ctx in text:
            return None
    if det.get("context_required") and not re.search(det["context_required"], text):
        return None

    ex_vals = set(det.get("exclude_values") or ())
    ex_pre = set(det.get("exclude_prefixes") or ())

    if det.get("checksum") in ("cn_id_18", "luhn"):
        try:
            _cm = list(re.finditer(pat, text))
        except re.error:
            return None
        _LAST_MATCHES[0] = _cm
        for n_, m in enumerate(_cm):
            s = m.group(0)
            if det["checksum"] == "cn_id_18" and _cn_id_ok(s):
                _MATCH_ORD[0] = n_
                return s
            if det["checksum"] == "luhn" and _luhn_ok(s):
                _MATCH_ORD[0] = n_
                return s
        return None

    try:
        _it = list(re.finditer(pat, text))
    except re.error as e:
        # 规则写坏不能吞掉整次扫描：该规则计为「不可用」，并登记到 INVALID_RULES
        INVALID_RULES.add(str(det.get("id") or rule.get("id") or "?"))
        return None
    _LAST_MATCHES[0] = _it
    for n_, m in enumerate(_it):
        g = m.group(0)
        vals = [x for x in (m.groups() or ()) if x] or [g]
        if any(v in ex_vals for v in vals):
            continue
        if ex_pre and g.split("-")[0] in ex_pre:
            continue
        _MATCH_ORD[0] = n_
        return g
    return None


def _is_placeholder(text: str) -> bool:
    return "已移除" in text or "***" in text


# ---------------------------------------------------------------- 取文本块

def blocks_docx(path: Path):
    with zipfile.ZipFile(path) as z:
        xml = z.read("word/document.xml").decode("utf-8", "replace")
    out = []
    for i, p in enumerate(re.findall(r"<w:p[ >].*?</w:p>", xml, flags=re.S), 1):
        t = "".join(re.findall(r"<w:t[^>]*>(.*?)</w:t>", p, flags=re.S))
        t = html.unescape(re.sub(r"<[^>]+>", "", t)).strip()
        if t:
            out.append({"loc": "P%d" % i, "text": t, "header": None, "sid": None})
    return out


def blocks_xlsx(path: Path):
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            sx = z.read("xl/sharedStrings.xml").decode("utf-8", "replace")
            for si in re.findall(r"<si>(.*?)</si>", sx, flags=re.S):
                shared.append(
                    html.unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", si, flags=re.S)))
                )
        sheet_names = {}
        if "xl/workbook.xml" in names:
            wbx = z.read("xl/workbook.xml").decode("utf-8", "replace")
            for i, n in enumerate(re.findall(r"<sheet\b[^>]*?name=\"([^\"]+)\"", wbx), 1):
                sheet_names[i] = n
        sheets = sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
        out = []
        for si, sh in enumerate(sheets, 1):
            sname = sheet_names.get(si, "sheet%d" % si)
            xml = z.read(sh).decode("utf-8", "replace")
            header = {}
            header_row_seen = False
            for rnum, body in re.findall(
                r'<row[^>]*r="(\d+)"[^>]*>(.*?)</row>', xml, flags=re.S
            ):
                cells = {}
                for m in re.finditer(
                    r'<c[^>]*r="([A-Z]+)(\d+)"([^>]*?)(?:/>|>(.*?)</c>)', body, flags=re.S
                ):
                    col, _rn, attrs, inner = m.group(1), m.group(2), m.group(3), (m.group(4) or "")
                    v = re.search(r"<v>(.*?)</v>", inner, flags=re.S)
                    if not v:
                        continue
                    val, sid = v.group(1), None
                    if 't="s"' in attrs:
                        sid = int(val)
                        val = shared[sid] if sid < len(shared) else ""
                    if val:
                        cells[col] = (val, sid)
                if not header and not header_row_seen:
                    # 第一个非空行即表头：只登记列名，不产出任何命中。
                    # 注意：A1 常是跨列合并的说明文字，不能当表头用，所以取「第一个
                    # 有 >=3 个非空单元格的行」作为表头行。
                    if len(cells) >= 3:
                        header = {c: v[0] for c, v in cells.items()}
                        header_row_seen = True
                    continue
                if not header:
                    # 表头之前的多行说明区：正常扫描，不套表头语义
                    pass
                for col, (val, sid) in cells.items():
                    out.append(
                        {
                            "loc": "%s!%s%s" % (sname, col, rnum),
                            "text": val,
                            "header": header.get(col),
                            "sid": sid,
                        }
                    )
        return out, shared


def _import_pdf_engine():
    """按顺序找 PDF 解析引擎，返回 (module, 来源标记) 或 (None, 原因)。

    实测：QwenPaw 插件跑在自己的 runtime（bundled interpreter）里，
    用户 `pip install pymupdf` 装到系统 python 后插件**看不到** → 直接报
    「没装」。所以除了正常 import，还要去用户的 site-packages 里捞一次。
    """
    try:
        import pymupdf  # 首选
        return pymupdf, "pymupdf"
    except Exception:
        pass
    try:
        import fitz  # 旧名
        return fitz, "fitz"
    except Exception:
        pass
    # 兜底：把宿主解释器的 site-packages 加进 sys.path 再试（插件子进程默认不带）
    import sys as _sys
    import glob as _glob
    cands = []
    try:
        import site as _site
        cands.extend(_site.getsitepackages())
        cands.append(_site.getusersitepackages())
    except Exception:
        pass
    _home = os.path.expanduser("~")
    _local = os.environ.get("LOCALAPPDATA") or os.path.join(_home, "AppData", "Local")
    _pyenv = os.environ.get("PYENV_ROOT") or os.path.join(_home, ".pyenv")
    for pat in (
        os.path.join(_home, "AppData", "Roaming", "Python", "Python3*", "site-packages"),
        os.path.join(_local, "Programs", "Python", "Python3*", "Lib", "site-packages"),
        os.path.join(_pyenv, "versions", "*", "Lib", "site-packages"),
        os.path.join(_pyenv, "versions", "*", "lib", "python3*", "site-packages"),
    ):
        cands.extend(_glob.glob(pat))
    for c in cands:
        if c and os.path.isdir(c) and c not in _sys.path:
            _sys.path.append(c)
    for name in ("pymupdf", "fitz"):
        try:
            mod = __import__(name)
            return mod, name + "@external"
        except Exception:
            continue
    return None, "pdf_parser_missing"


def blocks_pdf(path: Path):
    pymupdf, src_tag = _import_pdf_engine()
    if pymupdf is None:
        return None, "pdf_parser_missing"
    out = []
    doc = pymupdf.open(str(path))
    chars = 0
    for i in range(doc.page_count):
        for b in doc[i].get_text("blocks"):
            x0, y0, x1, y1, text, _bno, btype = b
            if btype != 0:
                continue
            t = text.strip()
            if not t:
                continue
            chars += len(t)
            out.append(
                {
                    "loc": "P%d@[%d,%d]" % (i + 1, round(x0), round(y0)),
                    "text": t,
                    "header": None,
                    "sid": None,
                    "page": i + 1,
                    "y": round(y0),
                }
            )
    pages = doc.page_count
    doc.close()
    if pages and chars / pages < 50:
        # 稀疏文本层：可能只覆盖页眉页脚，正文是图。不能报「干净」。
        return out, ("sparse_text_layer" if out else "no_text_layer")
    return out, None


def blocks_text(path: Path):
    raw = path.read_bytes()
    for enc in ("utf-8", "gb18030", "utf-16"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", "replace")
    return [
        {"loc": "L%d" % i, "text": ln, "header": None, "sid": None}
        for i, ln in enumerate(text.splitlines(), 1)
        if ln.strip()
    ]


def blocks_pptx(path: Path):
    """pptx 用标准库解析：每页 ppt/slides/slideN.xml 里的 <a:t> 文本，位置=页号。"""
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        slides = []
        for n in names:
            m = re.match(r"ppt/slides/slide(\d+)\.xml$", n)
            if m:
                slides.append((int(m.group(1)), n))
        slides.sort()
        out = []
        for idx, (num, name) in enumerate(slides, 1):
            xml = z.read(name).decode("utf-8", "replace")
            texts = re.findall(r"<a:t>(.*?)</a:t>", xml, flags=re.S)
            for t in texts:
                t = html.unescape(t).strip()
                if t:
                    out.append(
                        {"loc": "S%d" % num, "text": t, "header": None, "sid": None}
                    )
        return out

BLOCK_READERS = {
    ".docx": blocks_docx,
    ".xlsx": blocks_xlsx,
    ".xlsm": blocks_xlsx,
    ".pptx": blocks_pptx,
    ".pdf": blocks_pdf,
    ".md": blocks_text,
    ".txt": blocks_text,
    ".csv": blocks_text,
}

UNSUPPORTED_HINT = {
    ".doc": "旧版 .doc 二进制格式不支持，请另存为 .docx",
    ".xls": "旧版 .xls 二进制格式不支持，请另存为 .xlsx",
}



# ---------------------------------------------------------------- 跨 run / 跨段落补检
# Word 常把一个手机号拆成多个 <w:t>（甚至跨段落）。段落级拼接已能处理同段落拆分，
# 跨段落拆分需要「相邻块拼接后重扫」。这里对 docx 的相邻块做一次滑动窗口补检。

_JOIN_WINDOW = 3  # 相邻几块拼接（2~3 足够覆盖一个 11 位手机号的常见拆法）
_JOIN_LIMIT = 8000  # 单次拼接扫描上限；超出走 _sliding_join 裁剪，不再整窗跳过
_CHAIN_GAP = 120  # PDF 块「相邻」判定：同页且纵向坐标差 <= 该值（磅），约 3 行正文
_PRI = {"L1": 3, "L2": 2, "L3": 1}  # 层优先级：数值大者优先


def _sliding_join(a: str, b: str, limit: int = _JOIN_LIMIT):
    """把两块拼接但裁剪到 limit 以内：尾部 limit/2 + 头部 limit/2，
    保证「块边界附近被拆断的值」仍落在扫描文本里。"""
    if len(a) + len(b) <= limit:
        return a + b
    half = limit // 2
    return a[-half:] + b[:half]



def _verify_boundary(value: str, left: str, right: str, span: int = 8) -> bool:
    """两块情形：确认 value 是「left 尾部 + right 头部」拼出来的。

    判据：存在切点 k，使 value[:k] 是 left 的后缀 **且** value[k:] 是 right 的前缀。
    命中值若能在单一侧完整出现，说明并非跨块，返回 False。
    """
    if value in left or value in right:
        return False
    n = len(value)
    for k in range(max(1, n - span * 2), min(n, span * 2) + 1):
        if k >= n:
            break
        if left.endswith(value[:k]) and right.startswith(value[k:]):
            return True
    return False


def _verify_chain(value: str, texts, span: int = 10) -> bool:
    """多块情形（压平后的 PDF）：按顺序把 value 切片喂给游标，
    每块必须贡献一段非空前缀。全部吃完才算真跨块。

    这样既认「A尾+B头」，也认「A尾+B全+C全+D头」，同时拒绝乱序拼接。
    """
    if any(value in t for t in texts):
        return False
    pos = 0
    n = len(value)
    for t in texts:
        if pos >= n:
            break
        best = 0
        # 该块能从 value[pos:] 开头匹配多长（允许块首有少量前后缀噪音）
        for skip in range(0, min(span, n - pos) + 1):
            rest = value[pos + skip :]
            m = 0
            while m < len(rest) and m < len(t) and rest[m] == t[m]:
                m += 1
            if m > best:
                best = m
                best_skip = skip
        if best > 0:
            pos += best_skip + best
    return pos >= n

def _group_blocks(blocks, gap: int = _CHAIN_GAP):
    """把块按顺序切成若干「相邻组」。组内相邻块拼接后再扫，组间不拼。

    docx：组 = 连续段落（gap 取默认值，几乎每段都相邻）。
    pdf ：按页面 + 纵向坐标判定相邻（同一页且 y 差在 gap 内），
          因此表格里被切成碎片的单元格仍属同一组，而页与页之间不拼。
    """
    groups, cur = [], []
    for b in blocks:
        if not cur:
            cur = [b]
            continue
        if _is_adjacent(cur[-1], b, gap):
            cur.append(b)
        else:
            groups.append(cur)
            cur = [b]
    if cur:
        groups.append(cur)
    return groups


def _is_adjacent(a, b, gap):
    pa, pb = a.get("page"), b.get("page")
    if pa is not None and pb is not None:
        if pa != pb:
            return False  # 跨页不拼：页脚页眉会把两页拼出假命中
        ya, yb = a.get("y"), b.get("y")
        if ya is not None and yb is not None:
            return abs(yb - ya) <= gap or ya == yb
        return True
    return True  # 非 PDF（docx 等）：顺序即相邻


def _scan_group(blocks, rules, single_hits):
    """组内滑动窗口补检：拼接后重扫，再用边界校验剔除伪拼接。"""
    cand = []
    n = len(blocks)
    for i in range(n - 1):
        for w in range(2, _JOIN_WINDOW + 1):
            if i + w > n:
                break
            win = blocks[i : i + w]
            if w == 2:
                merged = _sliding_join(win[0]["text"], win[1]["text"])
            else:
                merged = "".join(b["text"] for b in win)
                if len(merged) > _JOIN_LIMIT:
                    merged = _sliding_join(win[0]["text"], win[1]["text"])
            if not merged:
                continue
            texts = [b["text"] for b in win]
            for layer, r in rules:
                h = match_rule(r, merged)
                if not h or len(h) < 8:
                    continue
                if any(h in t for t in texts):
                    continue  # 单块里已完整存在，单块扫描早报过
                ok = (
                    _verify_boundary(h, texts[0], texts[1])
                    if len(texts) == 2
                    else _verify_chain(h, texts)
                )
                if not ok:
                    continue
                cand.append(
                    {
                        "i": i,
                        "j": i + w - 1,
                        "loc": "%s~%s" % (win[0]["loc"], win[-1]["loc"]),
                        "layer": layer,
                        "rule": r["id"],
                        "level": r.get("level"),
                        "hit": h[:60],
                        "by": "cross_block",
                        "sid": None,
                    }
                )
    return cand


def _dedup_cross(cand):
    """同值只保留区间最窄的一条。"""
    out = []
    for c in sorted(cand, key=lambda x: (x["i"], x["j"])):
        dup = False
        for o in out:
            if o["hit"] == c["hit"] and c["i"] >= o["i"] and c["j"] <= o["j"]:
                dup = True
                break
        if dup:
            continue
        out.append(c)
    return out


def _cross_block_scan(blocks, rules, single_hits, grouping=False):
    """对相邻块拼接后重扫，补出被拆断的命中。

    演进（前四版都记在这里，避免重踩）：
      v1 无收敛              → 1 个手机号出 5 条
      v2 规则已命中即整体放弃 → 跨块段永久静默
      v3 (块,规则) 级去重     → 冒出与单块重复的条目
      v4 按命中值偏移去重      → docx 正确
      v5 (>4000 字) 整窗 continue → 静默漏报，改滑动裁剪
      v6 分组：docx 按段落相邻、pdf 按页内纵向相邻；两块用 _verify_boundary，
         多块（PDF 表格被切成 N 段）用 _verify_chain 顺序校验
    """
    groups = _group_blocks(blocks) if grouping else [blocks]
    out = []
    for g in groups:
        if len(g) < 2:
            continue
        single = [h for h in single_hits]
        out.extend(_scan_group(g, rules, single))
    out = _dedup_cross(out)
    for c in out:
        c.pop("i", None)
        c.pop("j", None)
    return out

def _layer_pri(layer: str) -> int:
    # 层优先级：L1 通用规则优先于 L2 组织规则，L3 行业包最低
    return _PRI.get(layer, 1)


def scan_file(path, packs=("L2", "credential"), rules_dir=None):
    """扫描一个文件，返回 dict。永不抛异常给调用方，失败即 degraded。"""
    p = Path(path)
    if not p.exists():
        return {"status": "error", "reason": "file_not_found", "path": str(p)}
    ext = p.suffix.lower()
    reader = BLOCK_READERS.get(ext)
    if reader is None:
        return {
            "status": "unsupported",
            "reason": UNSUPPORTED_HINT.get(ext, "不支持的文件类型: %s" % ext),
            "path": str(p),
        }

    shared = None
    try:
        got = reader(p)
        if isinstance(got, tuple):
            blocks, warn = got
            if len(got) == 2 and isinstance(got[1], list):
                blocks, shared = got
                warn = None
        else:
            blocks, warn = got, None
    except Exception as e:  # 解析失败不静默
        return {"status": "degraded", "reason": "parse_failed: %s" % e, "path": str(p)}

    if blocks is None:
        return {
            "status": "degraded",
            "reason": "pdf_parser_missing",
            "advice": "检查 PDF 需安装 pymupdf（pip install pymupdf）；未检查不等于干净",
            "path": str(p),
        }

    rules = load_rules(packs, rules_dir)
    INVALID_RULES.clear()
    hit_map = {}
    for b in blocks:
        text = b["text"]
        if not text or _is_placeholder(text):
            continue
        _occ = {}
        for layer, r in rules:
            _probe = match_rule(r, text)
            if not _probe:
                continue
            _k = (r["id"], _probe)
            _n = _occ.get(_k, 0)
            _occ[_k] = _n + 1
            got = match_rule(r, text, want_offset=True, occurrence=_n)
            if not got:
                continue
            h, s0, s1 = got
            key = (b["loc"], r.get("level"))
            prev = hit_map.get(key)
            if prev is None or _layer_pri(layer) > _layer_pri(prev["layer"]):
                hit_map[key] = {
                    "loc": b["loc"],
                    "layer": layer,
                    "rule": r["id"],
                    "level": r.get("level"),
                    "hit": h[:60],
                    "span": [s0, s1],
                    "full": h,
                    "by": "regex",
                    "sid": b.get("sid"),
                }
        hdr = b.get("header")
        if hdr and HDR_SENSITIVE.search(hdr):
            if (b["loc"], "block") not in hit_map:
                hit_map[(b["loc"], "block")] = {
                    "loc": b["loc"],
                    "layer": "L2",
                    "rule": "credential_by_header",
                    "level": "block",
                    "hit": text[:20],
                    "by": "header=%s" % hdr,
                    "sid": b.get("sid"),
                }

    if ext in (".docx", ".pdf") and blocks:
        single = [v for v in hit_map.values() if v.get("by") != "cross_block"]
        # 主 map 的 key 是 (loc, level)，爬块条目 level 恒为 block，
        # 因此不能用主 key 判重（会与块级命中撞车被静默丢弃）。
        # 跨块条目单独收集，再按 (规则, 命中值) 去重后并入。
        cross_list = _cross_block_scan(blocks, rules, single, grouping=(ext == ".pdf"))
        seen_cross = set()
        for x in cross_list:
            ck = (x["rule"], x["hit"])
            if ck in seen_cross:
                continue
            seen_cross.add(ck)
            hit_map[(x["loc"], "cross:" + x["rule"])] = x

    findings = sorted(hit_map.values(), key=lambda x: (x["loc"], str(x["level"])))
    counts = {}
    for f in findings:
        counts[f["level"]] = counts.get(f["level"], 0) + 1

    result = {
        "status": "degraded" if warn else "ok",
        "path": str(p),
        "format": ext.lstrip("."),
        "blocks": len(blocks),
        "findings": findings,
        "counts": counts,
        "rules_loaded": len(rules),
        "packs": list(packs),
        "dependency": dependency_status(),
        "rules_invalid": sorted(INVALID_RULES),
    }
    if INVALID_RULES:
        result["warn_rules_invalid"] = (
            "以下规则的正则写错已跳过，本次扫描未应用它们：%s —— 请检查规则文件"
            % ", ".join(sorted(INVALID_RULES))
        )
    if warn == "no_text_layer":
        result["reason"] = "no_text_layer"
        result["advice"] = "该 PDF 无文本层（扫描件），本工具不对其做隐私判定；请先 OCR 再检查。未检查不等于干净。"
    elif warn == "sparse_text_layer":
        result["reason"] = "sparse_text_layer"
        result["advice"] = (
            "该 PDF 文本层很稀疏（每页不足 50 字符），很可能正文是扫描图："
            "上面 list 的是有文本层部分的结果，**图像内文字完全未检查**。请先 OCR 再判定。"
        )
    return result


def _esc_keep_entities(s: str) -> str:
    """转义裸 & < >，但保留 &#10; 等既有字符引用。"""
    s = re.sub(r"&(?!#\d+;|#x[0-9a-fA-F]+;|amp;|lt;|gt;|quot;|apos;)", "&amp;", s)
    return s.replace("<", "&lt;").replace(">", "&gt;")


PLACEHOLDER = {
    "redeem_code": "<兑换码已移除>",
    "credential_by_header": "<口令已移除>",
    "credential_inline": "<口令已移除>",
    "credential_exposure": "<口令已移除>",
    "cn_id_card": "<身份证已移除>",
    "cn_mobile": "<手机号已移除>",
    "bank_card_luhn": "<银行卡已移除>",
    "email": "<邮箱已移除>",
    "passport_like": "<证件号已移除>",
}


def _mask_for(finding):
    """命中的级别决定占位符；返回 None 表示不脱敏（只提示）。"""
    rid = finding["rule"]
    if rid in PLACEHOLDER:
        return PLACEHOLDER[rid]
    lvl = finding.get("level")
    if lvl == "block":
        return "<已移除>"
    if lvl == "confirm":
        return "<已隐去>"
    if lvl == "warn":
        return "<已隐去>"
    return None


def _rects_for_value(page, x, y, values, pymupdf=None):
    """在「命中块那一行」里定位 values 对应的文字矩形。

    从行内**最靠左、且以 values 的数字核心结尾**的那一段开始取，
    不依赖块的 x（块 x 常是整段起点，会连带盖掉左边的标签或相邻单元格）。
    命中值里去掉中文标签后剩下的数字核心（如 9000-9001）才是唯一锚。
    """
    import re as _re2
    words = [w[:5] for w in page.get_text("words")
             if not (w[3] < y - 4 or w[1] > y + 22)]
    if not words:
        return []
    words.sort(key=lambda t: t[0])
    hit_raw = "".join(values.split())
    core = _re2.sub(r"[^0-9A-Za-z.:\-]", "", hit_raw)
    if not core:
        return []
    n = len(words)
    best = None
    for s in range(n):
        run = ""
        for e in range(s, n):
            run += "".join(words[e][4].split())
            if core in run:
                span = e - s + 1
                if best is None or span < best[0]:
                    best = (span, s, e)
                break
            if len(run) > len(core) + 30:
                break
    if best is None:
        return []
    _, s, e = best
    return [pymupdf.Rect(w[0], w[1], w[2], w[3]) for w in words[s:e + 1]]


def _redact_pdf(src, dst, staged):
    """PDF 脱敏：从内容流中真正摘除命中字形，覆写占位符，另存副本。

    三条要点（都踩过坑）：
      1. 只画白框不改内容流 = 假脱敏，文本提取照样拿到原值；必须 apply_redactions；
      2. 表格相邻单元格常有相似值（原值 9000-9001 / 新值 9000-9005），
         定位必须收敛在命中块对应的单元格内，否则会连带盖掉相邻单元格；
      3. 命中值可能被换行拆开（"端口\\n9000-9001"），按去空白口径匹配。
    """
    try:
        import pymupdf
    except Exception:
        return 0
    try:
        doc = pymupdf.open(str(src))
    except Exception:
        return 0

    import re as _re
    _LOC = _re.compile(r"P(\d+)@\[(\d+),(\d+)\]")
    page_jobs = {}
    for f in staged:
        value = f.get("full") or f.get("hit") or ""
        if not value:
            continue
        values = "".join(value.split())
        m = _LOC.search(f.get("loc") or "")
        if not m:
            continue
        pno, x, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if 1 <= pno <= doc.page_count:
            page_jobs.setdefault(pno, []).append((x, y, values))

    done = 0
    for pno, jobs in page_jobs.items():
        page = doc[pno - 1]
        for x, y, values in jobs:
            rects = _rects_for_value(page, x, y, values, pymupdf)
            if not rects:
                continue
            r = rects[0]
            for q in rects[1:]:
                r |= q
            # 不写占位文本：PDF 是排版成品，写入中文占位符要嵌字体（中文每页+2MB），
            # 且宽度放不下会出现「9000-9005」残字。遮盖 + 删字形已足够。
            page.add_redact_annot(r, fill=(1, 1, 1))
            done += 1
        try:
            page.apply_redactions()
        except Exception:
            pass
    doc.save(str(dst), garbage=3, deflate=True)
    doc.close()
    return done


def redact_file(path, out_dir=None, packs=("L2", "credential"), rules_dir=None,
                mask_levels=("block", "confirm", "warn"), mask_mode="robust"):
    """在副本上脱敏；原文件不动。返回副本路径与复核结果。"""
    src = Path(path)
    scan = scan_file(src, packs, rules_dir)
    if scan["status"] in ("error", "unsupported"):
        return {"status": scan["status"], "reason": scan.get("reason"), "source": str(src)}

    findings = [f for f in scan.get("findings", []) if f.get("level") in mask_levels]
    staged = [f for f in findings if _mask_for(f)]

    root = Path(out_dir) if out_dir else (src.parent / "deliver_gate_out")
    root.mkdir(parents=True, exist_ok=True)
    dst = root / ("%s_redacted%s" % (src.stem, src.suffix))

    ext = src.suffix.lower()
    replaced = 0
    if ext in (".xlsx", ".xlsm") and staged:
        replaced = _redact_xlsx(src, dst, staged)
    elif ext == ".docx" and staged:
        # 段落级补检：scan_file 的 hit_map 按 (loc, level) 去重，
        # 同段落同规则的第二处命中会被吞掉（实测 P109 的 10.1.2.3）。
        # 脱敏前按段落文本重扫，把同段内「该规则的所有命中」都补进 staged。
        extra = []
        _got = blocks_docx(src)
        _blist = _got[0] if isinstance(_got, tuple) else _got
        for b in (_blist or []):
            txt = b["text"]
            for layer, r in load_rules(packs, rules_dir):
                if (r.get("level") or "block") not in mask_levels:
                    continue
                seen = set(f.get("full") or f.get("hit") for f in staged)
                try:
                    for mm in re.finditer((r.get("detector") or r).get("pattern") or "", txt):
                        v = mm.group(0)
                        if v in seen or not _mask_for({"rule": r["id"], "level": r.get("level")}):
                            continue
                        if not _is_placeholder(v):
                            seen.add(v)
                            extra.append({
                                "loc": b["loc"], "rule": r["id"], "level": r.get("level"),
                                "hit": v, "full": v, "by": "para_resweep", "sid": b.get("sid"),
                            })
                except re.error:
                    continue
        if extra:
            staged = staged + extra
        replaced = _redact_docx(src, dst, staged)
    elif ext == ".pdf" and staged:
        replaced = _redact_pdf(src, dst, staged)
        if not replaced:
            shutil.copy2(src, dst)
    elif ext in (".txt", ".md", ".csv") and staged:
        replaced = _redact_text(src, dst, staged, mask_mode)
    else:
        shutil.copy2(src, dst)

    verify = scan_file(dst, packs, rules_dir)
    residual = [f for f in verify.get("findings", []) if f.get("level") in mask_levels]
    residual = [f for f in residual if not _is_placeholder(f.get("hit", ""))]

    return {
        "status": "ok",
        "source": str(src),
        "redacted_copy": str(dst),
        "original_untouched": True,
        "staged": len(staged),
        "replaced": replaced,
        "placeholders": (
            sum(1 for f in verify.get("findings", []) if _is_placeholder(f.get("hit", "")))
            if verify.get("findings") is not None
            else None
        ),
        "residual_block": len(residual),
        "residual_detail": residual[:20],
        "verify_status": verify["status"],
    }


# Unicode 不安全字符的「肉眼同形」替代（避免人的肉眼看不出来，机器可查）
_FORGE = {
    " ": "\u00a0",    # 空格 -> 不间断空格（不会被文本编辑器顺手清理）
    "-": "\u2011",    # 连字符 -> 不换行连字符
    ":": "\uff1a",    # 冒号 -> 全角
    ".": "\u2024",    # 点 -> 单点前导符
    "@": "\uff20",    # @ -> 全角
    "0": "\uff10", "1": "\uff11", "2": "\uff12", "3": "\uff13", "4": "\uff14",
    "5": "\uff15", "6": "\uff16", "7": "\uff17", "8": "\uff18", "9": "\uff19",
    "A": "\uff21", "B": "\uff22", "C": "\uff23", "D": "\uff24", "E": "\uff25",
    "F": "\uff26", "G": "\uff27", "H": "\uff28", "I": "\uff29", "J": "\uff2a",
    "K": "\uff2b", "L": "\uff2c", "M": "\uff2d", "N": "\uff2e", "O": "\uff2f",
    "P": "\uff30", "Q": "\uff31", "R": "\uff32", "S": "\uff33", "T": "\uff34",
    "U": "\uff35", "V": "\uff36", "W": "\uff37", "X": "\uff38", "Y": "\uff39",
    "Z": "\uff3a",
    "a": "\uff41", "b": "\uff42", "c": "\uff43", "d": "\uff44", "e": "\uff45",
    "f": "\uff46", "g": "\uff47", "h": "\uff48", "i": "\uff49", "j": "\uff4a",
    "k": "\uff4b", "l": "\uff4c", "m": "\uff4d", "n": "\uff4e", "o": "\uff4f",
    "p": "\uff50", "q": "\uff51", "r": "\uff52", "s": "\uff53", "t": "\uff54",
    "u": "\uff55", "v": "\uff56", "w": "\uff57", "x": "\uff58", "y": "\uff59",
    "z": "\uff5a",
}


def _safe_mask(finding, mode: str = "robust") -> str:
    """按模式给出替换文本。

    robust（默认）：换成同形 Unicode 字符 —— 人眼看着是「已移除/已隐去」，
        机器正则不再命中，且不引入新的敏感模式。
    placeholder：换成中文占位符 —— 可读性最好，但*作者本人*一眼就知道被处理过。
    """
    if mode == "placeholder":
        return _mask_for(finding) or "<已移除>"
    lvl = finding.get("level")
    base = "已移除" if lvl == "block" else "已隐去"
    return "".join(_FORGE.get(ch, ch) for ch in base)


def _redact_text(src: Path, dst: Path, findings, mode: str = "robust") -> int:
    """纯文本 / Markdown / CSV 脱敏：按命中值替换为占位符。

    实测踩过的坑：这三类格式原来落到 `else: shutil.copy2` 分支 ——
    扫描报 5 条命中、脱敏却原样复制，副本里原值一条不少（假脱敏）。
    编码：优先沿用原文件编码，失败回退 utf-8。
    """
    raw = src.read_bytes()
    enc = "utf-8"
    for cand in ("utf-8-sig", "utf-8", "gb18030", "utf-16"):
        try:
            text = raw.decode(cand)
            enc = cand
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", "replace")
    done = 0
    for f in findings:
        value = f.get("full") or f.get("hit") or ""
        if not value:
            continue
        mask = _safe_mask(f, mode)
        if not mask:
            continue
        value = value.strip()
        if not value or value not in text:
            continue
        text = text.replace(value, mask)
        done += 1
    dst.write_bytes(text.encode(enc if enc != "utf-8-sig" else "utf-8-sig"))
    return done


def _redact_xlsx(src: Path, dst: Path, findings) -> int:
    with zipfile.ZipFile(src) as z:
        items = {n: z.read(n) for n in z.namelist()}
    sx = items["xl/sharedStrings.xml"].decode("utf-8", "replace")
    sis = re.findall(r"<si>(.*?)</si>", sx, flags=re.S)
    texts = [
        html.unescape("".join(re.findall(r"<t[^>]*>(.*?)</t>", s, flags=re.S))) for s in sis
    ]
    targets = {}
    for f in findings:
        sid = f.get("sid")
        if sid is not None and 0 <= sid < len(texts):
            targets[sid] = _mask_for(f)
    for sid, val in targets.items():
        texts[sid] = val
    head = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'count="%d" uniqueCount="%d">' % (len(texts), len(texts))
    )
    body = "".join("<si><t>%s</t></si>" % _esc_keep_entities(t) for t in texts)
    items["xl/sharedStrings.xml"] = (head + body + "</sst>").encode("utf-8")
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zo:
        for n, b in items.items():
            zo.writestr(n, b)
    return len(targets)


def _redact_docx(src: Path, dst: Path, findings) -> int:
    """docx 脱敏：段落级替换，按 (段落, 值, 第几次出现) 精确落位。

    三次实测踩坑（都已修）：
      ① 全局 `xml.replace` 跨段落误删相邻值 —— P109 把 10.1.2.3 一起换掉；
      ② 同段同值出现两次，`str.find` 只认第一处 —— P109/P118 第二处漏脱；
      ③ **扫描给的 span 会错位**：`text.find(hit)` 在本段里有更早的同前缀值时
         拿到的是别人的位置 —— P109 报 span[21,33] 实际指的是 "3 / 出厂 192.1"。
    现行：不再信 span，改用「段落纯文本 + 值 + 该值在本段的序号」定位。
    """
    with zipfile.ZipFile(src) as z:
        items = {n: z.read(n) for n in z.namelist()}
    xml = items["word/document.xml"].decode("utf-8", "replace")
    paras = list(re.finditer(r"<w:p[ >].*?</w:p>", xml, flags=re.S))

    jobs = {}
    for f in findings:
        mm = re.fullmatch(r"P(\d+)", f.get("loc") or "")
        value = (f.get("full") or f.get("hit") or "").strip()
        mask = _mask_for(f) or ""
        if not mm or not value or not mask:
            continue
        jobs.setdefault(int(mm.group(1)) - 1, []).append((value, mask))

    # 同段内「规则 A 的值包含规则 B 的值」时，先换长的：
    # 实测 P118 里 10.1.2.4 先被 internal_hosts 换掉，
    # 后面的 10.1.2.4:502（带端口）就只能匹配到前半截，导致残留。
    for idx in jobs:
        jobs[idx] = sorted(dict.fromkeys(jobs[idx]), key=lambda t: -len(t[0]))

    rebuilt, count = {}, 0
    for idx, todo in jobs.items():
        if not (0 <= idx < len(paras)):
            continue
        block = paras[idx].group(0)
        tm_list = list(re.finditer(r"(<w:t[^>]*>)(.*?)(</w:t>)", block, flags=re.S))
        if not tm_list:
            continue
        plain = "".join(html.unescape(t.group(2)) for t in tm_list)
        new_plain = plain
        for value, mask in todo:
            j = new_plain.find(value)
            if j >= 0:
                new_plain = new_plain[:j] + mask + new_plain[j + len(value):]
                count += 1
        if new_plain == plain:
            continue
        first = tm_list[0]
        seg = (block[: first.start(2)]
               + html.escape(new_plain, quote=False)
               + block[first.end(2):])
        for t in reversed(tm_list[1:]):
            seg = seg[: t.start()] + seg[t.end():]
        rebuilt[idx] = seg

    out, last = [], 0
    for i, pm in enumerate(paras):
        out.append(xml[last:pm.start()])
        out.append(rebuilt.get(i, pm.group(0)))
        last = pm.end()
    out.append(xml[last:])
    xml = "".join(out)

    items["word/document.xml"] = xml.encode("utf-8")
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zo:
        for n, b in items.items():
            zo.writestr(n, b)
    return count



def rules_summary(rules_dir=None):
    d = Path(rules_dir) if rules_dir else (HERE / "rules")
    l1 = json.loads((d / "L1_common.json").read_text(encoding="utf-8"))
    l2 = json.loads((d / "L2_org.template.json").read_text(encoding="utf-8"))
    l3 = json.loads((d / "L3_industry_packs.json").read_text(encoding="utf-8"))
    return {
        "L1": [r["id"] for r in l1["rules"]],
        "L2": [k for k, v in l2["entities"].items() if v.get("pattern")],
        "L3": {k: [r["id"] for r in v["rules"]] for k, v in l3["packs"].items()},
        "total": len(l1["rules"])
        + len([1 for v in l2["entities"].values() if v.get("pattern")])
        + sum(len(v["rules"]) for v in l3["packs"].values()),
    }


def _work_dir() -> Path:
    try:
        from qwenpaw.constant import WORKING_DIR  # type: ignore

        return Path(WORKING_DIR)
    except Exception:
        return Path(os.environ.get("QWENPAW_WORKING_DIR") or os.getcwd())



# ---------------------------------------------------------------- 子进程 worker 入口

def _worker_main(argv=None):
    """供 `python plugin.py <cmd> <path>` 使用。

    与工具入口同逻辑，区别只在于：进程退出即释放内存，适合超大文件或
    不希望阻塞 Agent 进程的场景。返回码 0=成功，2=参数错误，3=扫描异常。
    """
    import argparse

    ap = argparse.ArgumentParser(prog="plugin.py", add_help=True)
    ap.add_argument("cmd", choices=["scan", "redact", "rules", "deps"])
    ap.add_argument("path", nargs="?", default="")
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--packs", default="L2,credential")
    a = ap.parse_args(argv)
    packs = tuple(p.strip() for p in a.packs.split(",") if p.strip())
    try:
        if a.cmd == "scan":
            out = scan_file(Path(a.path).expanduser(), packs)
        elif a.cmd == "redact":
            out = redact_file(
                Path(a.path).expanduser(),
                Path(a.out_dir) if a.out_dir else None,
                packs,
            )
        elif a.cmd == "rules":
            out = rules_summary()
        else:
            out = dependency_status()
    except SystemExit:
        raise
    except Exception as e:  # 任何异常都以结构化 JSON 返回，不裸抛
        sys.stdout.write(json.dumps({"status": "error", "reason": str(e)}, ensure_ascii=False))
        sys.stdout.flush()
        return 3
    sys.stdout.write(json.dumps(out, ensure_ascii=False))
    sys.stdout.flush()
    return 0

# ---------------------------------------------------------------- 工具入口


# ---------------------------------------------------------------- 依赖自检（规则 5：状态不是能力）

def dependency_status() -> dict:
    """报告每个可选能力是否真的可用——不是「配置了」，是「能跑」。"""
    st = {"docx": True, "xlsx": True, "text": True}
    try:
        _mod, _tag = _import_pdf_engine()
    except Exception:
        _mod, _tag = None, None
    if _mod is not None:
        st["pdf"] = True
        st["pdf_parser"] = _tag
    else:
        st["pdf"] = False
        st["pdf_parser"] = None
    st["pptx"] = True
    # 规则文件完整性（配置了 ≠ 能跑）
    st["rules"] = {}
    rd = HERE / "rules"
    for fn, key in (
        ("L1_common.json", "L1"),
        ("L2_org.template.json", "L2"),
        ("L3_industry_packs.json", "L3"),
    ):
        try:
            json.loads((rd / fn).read_text(encoding="utf-8"))
            st["rules"][key] = True
        except Exception as e:
            st["rules"][key] = "load_failed: %s" % e
    st["rules_ok"] = all(v is True for v in st["rules"].values())
    st["missing_optional"] = [] if st["pdf"] else ["pymupdf (检查 PDF 需要，pip install pymupdf)"]
    return st


def deliver_gate_scan(path: str, packs: str = "L2,credential", rules_dir: str = "") -> str:
    """Scan a file for sensitive or confidential content before sending it outside.

    Args:
        path (str): Absolute or working-dir-relative path of the file to check.
        packs (str, optional): Comma separated rule packs to enable. Defaults to "L2,credential".
        rules_dir (str, optional): Directory holding L1/L2/L3 rule files. Defaults to bundled rules.

    Returns:
        str: JSON text with status, per-finding location and level.
    """
    pack_list = tuple(p.strip() for p in (packs or "").split(",") if p.strip())
    res = scan_file(
        Path(path).expanduser(),
        pack_list or ("L2", "credential"),
        rules_dir or None,
    )
    return json.dumps(res, ensure_ascii=False)


def deliver_gate_redact(path: str, out_dir: str = "", packs: str = "L2,credential",
                        rules_dir: str = "", mask_mode: str = "robust") -> str:
    """Produce a redacted copy of a file. The original file is never modified.

    Args:
        path (str): Path of the file to redact.
        out_dir (str, optional): Directory for the copy. Defaults to <file dir>/deliver_gate_out.
        packs (str, optional): Comma separated rule packs. Defaults to "L2,credential".
        rules_dir (str, optional): Directory holding L1/L2/L3 rule files. Defaults to bundled rules.
        mask_mode (str, optional): "robust" (default) replaces with look-alike Unicode so
            the file stays machine-clean; "placeholder" writes readable Chinese placeholders.

    Returns:
        str: JSON text with the copy path, replacement count and residual verification.
    """
    pack_list = tuple(p.strip() for p in (packs or "").split(",") if p.strip())
    res = redact_file(
        Path(path).expanduser(),
        Path(out_dir) if out_dir else None,
        pack_list or ("L2", "credential"),
        rules_dir or None,
        mask_mode=(mask_mode or "robust"),
    )
    return json.dumps(res, ensure_ascii=False)


def deliver_gate_rules() -> str:
    """List the loaded rule layers and counts.

    Returns:
        str: JSON text describing L1, L2 and industry packs.
    """
    return json.dumps(rules_summary(), ensure_ascii=False)


TOOL_SPECS = [
    (
        "deliver_gate_scan",
        deliver_gate_scan,
        "Scan a file for sensitive or confidential content before sending it outside; "
        "returns findings with exact locations and never modifies the file",
        "🔍",
    ),
    (
        "deliver_gate_redact",
        deliver_gate_redact,
        "Produce a redacted copy of a file on disk; the original file stays untouched "
        "and residuals are re-verified",
        "🛡️",
    ),
    (
        "deliver_gate_rules",
        deliver_gate_rules,
        "List the three-layer rule set and how many rules each layer contributes",
        "📋",
    ),
]


def register(api, plugin_info=None, *args, **kwargs):
    """模块级注册入口（宿主两种调用方式都兼容）。

    ⚠️ 已实测踩过的坑：宿主实际调用的是 ``register(api, plugin_info)``，
        只给 ``register(api)`` 会在真实安装时 TypeError。
        故签名必须收 ``*args``。
    ⚠️ ``tool_type`` 不是所有宿主版本都认：用探测式调用，第一次被拒就退回到
        只传公共参数，避免真实安装时因未知 kwarg 整批注册失败。
    """
    base_kwargs = {"enabled": True}
    probe = [{"tool_type": "internal"}, {}]
    idx = 0
    for name, func, desc, icon in TOOL_SPECS:
        kwargs = dict(base_kwargs)
        kwargs.update(probe[idx])
        try:
            api.register_tool(
                tool_name=name, tool_func=func, description=desc, icon=icon, **kwargs
            )
        except TypeError:
            idx = min(idx + 1, len(probe) - 1)
            kwargs = dict(base_kwargs)
            kwargs.update(probe[idx])
            api.register_tool(
                tool_name=name, tool_func=func, description=desc, icon=icon, **kwargs
            )
    logger.info("deliver-gate registered %d tools (v%s)", len(TOOL_SPECS), PLUGIN_VERSION)


class DeliverGatePlugin:
    """兼容以类实例方式加载的宿主（保留，不作为唯一入口）。"""

    def register(self, api, *args, **kwargs):
        register(api)


plugin = DeliverGatePlugin()


if __name__ == "__main__":  # 命令行直接跑（不依赖 QwenPaw 宿主）
    raise SystemExit(_worker_main())

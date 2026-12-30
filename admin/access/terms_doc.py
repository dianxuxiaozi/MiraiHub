"""把 README 里的条款正文读出来，渲染成门页可直接显示的 HTML。

## 为什么去读 README，而不是在代码里再存一份条款

条款只能有一个权威源。如果门页自己再维护一份正文，改措辞时必然漂移 ——
使用者在这一屏读到的，和仓库里躺着的那份不是同一段话。真出了争议，
「他读到的是哪一版」就没人能证明。所以正文永远从 README 现取。

## 为什么不用 markdown 库

项目 requirements 里没有 markdown / mistune / marko 任何一个，为了渲染一段
README 去加一个新依赖不值得（还要在桌面版打包时跟着带进去）。这里只实现
README 条款段实际用到的那几种语法：标题、段落、列表、表格、引用、代码块、
行内 `code` 与 `**粗体**` 与 `[链接](url)`。

## 安全

渲染流程是「先 `html.escape` 再套标记」：任何来自 Markdown 的字符都先被转义，
之后才插入我们认为安全的标签。所以条款正文里出现 `<script>` 也只是文本。
"""
from __future__ import annotations

import html as _html
import os
import re
from pathlib import Path
from typing import List, Optional

#: README 里条款那一节的标题（`## ` 后面的文字）。
TERMS_HEADING = "MiraiHub 使用条款与免责声明"

#: 缓存：{路径: (mtime, html)}。README 改了就失效，不依赖进程重启。
_CACHE: dict[str, tuple[float, str]] = {}


def readme_path() -> Optional[Path]:
    """按「仓库根 → 桌面安装目录」的顺序找 README.md。"""
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "README.md",          # admin/access/terms_doc.py → 仓库根
        Path.cwd() / "README.md",
    ]
    env_root = os.environ.get("MIRAIHUB_ROOT") or ""
    if env_root:
        candidates.insert(0, Path(env_root) / "README.md")
    for path in candidates:
        try:
            if path.is_file():
                return path
        except OSError:
            continue
    return None


# ---------------------------------------------------------------------------
# 抽取
# ---------------------------------------------------------------------------

def extract_section(markdown: str, heading: str = TERMS_HEADING) -> str:
    """取出 `## <heading>` 到下一个同级 `## ` 之前的正文。

    找不到返回空串 —— 调用方自己决定回退到精简列表，不要在这里抛异常：
    门页是进后台的必经之路，不能因为 README 被改名就整站进不去。
    """
    lines = markdown.splitlines()
    want = re.compile(r"^##\s+" + re.escape(heading) + r"\s*$")
    start = None
    for i, line in enumerate(lines):
        if want.match(line.strip()):
            start = i + 1
            break
    if start is None:
        return ""
    body: List[str] = []
    for line in lines[start:]:
        if re.match(r"^##\s+\S", line.strip()):
            break
        body.append(line)
    return "\n".join(body).strip()


# ---------------------------------------------------------------------------
# 最小 Markdown 渲染
# ---------------------------------------------------------------------------

_INLINE_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def _inline(text: str) -> str:
    """行内标记：先整体转义，再逐个套标签。"""
    out = _html.escape(text, quote=False)
    out = _INLINE_CODE.sub(lambda m: f"<code>{m.group(1)}</code>", out)
    out = _BOLD.sub(lambda m: f"<strong>{m.group(1)}</strong>", out)

    def _link(match: "re.Match[str]") -> str:
        label, href = match.group(1), match.group(2)
        # 只放行相对链接与 http(s)：`javascript:` 之类的伪协议直接降级成纯文本。
        if not re.match(r"^(https?://|/|\./|\.\./|#)", href):
            return label
        return f'<a href="{_html.escape(href, quote=True)}">{label}</a>'

    out = _LINK.sub(_link, out)
    return out


def _is_table_sep(line: str) -> bool:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    return bool(cells) and all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c != "")


def _split_row(line: str) -> List[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def render_markdown(markdown: str) -> str:
    """把条款正文渲染成 HTML 片段。"""
    lines = markdown.splitlines()
    out: List[str] = []
    i = 0
    total = len(lines)

    while i < total:
        raw = lines[i]
        line = raw.strip()

        # 空行
        if not line:
            i += 1
            continue

        # 代码块
        if line.startswith("```"):
            i += 1
            block: List[str] = []
            while i < total and not lines[i].strip().startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1  # 跳过结束围栏
            out.append("<pre><code>"
                       + _html.escape("\n".join(block), quote=False)
                       + "</code></pre>")
            continue

        # 水平线
        if re.fullmatch(r"-{3,}|\*{3,}", line):
            out.append("<hr>")
            i += 1
            continue

        # 表格：当前行像表格头，下一行是分隔行
        if line.startswith("|") and i + 1 < total and _is_table_sep(lines[i + 1]):
            header = _split_row(line)
            i += 2
            rows: List[List[str]] = []
            while i < total and lines[i].strip().startswith("|"):
                rows.append(_split_row(lines[i]))
                i += 1
            head = "".join(f"<th>{_inline(c)}</th>" for c in header)
            body = "".join(
                "<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in row) + "</tr>"
                for row in rows)
            out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            continue

        # 标题
        heading = re.match(r"^(#{3,6})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            out.append(f"<h{level}>{_inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        # 引用（连续多行合并成一块）
        if line.startswith(">"):
            quote: List[str] = []
            while i < total and lines[i].strip().startswith(">"):
                quote.append(lines[i].strip().lstrip(">").strip())
                i += 1
            out.append("<blockquote>" + _inline(" ".join(q for q in quote if q))
                       + "</blockquote>")
            continue

        # 列表（有序 / 无序，支持一层嵌套靠缩进）
        if re.match(r"^([-*+]|\d+[.)])\s+", line):
            ordered = bool(re.match(r"^\d+[.)]\s+", line))
            # 起始标记定死类型：无序列表不能把后面的 `1. ` 当成自己的项吃掉，
            # 否则「- 甲 / - 乙 / 1. 丙」会渲染成三个 ul li，编号全丢。
            item_re = r"^\s*\d+[.)]\s+(.*)$" if ordered else r"^\s*[-*+]\s+(.*)$"
            items: List[str] = []
            while i < total:
                probe = lines[i]
                if not probe.strip():
                    # 列表内空行：跳过空行后仍是**同类**列表项才继续
                    j = i + 1
                    while j < total and not lines[j].strip():
                        j += 1
                    if j < total and re.match(item_re, lines[j]):
                        i = j
                        continue
                    break
                item = re.match(item_re, probe)
                if not item:
                    break
                pieces = [item.group(1)]
                i += 1
                # 续行（缩进但不再有列表标记）
                while i < total:
                    cont = lines[i]
                    if (cont.strip() and not re.match(r"^\s*([-*+]|\d+[.)])\s+", cont)
                            and (cont.startswith("  ") or cont.startswith("\t"))):
                        pieces.append(cont.strip())
                        i += 1
                        continue
                    break
                items.append(_inline(" ".join(pieces)))
            tag = "ol" if ordered else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{it}</li>" for it in items) + f"</{tag}>")
            continue

        # 段落：连续非空行合并
        para: List[str] = []
        while i < total:
            probe = lines[i].strip()
            if (not probe or probe.startswith(("#", ">", "|", "```"))
                    or re.match(r"^([-*+]|\d+[.)])\s+", probe)):
                break
            para.append(probe)
            i += 1
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
        else:
            i += 1

    return "\n".join(out)


# ---------------------------------------------------------------------------
# 对外
# ---------------------------------------------------------------------------

def full_terms_html() -> str:
    """README 条款正文的 HTML。读不到就返回空串（调用方回退）。"""
    path = readme_path()
    if path is None:
        return ""
    try:
        mtime = path.stat().st_mtime
        key = str(path)
        cached = _CACHE.get(key)
        if cached and cached[0] == mtime:
            return cached[1]
        markdown = path.read_text(encoding="utf-8")
        section = extract_section(markdown)
        rendered = render_markdown(section) if section else ""
        _CACHE[key] = (mtime, rendered)
        return rendered
    except Exception:  # noqa: BLE001 - 门页不能因为读文档失败而挂掉
        return ""


# ---------------------------------------------------------------------------
# 主题 CSS
# ---------------------------------------------------------------------------

_CSS_CACHE: dict[str, tuple[float, str]] = {}


def theme_css_href() -> str:
    """找出打包产物里带设计令牌（`--brand:`）的那份 CSS 的 URL。

    ## 为什么门页要去 link 构建产物

    后台的主题是 `<html data-theme="light|dark">` 驱动的，令牌定义在
    `admin/ui/src/styles/tokens.css`，构建后被打进一个带 hash 的公共 chunk。
    门页是服务端直出的独立 HTML，拿不到 SPA 的 data-theme。

    第一版门页自己抄了一份变量值 —— 结果就是「颜色看着像，但大面积和背景
    对不上」：抄漏一个、改主题时忘了同步，都会让门页变成一屏与产品无关的灰。
    所以这里直接挂构建产物：变量只有一个来源，后台换色门页跟着换。

    文件名带内容 hash，只能扫目录找。结果按目录 mtime 缓存 —— 重新构建会
    更新目录时间，缓存自然失效。
    """
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "admin" / "ui" / "dist" / "assets",
        Path.cwd() / "admin" / "ui" / "dist" / "assets",
    ]
    for assets in candidates:
        try:
            if not assets.is_dir():
                continue
            stamp = assets.stat().st_mtime
            key = str(assets)
            cached = _CSS_CACHE.get(key)
            if cached and cached[0] == stamp:
                return cached[1]
            found = ""
            for css in sorted(assets.glob("*.css")):
                try:
                    text = css.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                # 认 --brand 与 --surface 同时出现的那份：只有 tokens 会两个都定义。
                if "--brand:" in text and "--surface:" in text:
                    found = f"/admin/assets/{css.name}"
                    break
            _CSS_CACHE[key] = (stamp, found)
            return found
        except OSError:
            continue
    return ""

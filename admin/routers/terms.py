"""使用条款接口 + 门页（`/admin` 未接受时下发的那一屏）。

## 端点

| 方法 | 路径 | 鉴权 | 作用 |
|---|---|---|---|
| GET  | `/api/terms`        | 公开 | 版本 / 标题 / 精简条款（登录页渲染用） |
| GET  | `/api/terms/status` | 管理员 | 当前是否已接受 + 接受记录原文 |
| POST | `/api/terms/accept` | 管理员 | 写接受记录（JSON，SPA 用） |
| POST | `/api/terms/gate-accept` | 管理员 | 门页表单提交（无 JS） |

## 为什么门页不用内联 `<script>`

`admin/server.py` 的 CSP 是 `script-src 'self'`（2026-11-28 收紧，XSS 事故后
加的），内联脚本会被直接拦掉。门页只能走两条路：外链 JS，或纯表单提交。

这里选**纯表单**：少一个静态文件、少一条 CSP 例外、少一处可以藏脚本的地方。
表单 POST 用 `csrf` 字段做双提交（跨站请求读不到 `wb_csrf` Cookie，也就填不对
这个字段），再叠一层同源校验。SPA 侧仍然走 `X-CSRF-Token` 头，两条通道都认。

## 门页为什么由 server.py 调、不注册成路由

`/admin/{file_path:path}` 已经把 `/admin/*` 全占了，再加一条 `/admin/terms`
会跟静态资源白名单互相干扰。由 `admin_index` 在「已登录但未接受」时直接
返回 HTML 最干净：一个入口、一处判断。
"""
from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from admin.db import get_db
from admin.security import require_admin

logger = logging.getLogger("admin.terms")

router = APIRouter(prefix="/api/terms", tags=["terms"])


class AcceptIn(BaseModel):
    #: 前端传上来的版本号；与后端不一致说明页面是旧的，拒绝并让前端刷新。
    version: str = ""


# ---------------------------------------------------------------------------
# 查询
# ---------------------------------------------------------------------------

@router.get("")
def terms_summary():
    """公开摘要：登录页要拿它渲染勾选框文案与条款列表。"""
    from admin.access import terms as T

    return T.summary()


@router.get("/status")
def terms_status(db: Session = Depends(get_db), _: bool = Depends(require_admin)):
    from admin.access import terms as T

    return {
        **T.summary(),
        "accepted": T.is_accepted(db),
        "record": T.read_record(db),
    }


# ---------------------------------------------------------------------------
# 接受（SPA 通道）
# ---------------------------------------------------------------------------

@router.post("/accept")
def accept_terms(payload: Optional[AcceptIn] = None,
                 db: Session = Depends(get_db),
                 _: bool = Depends(require_admin)):
    from admin.access import terms as T

    if payload and payload.version and payload.version != T.TERMS_VERSION:
        return JSONResponse(
            {"ok": False, "reason": "version_mismatch", "current": T.TERMS_VERSION},
            status_code=409,
        )
    return {"ok": True, "record": T.accept(db, via="console")}


# ---------------------------------------------------------------------------
# 门页
# ---------------------------------------------------------------------------

#: 门页样式。
#:
#: 变量全部来自 `admin/access/terms_doc.py::theme_css_href()` 找出的**构建产物**
#: （`tokens.css` 打完包的那份 chunk），所以后台换色门页自动跟着换 —— 第一版自己
#: 抄了一份变量值，结果是一屏「看着差不多、细看全不对」的灰。
#:
#: 明暗两套仍在这里兜底：构建产物里的 `[data-theme="dark"]` 需要 html 上有
#: 那个属性，而门页拿不到 SPA 的主题状态，只能用 `prefers-color-scheme` 覆盖。
_PAGE_STYLE = """
:root{
  color-scheme:light dark;
  /* 兜底值：与 tokens.css 的 light 保持一致（构建产物缺失时门页仍可用） */
  --bg:#F3F5F8;--surface:#FFFFFF;--surface-2:#F7F8FA;--surface-hover:#F1F3F7;
  --border:#E3E6EC;--border-strong:#CDD2DB;
  --fg:#171A21;--fg-2:#454B57;--fg-muted:#6B7280;--fg-faint:#9AA1AD;
  --brand:#3148C8;--brand-hover:#2839A6;--brand-soft:rgba(49,72,200,.10);--brand-fg:#FFFFFF;
  --danger:#C8382B;--danger-soft:rgba(200,56,43,.10);
  --shadow-2:0 6px 16px rgba(16,24,40,.08),0 2px 4px rgba(16,24,40,.04);
}
@media (prefers-color-scheme:dark){
  :root{
    --bg:#12151B;--surface:#1C2029;--surface-2:#21252F;--surface-hover:#272C37;
    --border:#323846;--border-strong:#444B5A;
    --fg:#E6E9EF;--fg-2:#BCC2CD;--fg-muted:#8D95A3;--fg-faint:#6A7280;
    --brand:#7D8FFF;--brand-hover:#98A6FF;--brand-soft:rgba(125,143,255,.14);--brand-fg:#0E1230;
    --danger:#F0675A;--danger-soft:rgba(240,103,90,.14);
    --shadow-2:0 6px 16px rgba(0,0,0,.32),0 2px 4px rgba(0,0,0,.24);
  }
}
*{box-sizing:border-box}
body{
  margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
  padding:40px 18px;background:var(--bg);color:var(--fg);
  font:14px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased;
}
.card{
  width:100%;max-width:720px;background:var(--surface);border:1px solid var(--border);
  border-radius:16px;padding:34px 34px 28px;box-shadow:var(--shadow-2);
}
h1{margin:0 0 8px;font-size:22px;font-weight:600;letter-spacing:-.3px;color:var(--fg);line-height:1.4}
.meta{margin:0 0 22px;font-size:12.5px;color:var(--fg-muted)}
.meta b{color:var(--brand);font-weight:600}
ol{margin:0 0 20px;padding-left:20px;color:var(--fg-2);font-size:13.5px;line-height:1.85}
ol li{margin-bottom:8px;padding-left:2px}
ol li::marker{color:var(--fg-faint)}
.note{
  background:var(--surface-2);border:1px solid var(--border);border-left:3px solid var(--brand);
  border-radius:0 8px 8px 0;padding:13px 15px;margin:0 0 22px;
  font-size:12.5px;color:var(--fg-2);line-height:1.8;
}
.note code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;color:var(--fg)}
label.check{
  display:flex;gap:10px;align-items:flex-start;cursor:pointer;font-size:13.5px;
  color:var(--fg);user-select:none;margin-bottom:22px;line-height:1.75;font-weight:500;
}
label.check input{
  margin:3px 0 0;width:17px;height:17px;flex:none;cursor:pointer;accent-color:var(--brand);
}
.terms{
  border:1px solid var(--border);border-radius:12px;background:var(--surface-2);
  margin:0 0 20px;overflow:hidden;
}
.terms>summary{
  cursor:pointer;padding:14px 17px;font-size:13px;font-weight:600;color:var(--fg);
  list-style:none;display:flex;align-items:center;gap:9px;user-select:none;
}
.terms>summary::-webkit-details-marker{display:none}
.terms>summary::before{
  content:"";width:0;height:0;flex:none;
  border-left:5px solid currentColor;border-top:4px solid transparent;border-bottom:4px solid transparent;
  transition:transform .18s;
}
.terms[open]>summary::before{transform:rotate(90deg)}
.terms>summary:hover{background:var(--surface-hover);}
.terms[open]>summary{border-bottom:1px solid var(--border)}
.terms .doc{
  max-height:46vh;overflow:auto;padding:16px 20px 18px;
  font-size:12.5px;line-height:1.9;color:var(--fg-2);
}
.terms .doc h3,.terms .doc h4,.terms .doc h5{
  margin:18px 0 9px;font-size:14px;font-weight:600;color:var(--fg);letter-spacing:.1px;
}
.terms .doc h3:first-child{margin-top:0}
.terms .doc p{margin:0 0 11px}
.terms .doc ul,.terms .doc ol{margin:0 0 11px;padding-left:20px;font-size:12.5px}
.terms .doc li{margin-bottom:5px}
.terms .doc code{
  font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;
  background:var(--surface);border:1px solid var(--border);border-radius:4px;padding:1px 5px;color:var(--fg);
}
.terms .doc pre{
  margin:0 0 12px;padding:11px 13px;background:var(--surface);border:1px solid var(--border);
  border-radius:8px;overflow:auto;
}
.terms .doc pre code{background:none;border:0;padding:0;font-size:11px;line-height:1.7}
.terms .doc table{
  width:100%;border-collapse:collapse;margin:0 0 12px;font-size:12px;background:var(--surface);
}
.terms .doc th,.terms .doc td{
  border:1px solid var(--border);padding:7px 9px;text-align:left;vertical-align:top;
}
.terms .doc th{background:var(--surface-2);font-weight:600;color:var(--fg);white-space:nowrap}
.terms .doc blockquote{
  margin:0 0 12px;padding:10px 13px;border-left:3px solid var(--brand);
  background:var(--brand-soft);border-radius:0 8px 8px 0;color:var(--fg-2);
}
.terms .doc blockquote p:last-child{margin-bottom:0}
.terms .doc hr{border:0;border-top:1px solid var(--border);margin:14px 0}
.terms .doc a{color:var(--brand);text-decoration:none}
.terms .doc a:hover{text-decoration:underline}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
button{
  flex:1;min-height:46px;border-radius:10px;border:1px solid transparent;
  background:var(--brand);color:var(--brand-fg);font:inherit;font-size:14px;font-weight:500;
  cursor:pointer;transition:background .18s,box-shadow .18s,transform .18s;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14);
}
button:hover{background:var(--brand-hover)}
button:active{transform:translateY(1px)}
button:focus-visible{outline:2px solid var(--brand);outline-offset:3px}
.err{
  margin:0 0 18px;padding:12px 15px;border-radius:9px;
  background:var(--danger-soft);color:var(--danger);font-size:12.5px;line-height:1.8;
}
.back{display:inline-block;margin-top:18px;font-size:12.5px;color:var(--brand);text-decoration:none}
.back:hover{color:var(--brand-hover);text-decoration:underline}
footer{margin-top:20px;padding-top:16px;border-top:1px solid var(--border);
  font-size:11.5px;color:var(--fg-muted);text-align:center;line-height:1.7}
"""


def render_gate_html(request=None, *, reason: str = "首次使用请先阅读并同意条款",
                     error: str = ""):
    """门页 HTML（无内联脚本，全部走表单 POST）。

    返回 `(html, csrf_to_set)`：第二项非空时调用方要把它写进 `wb_csrf` Cookie。

    为什么要把 CSRF 值写进表单：`gate-accept` 走的是双提交校验（Cookie 里的值
    与请求里的值必须一致）。门页没有 JS 可以往请求头塞 `X-CSRF-Token`，所以唯一
    的通道就是把 Cookie 里的值同时放进一个 hidden input。**不这么做，表单提交必然
    403** —— 这正是第一版漏掉的那一步。

    本机回环免登 / 桌面壳可能从来没走过登录流程、浏览器里根本没有 `wb_csrf`，
    这时由服务端现发一枚并回写，否则这些人会卡在门页上永远进不去。

    所有插值都过 `html.escape`：条款文本将来若被人改成带尖括号的句子，
    这里不能变成注入口（门页自己有 CSP，但服务端不该指望客户端兜底）。
    """
    import html as _html

    from admin.access import terms as T
    from admin.access.session_store import CSRF_COOKIE

    esc = lambda v: _html.escape(str(v), quote=True)  # noqa: E731

    csrf = ""
    csrf_to_set = ""
    if request is not None:
        csrf = request.cookies.get(CSRF_COOKIE) or ""
    if not csrf:
        from admin.access.session_store import new_csrf_token

        csrf = csrf_to_set = new_csrf_token()

    # 条款正文从 README 现取（见 admin/access/terms_doc.py）。取不到才回退到
    # 精简的 CLAUSES —— 门页是进后台的必经之路，不能因为 README 读失败就断在这里。
    from admin.access import terms_doc

    doc_html = terms_doc.full_terms_html()
    if doc_html:
        body_block = (
            '<details class="terms" open>'
            "<summary>完整条款全文（与仓库 README 同步，点这里可折叠）</summary>"
            f'<div class="doc">{doc_html}</div>'
            "</details>"
        )
        source_note = "以上正文直接取自仓库的 <code>README.md</code>，与仓库里那一份是同一段文字。"
    else:
        items = "".join(f"<li>{esc(c)}</li>" for c in T.CLAUSES)
        body_block = f"<ol>{items}</ol>"
        source_note = "未读取到 <code>README.md</code>，此处显示的是条款摘要（完整版本见项目根目录）。"

    err = f'<p class="err">{esc(error)}</p>' if error else ""
    # 主题变量挂构建产物（与后台同源），拿不到才用下面的兜底值
    theme_href = terms_doc.theme_css_href()
    theme_link = f'<link rel="stylesheet" href="{esc(theme_href)}">' if theme_href else ""
    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(T.TERMS_TITLE)}</title>
{theme_link}
<style>{_PAGE_STYLE}</style>
</head>
<body>
<main class="card">
<h1>{esc(T.TERMS_TITLE)}</h1>
<p class="meta"><b>版本 v{esc(T.TERMS_VERSION)}</b> · {esc(reason)}</p>
{err}
{body_block}
<p class="note">{source_note}
点击下方按钮即表示你已完整阅读并同意全部条款；不同意请关闭本页并删除项目副本。</p>
<form method="post" action="/api/terms/gate-accept">
<input type="hidden" name="version" value="{esc(T.TERMS_VERSION)}">
<input type="hidden" name="csrf" value="{esc(csrf)}">
<label class="check">
<input type="checkbox" name="agree" value="1" required>
<span>{esc(T.ACCEPT_LABEL)}</span>
</label>
<div class="row">
<button type="submit">同意并进入后台</button>
</div>
</form>
<footer>本条同意记录（版本 / 时间 / IP / 设备）会写入本地数据库，供事后核对。</footer>
</main>
</body>
</html>
"""
    return html, csrf_to_set


def render_error_html(message: str, *, status_hint: str = "") -> str:
    """门页表单失败时的一屏（没有 JS，只能给一句人话 + 回去的路）。"""
    import html as _html

    from admin.access import terms as T
    from admin.access import terms_doc

    esc = lambda v: _html.escape(str(v), quote=True)  # noqa: E731
    hint = f"<p class=\"note\">{esc(status_hint)}</p>" if status_hint else ""
    theme_href = terms_doc.theme_css_href()
    theme_link = f'<link rel="stylesheet" href="{esc(theme_href)}">' if theme_href else ""
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(T.TERMS_TITLE)}</title>
{theme_link}
<style>{_PAGE_STYLE}</style>
</head>
<body>
<main class="card">
<h1>{esc(T.TERMS_TITLE)}</h1>
<p class="err">{esc(message)}</p>
{hint}
<a class="back" href="/admin/">返回重新阅读条款</a>
</main>
</body>
</html>
"""


def _cookie_csrf_ok(request: Request, form_value: str = "") -> bool:
    """双提交：Cookie 值与（头 / 表单字段）之一必须一致。

    跨站请求读不到 `wb_csrf`，所以它填不对这个值；能填对的只有同源页面。
    """
    import hmac

    from admin.access.session_store import CSRF_COOKIE, CSRF_HEADER

    cookie = request.cookies.get(CSRF_COOKIE) or ""
    offered = request.headers.get(CSRF_HEADER) or form_value or ""
    return bool(cookie and offered) and hmac.compare_digest(cookie, offered)


def _same_origin(request: Request) -> bool:
    """Origin / Referer 与 Host 同源（门页表单没有自定义头可用，补这一道）。"""
    from urllib.parse import urlsplit

    host = request.headers.get("host") or ""
    for name in ("origin", "referer"):
        raw = request.headers.get(name) or ""
        if not raw:
            continue
        try:
            if urlsplit(raw).netloc and urlsplit(raw).netloc != host:
                return False
        except Exception:  # noqa: BLE001
            return False
    return True


def _verify_admin_session(request: Request) -> bool:
    """门页专用鉴权：只认 Cookie / 头令牌，不跑 CSRF（表单通道自己校验）。"""
    from admin.config import settings
    from admin.security import verify_admin_token

    token = (request.headers.get("X-Admin-Token")
             or request.cookies.get("admin_session") or "")
    if not token:
        return False
    try:
        verify_admin_token(token, request=request,
                           require_bind=settings.SESSION_BIND_DEVICE)
        return True
    except Exception:  # noqa: BLE001
        return False


@router.post("/gate-accept")
def gate_accept(request: Request,
                agree: str = Form(""),
                version: str = Form(""),
                csrf: str = Form("")):
    """门页表单提交（无 JS 版）。

    失败一律回一屏人话 + 回去的链接，因为门页没有脚本可以处理 JSON 错误 ——
    第一版直接回一段 `<p>`，使用者看到的是浏览器里一页裸文本，不知道下一步该干嘛。
    """
    from admin.access import terms as T
    from admin.db import SessionLocal
    from admin.ratelimit import client_ip_from_request

    if not _verify_admin_session(request):
        return HTMLResponse(
            render_error_html("会话已失效，需要重新登录。",
                              status_hint="打开 /admin 用管理员账号登录后，会再次回到这一屏。"),
            status_code=401)
    if not _same_origin(request):
        return HTMLResponse(
            render_error_html("请求来源校验失败。",
                              status_hint="请直接从本机后台页面（127.0.0.1）操作，不要用外部链接或代理打开。"),
            status_code=403)
    if not _cookie_csrf_ok(request, csrf):
        return HTMLResponse(
            render_error_html("请求校验失败，页面可能已经过期。",
                              status_hint="刷新或重新打开 /admin 即可，条款页会重新下发一次校验值。"),
            status_code=403)
    if not T.is_truthy(agree):
        return HTMLResponse(
            render_error_html("还没有勾选同意。",
                              status_hint="勾选「我已阅读并同意」后再点击一次按钮。"),
            status_code=400)
    if version and version != T.TERMS_VERSION:
        return HTMLResponse(
            render_error_html("条款已更新，你打开的是旧页面。",
                              status_hint="重新打开 /admin 会展示当前版本。"),
            status_code=409)

    db = SessionLocal()
    try:
        T.accept(db, ip=client_ip_from_request(request),
                 user_agent=request.headers.get("user-agent", ""), via="gate")
    finally:
        db.close()
    return RedirectResponse(url="/admin/", status_code=303)

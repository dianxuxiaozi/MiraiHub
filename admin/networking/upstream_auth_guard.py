"""Guard account state against shared upstream authentication anomalies.

An HTTP 401/403 is not always proof that one account's session died.  A
wrong header, route, or upstream gateway rollout can return the same response
for every credential.  This small process-local gate turns that pattern into
an observable anomaly instead of permanently disabling the whole pool.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import defaultdict, deque


_WINDOW_SECONDS = 120.0
_SHARED_THRESHOLD = 3
_lock = threading.Lock()
_hits: dict[str, deque[tuple[float, str]]] = defaultdict(deque)


def _body_lower(body: str | None) -> str:
    return re.sub(r"\s+", " ", str(body or "").lower()).strip()


#: APISIX / openresty 把真正的拒绝原因放进 `WWW-Authenticate`，body 只是 HTML 壳：
#:   Bearer realm="copilot", error="invalid_token",
#:   error_description="Session has been revoked, please login again"
#: 我们把它统一压平成前缀 `[www-authenticate: ...]` 附在文本前面传递，这里直接认。
_REVOKED_AUTH_RE = re.compile(
    r"session\s+has\s+been\s+revoked"
    r"|refresh\s+token\s+revoked"
    r"|refresh\s+token\s+failed[^\n]{0,160}invalid_grant"
    r"|externalrevocation[\"'\s]*:[\"'\s]*true"
    r"|\"error\"\s*:\s*\"invalid_token\""
    r"|error=\"invalid_token\""
    r"|error=\"invalid_token\""
    r"|please\s+login\s+again",
    re.I,
)


def auth_challenge(headers) -> str:
    """取响应头里的 `WWW-Authenticate`（空白压平，限长 200）。取不到返回空串。"""
    if not headers:
        return ""
    try:
        value = headers.get("www-authenticate")
    except Exception:
        try:
            value = headers.get("WWW-Authenticate")
        except Exception:
            return ""
    return " ".join(str(value or "").split())[:200]


def with_auth_challenge(headers, body: str | None) -> str:
    """把 `WWW-Authenticate` 拼到正文前面（必须在前，调用方常截断前 200 字）。"""
    challenge = auth_challenge(headers)
    raw = str(body or "")
    if not challenge:
        return raw
    if challenge.lower() in raw.lower():
        return raw
    return f"[www-authenticate: {challenge}] {raw}"


def is_explicit_token_revoked(body: str | None) -> bool:
    """上游**明确**说这枚 token / session 被吊销或无效（不是泛指网关 401 页）。"""
    return bool(_REVOKED_AUTH_RE.search(str(body or "")))


#: Markers of a gateway-level HTML denial page (APISIX / openresty / nginx).
#: Such a page carries no business envelope, so it says nothing about one
#: account's credential state.
_GATEWAY_HTML_MARKERS = (
    "apisix",
    "openresty",
    "401 authorization required",
    "403 forbidden",
    "authorization required",
)


def looks_like_gateway_html(body: str | None) -> bool:
    """Return true for a gateway-level HTML denial page.

    A reverse proxy can reject at the auth plugin layer and answer with
    ``<html>...401 Authorization Required...</html>``.  That body has no
    ``code`` / ``message`` envelope, so the generic
    ``status == 401 -> session_dead`` rule turns a proxy/route/rollout problem
    into "every account's session died" and disables the whole pool.

    Only "HTML markup + gateway marker" matches; a JSON 401 stays a real
    session loss.  A page carrying an explicit ``invalid_token`` / revoked
    marker (in body or our ``[www-authenticate: ...]`` prefix) is also a real
    session loss, not an anonymous proxy page.
    """
    if is_explicit_token_revoked(body):
        return False
    raw = str(body or "")
    text = _body_lower(raw)
    if not text:
        return False
    if "<html" not in text and "<!doctype html" not in text:
        return False
    # HTML quoted inside a JSON response is evidence carried by that envelope,
    # not a gateway document. Backend exceptions may prefix the JSON body.
    candidates = [raw]
    start = raw.find("{")
    html_start = re.search(r"<html|<!doctype\s+html", raw, re.I).start()
    if 0 < start < html_start:
        candidates.append(raw[start:])
    for candidate in candidates:
        try:
            json.loads(candidate)
        except (ValueError, TypeError, RecursionError):
            continue
        return False
    return any(marker in text for marker in _GATEWAY_HTML_MARKERS)


def known_request_anomaly(status: int, body: str | None) -> bool:
    """Return true for responses that identify a request/header problem.

    These are observed gateway responses, not guesses about a user's token:
    ``401 {"message":"not_found"}`` and billing ``10085`` explicitly mean
    the request shape was rejected, and a gateway HTML denial page means the
    request never reached the business layer at all.
    """
    if status not in (401, 403):
        return False
    if is_explicit_token_revoked(body):
        return False
    if looks_like_gateway_html(body):
        return True
    text = _body_lower(body)
    if re.search(r'"message"\s*:\s*"not_found"', text):
        return True
    if re.search(r'"code"\s*:\s*"?10085"?', text):
        return True
    return any(marker in text for marker in (
        "request header is invalid",
        "请求头不合法",
        "illegal request header",
    ))


def observe(status: int, body: str | None, uid: str | None = None) -> bool:
    """Observe an auth response and return whether it is pool-wide anomaly.

    Known request-shape errors are anomalous immediately.  For other 401/403
    responses, three distinct account UIDs with the same normalized response
    inside the window are enough to stop account-level disabling.
    """
    if status not in (401, 403):
        return False
    if is_explicit_token_revoked(body):
        return False
    if known_request_anomaly(status, body):
        return True
    text = _body_lower(body)
    if not text:
        text = f"http:{status}"
    signature = hashlib.sha256(f"{status}:{text}".encode("utf-8", "replace")).hexdigest()
    identity = str(uid or "-")
    now = time.monotonic()
    with _lock:
        queue = _hits[signature]
        cutoff = now - _WINDOW_SECONDS
        while queue and queue[0][0] < cutoff:
            queue.popleft()
        queue.append((now, identity))
        distinct = {item_uid for _when, item_uid in queue}
        # Keep the map bounded after a long-running process.
        if len(_hits) > 256:
            for key, values in list(_hits.items()):
                while values and values[0][0] < cutoff:
                    values.popleft()
                if not values:
                    _hits.pop(key, None)
        return len(distinct) >= _SHARED_THRESHOLD


def reset() -> None:
    """Clear observations after an operator has corrected the request path."""
    with _lock:
        _hits.clear()

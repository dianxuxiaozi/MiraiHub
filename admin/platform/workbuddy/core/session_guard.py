"""单会话账号模型下的「被顶掉」判定（session superseded）。

## 为什么需要它

WorkBuddy 的登录态是**单会话**（一号一设备）：任何一次新登录都会顶掉上一次
登录的 `sessionState`，旧设备的后续请求被边缘（openresty / APISIX）直接回
`401 Authorization Required` 的 HTML 页。

2026-12-30 实测（账号 706 / uid 75d9a55c）：

    16:30:20 UTC  #67317  chat 200
    16:30:31 UTC  #67318  chat 401          ← 间隔 11 秒
    16:30:42 UTC  POST /v2/billing/meter/get-user-resource
                  → HTTP 401 / <title>401 Authorization Required</title>
    凭证：access 剩 27 天 / refresh 剩 29 天 / renewable=True
    全量 admin.log：invalid_grant 0 条、12153 0 条

这不是凭证死了，是**本机官方客户端在中间登录了同一个号**。旧口径把 401 一律
当 `session_dead`（数 3 次就禁用），于是「客户端占用」被误判成「号废了」；
运维看到禁用再去重登，重登又把客户端顶掉 —— 两边互相踢，越修越频繁。

## 判据（四条同时成立才算 superseded）

1. 本机客户端在跑（`WorkBuddy-app.exe` / `WorkBuddy.exe` / `WorkBuddyAI.exe`）；
2. 客户端当前登录态里有非空 `sessionState`；
3. 它与库里凭证的 `sessionState` **不同**；
4. uid 一致 —— uid 不同说明客户端登的是别的号，与本号无关。

任一条不成立就返回 False，交回原来的 `session_dead` 处置（保持既有行为）。

## 开关

    ADMIN_WB_SESSION_EXCLUSIVE=1    默认开。置 0 则完全不判，退回旧行为。

## 落点

`admin/platform/workbuddy/routers/proxy.py::_apply_account_policy` 里新增的
`elif kind == "session_dead" and session_guard.is_superseded(acc, status)` 分支：
命中只做短冷却、清零 `session_dead_fails`/`err_count`，**不禁用、不重登**。

## 为什么不顺便自动重登

单会话模型下重登 = 抢占会话。网关重登就会把正在用的客户端踢掉，下一次客户端
登录又踢回来 —— 无限互相顶。要独占就把客户端退出去（一个号只给一端用），
这条判断只负责**别再误杀账号**。
"""
from __future__ import annotations

import json
import logging
import os
import time

_logger = logging.getLogger("admin.wb_session_guard")

#: 判定结果缓存时长（秒）。401 可能成串出现，别每次都读盘 + 解密。
_CACHE_TTL = 5.0

#: 客户端登录态里可能出现的会话字段名。
_SESSION_KEYS = ("sessionState", "session_state", "sessionId")

#: `{"acc_id": (ts, verdict)}`；`_ACTIVE_KEY` 单独放「本机客户端 uid 集合」。
_CACHE: dict = {}
#: `active_desktop_uids()` 在 `_CACHE` 里的键（账号 id 是正整数，不会撞）。
_ACTIVE_KEY = -1

_OFF = ("0", "off", "false", "no", "disable", "disabled")


def exclusive() -> bool:
    """是否启用「顶替判定」。默认开。"""
    return os.getenv("ADMIN_WB_SESSION_EXCLUSIVE", "1").strip().lower() not in _OFF


def _client_snapshot() -> dict:
    """本机客户端当前登录态的非敏感摘要。绝不抛异常。

    返回 `{"running": bool, "uid", "session", "mtime"}`；
    读不到 / 没在跑时 `running` 仍如实反映进程状态。
    """
    snap = {"running": False, "uid": "", "session": "", "mtime": 0.0}
    try:
        from admin.platform.workbuddy.core import client_session

        snap["running"] = bool(client_session.client_running())
        path = client_session.active_info()
    except Exception:                                          # noqa: BLE001
        return snap
    try:
        if not path.is_file():
            return snap
        raw = path.read_text(encoding="utf-8", errors="replace")
        doc = json.loads(raw)
        snap["mtime"] = float(path.stat().st_mtime)
    except Exception:                                          # noqa: BLE001
        return snap
    if not isinstance(doc, dict):
        return snap
    auth = doc.get("auth") if isinstance(doc.get("auth"), dict) else doc
    for key in _SESSION_KEYS:
        value = auth.get(key) if isinstance(auth, dict) else None
        if isinstance(value, str) and value.strip():
            snap["session"] = value.strip()
            break
    uid = auth.get("uid") if isinstance(auth, dict) else None
    snap["uid"] = str(uid or doc.get("uid") or "")
    return snap


def credential_session(auth_json: str) -> tuple[str, str]:
    """从库里凭证取 `(uid, sessionState)`。解不开就当空。"""
    try:
        from admin.platform.workbuddy.core.credential_codec import normalize_credential

        doc = json.loads(normalize_credential(auth_json or ""))
    except Exception:                                          # noqa: BLE001
        return "", ""
    if not isinstance(doc, dict):
        return "", ""
    auth = doc.get("auth") if isinstance(doc.get("auth"), dict) else doc
    if not isinstance(auth, dict):
        return "", ""
    session = ""
    for key in _SESSION_KEYS:
        value = auth.get(key)
        if isinstance(value, str) and value.strip():
            session = value.strip()
            break
    return str(auth.get("uid") or doc.get("uid") or ""), session


def detect(account) -> dict:
    """判定一次。返回 `{"superseded", "message", "client", "ours"}`。

    带 5 秒缓存：同一次请求里 `is_superseded()` 与 `message()` 不会重复读盘。
    """
    empty = {"superseded": False, "message": "", "client": {}, "ours": ""}
    if not exclusive():
        return empty
    acc_id = int(getattr(account, "id", 0) or 0)
    now = time.monotonic()
    cached = _CACHE.get(acc_id)
    if cached and now - cached[0] < _CACHE_TTL:
        return cached[1]

    ours_uid, ours = credential_session(str(getattr(account, "auth_json", "") or ""))
    if not ours:
        _CACHE[acc_id] = (now, empty)
        return empty

    client = _client_snapshot()
    if not client["running"]:
        _CACHE[acc_id] = (now, empty)
        return empty
    if not client["session"]:
        # 客户端在跑但登录态里没有会话号：读不到证据，不判。
        _CACHE[acc_id] = (now, empty)
        return empty
    acc_uid = str(getattr(account, "uid", "") or "") or ours_uid
    if client["uid"] and acc_uid and client["uid"] != acc_uid:
        # 客户端登的是另一个号，与本号无关。
        _CACHE[acc_id] = (now, empty)
        return empty
    if client["session"] == ours:
        # 两边就是同一个会话：我们是会话持有者，401 另有原因。
        _CACHE[acc_id] = (now, empty)
        return empty

    verdict = {
        "superseded": True,
        "message": (
            "登录态被本机客户端顶掉（单会话账号：客户端后登录会替换 sessionState），"
            "不是凭证失效。要独占请退出客户端登录，或改用独立账号"
        ),
        "client": {"uid": client["uid"], "session": client["session"][:12],
                   "mtime": client["mtime"]},
        "ours": ours[:12],
    }
    _logger.info(
        "wb_session_guard: 账号 %s 会话被客户端顶替 ours=%s… client=%s…",
        acc_id, ours[:8], client["session"][:8])
    _CACHE[acc_id] = (now, verdict)
    return verdict


def is_superseded(account, status: int | None = None) -> bool:
    """便捷判据：这次 401 是不是「被顶掉」。非 401/403 一律 False。"""
    if status is not None and int(status or 0) not in (401, 403):
        return False
    return bool(detect(account).get("superseded"))


def active_desktop_uids() -> set[str]:
    """本机客户端当前登录态里的 uid 集合（客户端没在跑就是空集）。

    对应参考实现 hub v2.9.5 的「active desktop client UID 跳过」：单会话账号
    模型下，客户端持有的 uid 就是会话的所有者，网关拿它去发请求只会被边缘回
    401，白烧一次上游 + 一次换号。选号时把这类号剔除，等客户端退出后自然回归。

    5 秒缓存；绝不抛异常。
    """
    if not exclusive():
        return set()
    now = time.monotonic()
    cached = _CACHE.get(_ACTIVE_KEY)
    if cached and now - cached[0] < _CACHE_TTL:
        return cached[1]
    uids: set[str] = set()
    try:
        snap = _client_snapshot()
        if snap.get("running") and snap.get("uid"):
            uids.add(str(snap["uid"]))
    except Exception:                                          # noqa: BLE001
        uids = set()
    _CACHE[_ACTIVE_KEY] = (now, uids)
    return uids

def message(account) -> str:
    """上一次判定给出的用户可读原因（给 `last_err_msg` 用）。"""
    return str(detect(account).get("message") or "")


def invalidate(account_id: int | None = None) -> None:
    """清缓存（账号重登 / 凭证写回 / 测试用）。"""
    if account_id is None:
        _CACHE.clear()
        return
    _CACHE.pop(int(account_id), None)


__all__ = ["exclusive", "detect", "is_superseded", "message", "invalidate",
           "credential_session", "active_desktop_uids"]

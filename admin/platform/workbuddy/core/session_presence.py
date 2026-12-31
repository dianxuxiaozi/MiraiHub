"""设备会话上报 + 心跳（`/v2/plugin/auth/sessions/{report,heartbeat}`）。

## 客户端 5.13.2 的两个新端点（2026-12-22 实测存在）

    POST {endpoint}/v2/plugin/auth/sessions/report      每次登录成功后一次
    POST {endpoint}/v2/plugin/auth/sessions/heartbeat   按上游返回的节奏续

    端点前缀来自客户端 `SessionPresenceService`（`main/connector-harness-marketplace.js`）：
        is = `/v2/plugin/auth/sessions/report`
        as = `/v2/plugin/auth/sessions/heartbeat`

    请求头（客户端口径，`AuthService.startSessionPresence` 里组装的）：
        Authorization: Bearer <accessToken>
        X-Domain: <auth.domain>            （有才发）
        X-Device-Id / X-Channel-Device-Id / X-Device-Name
                                           （device-report 提供器注入第三条路径）
    请求体：**没有**（axios.post(url, undefined, config)）。

## 节奏与退避（逐条对齐客户端常量）

    report 之外的心跳间隔 = 响应里的 `next_heartbeat_seconds`，
        夹在 [10s, 3600s]；取不到就 30s。
    失败 → `min(300s, 30s * 2^n)`（n 从 0 起，最多 5 次指数）；
    404 / 501 → 认为功能未上线，退避 1800s（半小时）后再试；
    拿到 token 之后首次调度：登录后 500ms、恢复登录态后 5s
        （客户端 `loginDelayMs=500` / `restoreDelayMs=5000`）。
    同一 (endpoint, deviceId, deviceName, uid, enterpriseId) 只 report 一次；
    客户端用 `<configDir>/<hash>.device-report` 标记，我们进程内记账 ——
    服务重启后重报一次，与客户端重启行为一致。
    刷新被上游拒绝（`onRefreshRejected`）→ 立即停表，等下一次登录。

## 为什么这对「退登」重要

`report` 是客户端告诉上游「这台设备此刻真的在线」的唯一动作；心跳是它的续期。
一个从来不上报设备会话的调用方，在上游侧就是**没有设备会话的纯令牌持有者** ——
这正是风控/ID 服务撤销 refresh token（实测错误码 `12153 … refresh token revoked`）
的天然靶子。

## 开关

    ADMIN_WB_PRESENCE=0        完全关闭（默认 1：登录成功后上报一次）
    ADMIN_WB_PRESENCE_LOOP=1   额外开启后台心跳池（默认 1，对齐客户端在线心跳）
"""
from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from typing import Callable, Iterable

import httpx

_logger = logging.getLogger("admin.wb_presence")

_epr = "/v2/plugin/auth/sessions/report"
_epb = "/v2/plugin/auth/sessions/heartbeat"

#: 心跳夹取区间（客户端 os=10 / ss=3600）。
MIN_HEARTBEAT_S = 10
MAX_HEARTBEAT_S = 3600
#: 取不到 `next_heartbeat_seconds` 时的默认间隔（客户端 us=3e4）。
DEFAULT_HEARTBEAT_S = 30
#: 失败退避上限（客户端 ds=3e5）。
MAX_BACKOFF_S = 300
#: 404/501 视为功能未上线时的退避（客户端 fs=18e5）。
DISABLED_RETRY_S = 1800
#: 单次请求超时（客户端 ps=15e3）。
TIMEOUT_S = 15.0

_DISABLED = ("0", "off", "false", "no", "disable", "disabled")

#: 已上报过的设备指纹（进程内）。
_reported: set[str] = set()
_lock = threading.Lock()


def enabled() -> bool:
    return os.getenv("ADMIN_WB_PRESENCE", "1").strip().lower() not in _DISABLED


def loop_enabled() -> bool:
    """后台心跳线程是否开启。**默认开启**（2026-12-31 由 0 改为 1）。

    为什么不靠 `.env` 打开：`sessions/report` 是告诉上游「这台设备在线」的
    唯一动作，心跳是它的续期。一个从不上报设备会话的调用方，在上游眼里就是
    「没有设备会话的纯令牌持有者」—— 这正是风控撤销 refreshToken 的靶子。
    这类安全性默认值必须内置在代码里，否则打包分发出去、别人 `.env` 里没有
    这一行，行为就退回旧的错误状态。

    显式写 `0`/`off` 仍可关闭（排障时想静音出站请求用）。
    """
    return os.getenv("ADMIN_WB_PRESENCE_LOOP", "1").strip().lower() \
        not in _DISABLED + ("",)


def _client() -> httpx.Client:
    from admin.upstream_http import ssl_context, upstream_trust_env

    return httpx.Client(
        timeout=httpx.Timeout(TIMEOUT_S, connect=5.0, pool=5.0),
        verify=ssl_context(), trust_env=upstream_trust_env())


def _device_token_header() -> dict:
    try:
        from admin.platform.workbuddy.core import device_token_store
        tok = device_token_store.token_for("")
        if tok:
            return {"X-Device-Token": tok}
    except Exception:
        pass
    return {}


def _headers(token: str, domain: str = "", device: dict | None = None) -> dict:
    h = {"Authorization": "Bearer " + str(token), "Accept": "application/json",
         "User-Agent": "WorkBuddy/5.13.2"}
    if domain:
        h["X-Domain"] = "www.workbuddy.cn" if domain in ("", "copilot.tencent.com", "www.codebuddy.cn") else domain
    h.update(_device_token_header())
    h.update(device or {})
    return h


def fingerprint(device_id: str, device_name: str, uid: str,
                enterprise_id: str = "") -> str:
    """客户端 `currentFingerprint` 的同款组合（一个设备一份上报）。"""
    raw = "\x1f".join([device_id or "", device_name or "",
                       uid or "", enterprise_id or ""])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def report(endpoint: str, token: str, *, uid: str = "", domain: str = "",
           enterprise_id: str = "", auth: dict | None = None) -> dict:
    """一次设备会话上报。返回 `{"ok", "status", "code", "skipped"}`。

    同一指纹只发一次；没 token 直接跳过 —— 两者都不抛异常（这是遥测，
    失败绝不能影响登录结果）。

    `auth`：该号凭证的 `auth` 子对象（或整份凭证）。设备身份**只从它里面读**
    （一个号一套、绑在凭证里），没有就退化成「不带设备头的上报」而不是
    临时造一个 —— 造出来的值是另一台机器，比不报更糟。
    """
    if not enabled():
        return {"ok": False, "skipped": "disabled"}
    token = (token or "").strip()
    if not token:
        return {"ok": False, "skipped": "no-token"}

    from admin.platform.workbuddy.core import device_id as dev

    value = dev.resolve(uid, auth)
    name = dev.name_for(uid, auth)
    # 指纹里带上本次登录的 sessionState：同一进程内「退出重登 / 重新接力登录」
    # 产生了新的会话，必须重新向服务端上报 sessions/report；同一会话的重复调用
    # 才去重（避免重复上报刷量）。
    sess_id = ""
    if isinstance(auth, dict):
        inner = auth.get("auth") if isinstance(auth.get("auth"), dict) else auth
        sess_id = str(inner.get("sessionState") or "")
    fp = fingerprint(value, name, uid, enterprise_id + ":" + sess_id)
    with _lock:
        if fp in _reported:
            return {"ok": True, "skipped": "already-reported"}
        _reported.add(fp)

    url = endpoint.rstrip("/") + _epr
    device = dev.headers(uid, auth)
    try:
        with _client() as c:
            r = c.post(url, headers=_headers(token, domain, device))
        body = {}
        if r.content[:1] == b"{":
            try:
                body = r.json() or {}
            except Exception:                                  # noqa: BLE001
                body = {}
        code = body.get("code")
        ok = r.status_code == 200 and (code in (None, 0))
        if not ok:
            with _lock:            # 失败要把指纹退回去，下一拍重试
                _reported.discard(fp)
            _logger.warning("wb_presence: report 未通过 status=%s code=%s",
                            r.status_code, code)
        else:
            _logger.info("wb_presence: device reported uid=%s device=%s",
                         (uid or "-")[:8], dev.mask(value))
        return {"ok": ok, "status": r.status_code, "code": code}
    except Exception as exc:                                   # noqa: BLE001
        with _lock:
            _reported.discard(fp)
        _logger.warning("wb_presence: report 异常 %s: %s",
                        type(exc).__name__, exc)
        return {"ok": False, "error": type(exc).__name__}


def heartbeat(endpoint: str, token: str, *, domain: str = "",
              uid: str = "", auth: dict | None = None) -> dict:
    """一次设备会话心跳。返回 `{"ok", "status", "next_s", "disabled"}`。"""
    if not enabled():
        return {"ok": False, "skipped": "disabled"}
    token = (token or "").strip()
    if not token:
        return {"ok": False, "skipped": "no-token"}

    from admin.platform.workbuddy.core import device_id as dev

    url = endpoint.rstrip("/") + _epb
    try:
        with _client() as c:
            r = c.post(url, headers=_headers(token, domain, dev.headers(uid, auth)))
        next_s = ""
        if r.content[:1] == b"{":
            try:
                body = r.json() or {}
            except Exception:                                  # noqa: BLE001
                body = {}
            data = body.get("data") if isinstance(body.get("data"), dict) else body
            next_s = data.get("next_heartbeat_seconds") if isinstance(data, dict) else None
        next_s = clamp_interval(next_s)
        return {"ok": r.status_code == 200, "status": r.status_code,
                "next_s": next_s,
                "disabled": r.status_code in (404, 501)}
    except Exception as exc:                                   # noqa: BLE001
        _logger.warning("wb_presence: heartbeat 异常 %s: %s",
                        type(exc).__name__, exc)
        return {"ok": False, "error": type(exc).__name__}


def clamp_interval(value) -> int:
    """客户端 `clampIntervalMs`：非法/<=0 → 30s，否则夹到 [10s, 3600s]。"""
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return DEFAULT_HEARTBEAT_S
    if seconds <= 0:
        return DEFAULT_HEARTBEAT_S
    return max(MIN_HEARTBEAT_S, min(MAX_HEARTBEAT_S, seconds))


def backoff_interval(failures: int) -> int:
    """失败退避：`min(300, 30 * 2^(n))`，n 从 0 起。"""
    n = max(0, min(int(failures) - 1, 4))
    return int(min(MAX_BACKOFF_S, DEFAULT_HEARTBEAT_S * (2 ** n)))


class HeartbeatLoop:
    """一只账号一个心跳线程（客户端 `SessionPresenceService` 的服务端版）。

    `session_provider` 每次被调用返回：
        dict `{"token", "domain", "uid", "auth"}`（推荐，`auth` 用来取绑定的设备身份）
        或三元组 `(token, domain, uid)`
    返回空 token 时循环自动停下（等价于客户端「会话消失 → stopUntilNextLogin」）。
    """

    def __init__(self, endpoint: str,
                 session_provider: Callable[[], object],
                 *, name: str = "wb-presence"):
        self.endpoint = endpoint.rstrip("/")
        self.session_provider = session_provider
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=name, args=(name,))

    # -- 生命周期 -----------------------------------------------------
    def start(self) -> "HeartbeatLoop":
        if loop_enabled():
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    # -- 主循环 -------------------------------------------------------
    def _run(self, name: str) -> None:
        # 客户端：登录后 500ms 起算；恢复登录态后 5s。
        delay = 0.5
        failures = 0
        while not self._stop.wait(delay):
            try:
                token, domain, uid, auth = _unpack(self.session_provider())
            except Exception:                                  # noqa: BLE001
                token = ""
                domain = uid = ""
                auth = None
            if not token:
                _logger.info("wb_presence: %s 停下（当前无登录态）", name)
                return
            try:
                rep = report(self.endpoint, token, uid=uid, domain=domain, auth=auth)
                if not rep.get("ok") and rep.get("status") in (404, 501):
                    delay = DISABLED_RETRY_S
                    continue
            except Exception:                                  # noqa: BLE001
                pass
            hb = heartbeat(self.endpoint, token, domain=domain, uid=uid, auth=auth)
            if hb.get("disabled"):
                delay = DISABLED_RETRY_S
                failures = 0
                continue
            if hb.get("ok"):
                failures = 0
                delay = int(hb.get("next_s") or DEFAULT_HEARTBEAT_S)
            else:
                failures += 1
                delay = backoff_interval(failures)


def _unpack(value) -> tuple[str, str, str, dict | None]:
    """`session_provider` 的返回值归一化（dict / 3 元组 / 4 元组都认）。"""
    if isinstance(value, dict):
        return (str(value.get("token") or ""), str(value.get("domain") or ""),
                str(value.get("uid") or ""), value.get("auth") or None)
    if isinstance(value, (tuple, list)):
        items = list(value) + [None] * (4 - len(value))
        token = str(items[0] or "")
        domain = str(items[1] or "")
        uid = str(items[2] or "")
        auth = items[3] if isinstance(items[3], dict) else None
        return token, domain, uid, auth
    return "", "", "", None


def report_after_login(credential: dict, account: dict, *,
                       endpoint: str = "", auth: dict | None = None) -> dict:
    """登录成功后的那一次上报（`build_credential_from_token` 收尾调用）。

    绝不抛异常：上报失败不影响入库。
    """
    if not enabled():
        return {"ok": False, "skipped": "disabled"}
    try:
        token = str((credential or {}).get("accessToken") or "")
        acct = account or {}
        # 设备身份取「刚绑定好的那份凭证里的档案」，不是临时现造的：
        # 上报头里的设备必须与登录时、之后业务请求用的是同一个。
        profile_source = auth if isinstance(auth, dict) else credential
        return report(endpoint or _default_endpoint(), token,
                      uid=str(acct.get("uid") or ""),
                      domain=str((credential or {}).get("domain") or ""),
                      enterprise_id=str(acct.get("enterpriseId") or ""),
                      auth=profile_source)
    except Exception as exc:                                   # noqa: BLE001
        _logger.warning("wb_presence: 登录后上报失败 %s: %s",
                        type(exc).__name__, exc)
        return {"ok": False, "error": type(exc).__name__}


# ---------------------------------------------------------------------------
# 后台心跳池（issue #225）：让 HeartbeatLoop / 心跳真正跑起来
# ---------------------------------------------------------------------------
#
# 为什么用一个共享池线程而不是每号一个 HeartbeatLoop 线程：
#   * 号池可能有几百个号，几百条 sleeping 线程没必要；一个 5s 一跳的调度线程
#     按各号 `next_heartbeat_seconds` 排期即可。
#   * `HeartbeatLoop` 类本身保留（外部可直接实例化），池线程用的是同一套
#     `report` / `heartbeat` / `backoff_interval` / `clamp_interval` 原语与口径。
#   * 每拍从数据库读**最新**凭证里的 accessToken：AT 被保活刷新后心跳自动跟上，
#     不会攥着旧 token 打到上游把会话打撤。

_POOL_THREAD: threading.Thread | None = None
_POOL_STOP = threading.Event()
_POOL_LOCK = threading.Lock()
_POOL_STATE: dict[int, dict] = {}
POOL_TICK_S = 5.0


def notify_credential_reported(auth_json: str, account: dict | None = None) -> dict:
    """导入 / 覆盖 / 手动重登拿到新凭证后，补一次 `sessions/report`。

    幂等：同一 (设备指纹 + sessionState) 在本进程内只上报一次；失败不影响入库。
    """
    if not enabled():
        return {"ok": False, "skipped": "disabled"}
    try:
        import json as _json

        doc = _json.loads(auth_json or "{}")
        auth = doc.get("auth") if isinstance(doc.get("auth"), dict) else doc
        acct = dict(doc.get("account") or {})
        if isinstance(account, dict):
            for k, v in account.items():
                if v not in (None, ""):
                    acct[k] = v
        token = str(auth.get("accessToken") or "")
        uid = str(acct.get("uid") or "")
        return report_after_login(
            {"accessToken": token, "domain": str(auth.get("domain") or "")},
            acct, auth={"auth": auth, "account": acct})
    except Exception as exc:                                   # noqa: BLE001
        _logger.debug("wb_presence: 导入后上报异常 %s", exc)
        return {"ok": False, "error": type(exc).__name__}


def _active_workbuddy_accounts() -> list[tuple]:
    from admin.db import SessionLocal
    from admin.models import Account

    db = SessionLocal()
    try:
        rows = (db.query(Account.id, Account.uid, Account.auth_json)
                .filter(Account.platform == "workbuddy", Account.status == "active")
                .all())
        return [(int(r[0]), str(r[1] or ""), str(r[2] or "")) for r in rows]
    finally:
        db.close()


def pool_tick(now: float | None = None, rows: list[tuple] | None = None) -> dict:
    """执行一拍心跳池调度（独立成函数，便于单测直接驱动）。

    `rows` 元素为 `(account_id, uid, auth_json)`；不传则从库里读 active workbuddy 号。
    """
    moment = time.time() if now is None else float(now)
    endpoint = _default_endpoint()
    if rows is None:
        rows = _active_workbuddy_accounts()

    import json as _json

    seen_ids = set()
    stats = {"reported": 0, "heartbeats": 0, "ok": 0, "failed": 0, "skipped": 0}
    for acc_id, uid, auth_json in rows:
        seen_ids.add(acc_id)
        try:
            doc = _json.loads(auth_json or "{}")
            auth = doc.get("auth") if isinstance(doc.get("auth"), dict) else {}
            acct = doc.get("account") if isinstance(doc.get("account"), dict) else {}
        except Exception:                                      # noqa: BLE001
            auth, acct = {}, {}
        domain = str(auth.get("domain") or "")
        full_auth = {"auth": auth, "account": acct}
        ent_id = str(acct.get("enterpriseId") or auth.get("enterpriseId") or "")
        sess_state = str(auth.get("sessionState") or "")
        from admin.platform.workbuddy.core import device_id as _dev

        fp = fingerprint(_dev.resolve(str(uid or acct.get("uid") or "").strip(), full_auth),
                         _dev.name_for(str(uid or acct.get("uid") or "").strip(), full_auth),
                         str(uid or acct.get("uid") or "").strip(), ent_id + ":" + sess_state)
        st = _POOL_STATE.get(acc_id)
        need_report = st is None or st.get("fp") != fp
        # 未到心跳时刻且凭证指纹没变才跳过；凭证一换（保活刷新 / 重登 / 覆盖导入）
        # 必须立即重新上报新设备会话，不能干等上一轮 next_heartbeat_seconds。
        if st is not None and not need_report and st.get("next_at", 0) > moment:
            stats["skipped"] += 1
            continue
        token = str(auth.get("accessToken") or "").strip()
        real_uid = str(uid or acct.get("uid") or "").strip()
        if not token or not real_uid:
            _POOL_STATE.pop(acc_id, None)
            continue

        if need_report:
            rep = report(endpoint, token, uid=real_uid, domain=domain,
                         enterprise_id=ent_id, auth=full_auth)
            stats["reported"] += 1
            if rep.get("ok"):
                stats["ok"] += 1
            elif rep.get("status") in (404, 501):
                _POOL_STATE[acc_id] = {
                    "fp": fp, "failures": 0,
                    "next_at": moment + DISABLED_RETRY_S,
                }
                continue

        hb = heartbeat(endpoint, token, domain=domain, uid=real_uid, auth=full_auth)
        stats["heartbeats"] += 1
        if hb.get("ok"):
            stats["ok"] += 1
            next_s = int(hb.get("next_s") or DEFAULT_HEARTBEAT_S)
            failures = 0
        elif hb.get("disabled"):
            next_s = DISABLED_RETRY_S
            failures = 0
        else:
            prev_fail = int((st or {}).get("failures") or 0) + 1
            failures = prev_fail
            next_s = backoff_interval(prev_fail)
            stats["failed"] += 1
        _POOL_STATE[acc_id] = {"fp": fp, "failures": failures,
                               "next_at": moment + next_s}
    for stale_id in list(_POOL_STATE.keys()):
        if stale_id not in seen_ids:
            _POOL_STATE.pop(stale_id, None)
    return stats


def _pool_main() -> None:
    # 启动后先给业务就绪让路（客户端 restoreDelayMs=5s 同口径）。
    if _POOL_STOP.wait(POOL_TICK_S):
        return
    while not _POOL_STOP.is_set():
        if enabled() and loop_enabled():
            try:
                pool_tick()
            except Exception as exc:                           # noqa: BLE001
                _logger.debug("wb_presence: 心跳池本轮异常 %s: %s",
                              type(exc).__name__, exc)
        _POOL_STOP.wait(POOL_TICK_S)


def start_pool() -> bool:
    """启动后台心跳池（幂等）。`ADMIN_WB_PRESENCE=0` 或 `LOOP=0` 时不启动。"""
    global _POOL_THREAD
    if not enabled() or not loop_enabled():
        return False
    with _POOL_LOCK:
        if _POOL_THREAD is not None and _POOL_THREAD.is_alive():
            return True
        _POOL_STOP.clear()
        _POOL_THREAD = threading.Thread(target=_pool_main, daemon=True,
                                        name="wb-session-presence")
        _POOL_THREAD.start()
    _logger.info("wb_presence: 设备会话心跳池已启动（间隔由上游 next_heartbeat_seconds 决定）")
    return True


def stop_pool(timeout: float = 2.0) -> bool:
    """停止后台心跳池（服务 shutdown 调用）。"""
    global _POOL_THREAD
    with _POOL_LOCK:
        t = _POOL_THREAD
        _POOL_STOP.set()
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.0, timeout))
        _POOL_THREAD = None
        _POOL_STATE.clear()
    return True


def pool_running() -> bool:
    with _POOL_LOCK:
        return _POOL_THREAD is not None and _POOL_THREAD.is_alive()


def _default_endpoint() -> str:
    """接口主机：客户端 `productManager.getEndpoint()` = `https://copilot.tencent.com`。"""
    try:
        from converter import BACKEND

        return str(BACKEND or "https://copilot.tencent.com")
    except Exception:                                          # noqa: BLE001
        return "https://copilot.tencent.com"


def paths() -> Iterable[str]:
    return (_epr, _epb)


__all__ = ["enabled", "loop_enabled", "report", "heartbeat", "report_after_login",
           "notify_credential_reported", "start_pool", "stop_pool", "pool_running",
           "pool_tick", "HeartbeatLoop", "clamp_interval", "backoff_interval",
           "fingerprint", "paths", "MIN_HEARTBEAT_S", "MAX_HEARTBEAT_S",
           "DEFAULT_HEARTBEAT_S"]

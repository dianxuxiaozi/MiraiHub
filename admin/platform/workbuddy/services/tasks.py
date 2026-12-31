import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta

from admin.db import SchedulerSessionLocal
from admin.models import Schedule, SystemSetting
from admin.config import settings
from admin import maintenance
from sqlalchemy import func, or_
from admin.schedule_timing import ScheduleTiming, timing_of, next_run_at
from collections import Counter

_logger = logging.getLogger(__name__)

from admin.jobs.scheduler import (
    _adapt_runner, _trace_keepalive, _platform_of, _KEEPALIVE_TRACE_MAX,
    _active_accounts, _current_schedule, TASK_RUNNERS, _account_label,
    _background_stopping, _record_keepalive_history, _short_error,
)


def run_refresh_balances(db, schedule=None) -> dict:
    """刷新余额快照 —— **只刷 stale 的，按代理槽并发，有时间预算**。

    ## 为什么重写（2026-11-06 用户实测）

    > 如果 1 并发查 100 个要 10 分钟，然后等下次余额刷新又是 10 分钟。
    > 余额刷新会卡死，无限循环。

    原实现三个问题叠在一起：

      1. `_active_accounts(db, schedule)` **一次性读全表**并常驻内存
         （每个 ORM 对象还带几百 KB 的 auth_json）—— 几千个号直接卡住；
      2. 每轮都**全量重扫**，不管快照是不是刚更新过 —— 于是永远刷不完，
         下一轮又从头开始，看起来就是「无限循环」；
      3. 串行 + `account_slot` 的全局单飞锁，1 个 IP 上一个一个来。

    现在：

      · **只刷 stale**：`balance_synced_at` 落后 `stale_minutes`（默认 60）
        或从来没刷过的号。刚刷过的直接跳过 —— 池子再大也不会重复劳动；
      · **按主键分批**（`iter_account_batches`），不把号池读进内存；
      · **按代理槽并发**：并发上限 = Σ(节点 max_concurrency)，
        一个节点同时只跑它自己能承受的数量；
      · **时间预算**（默认 8 分钟）：到点就停，剩下的下一轮接着刷。
        **不追求一轮刷完** —— 这才是「不卡死」的正解。
    """
    from admin.models import Account
    from admin.platform import shared as platform_shared
    from admin import proxy_pool
    from admin.routers import accounts as acc_router

    started = time.monotonic()

    # ---- 参数：任务显式配置 > 全局默认 > 环境变量 > 内置默认 ----
    # 全局默认来自「定时任务 → 全局出口与并发」（SystemSetting 单键 JSON，
    # 2026-11-07 新增）：给所有没单独配置的任务统一出口/节奏，单个任务
    # 填了值仍然以任务自己的为准。
    gp = _schedule_global_proxy(db)
    stale_minutes = (int(getattr(schedule, "stale_minutes", 0) or 0)
                     or int(gp.get("stale_minutes") or 0)
                     or _env_int("ADMIN_BALANCE_STALE_MINUTES", 60))
    budget_minutes = (int(getattr(schedule, "time_budget_minutes", 0) or 0)
                      or int(gp.get("time_budget_minutes") or 0)
                      or _env_int("ADMIN_BALANCE_BUDGET_MINUTES", 8))
    pool_name = (str(getattr(schedule, "proxy_pool", "") or "")
                 or str(gp.get("proxy_pool") or ""))
    configured = (int(getattr(schedule, "concurrency", 0) or 0)
                  or int(gp.get("concurrency") or 0))

    slots = proxy_pool.slots(db, pool_name)
    auto = len(slots) if slots else _env_int("ADMIN_BALANCE_CONCURRENCY", 4)
    workers = configured or auto
    workers = max(1, min(64, workers))

    deadline = started + budget_minutes * 60
    cutoff = datetime.utcnow() - timedelta(minutes=max(1, stale_minutes))

    storage = (getattr(schedule, "platform", "") or "workbuddy").strip() or "workbuddy"
    counters = {"ok": 0, "fail": 0, "skipped": 0, "stale": 0, "budget_hit": False}
    failed_names: list[str] = []
    skip_reasons = Counter()

    # 槽位分配：每个 worker 线程按下标拿一个出口，销毁前不会变
    # （同一线程内的所有请求走同一个 IP，比每条请求换 IP 更像真人）
    def slot_for(index: int) -> str:
        if not slots:
            return ""
        return slots[index % len(slots)]["url"]

    def worker(session, account):
        nonlocal counters
        if time.monotonic() > deadline:
            counters["budget_hit"] = True
            return {"account_id": account.id, "ok": True, "skipped": "budget"}
        reason = maintenance._reason(account)
        if reason:
            return {"account_id": account.id, "ok": True, "skipped": reason}
        # 槽位按账号 id 取模：同一个号固定走同一个出口（避免「同一个号
        # 每次换 IP」这种比不用代理更可疑的形状）
        url = slots[account.id % len(slots)]["url"] if slots else ""
        # **认证证据保护**（issue #196「相关的错误分类与状态写入问题」）。
        #
        # `accounts._refresh_balance()` 失败时会先调
        # `_remember_upstream_error()`，它无条件重写 `last_err_at /
        # last_err_msg / last_upstream_error`；后面的 `on_error` 钩子
        # （`maintenance.note_failure`）还会再写一次 `last_upstream_error`。
        # 对一个 `renew_dead` / `session_dead` 的号来说，这三样正是
        # 「续签已被吊销」的唯一证据：余额探测一失败就被换成一句普通的
        # 积分错误，面板再也看不出这个号需要重新登录，`_looks_login_dead()`
        # 按时间做的判断也失去依据。
        #
        # `renew_dead` 的号是**会被**这里探到的：`_looks_login_dead()` 对它
        # 显式返回 False（它还得继续出流量），所以「反正是死号不会进来」
        # 这个假设不成立。
        auth_dead = (getattr(account, "cool_kind", "") or "") in ("renew_dead",
                                                                  "session_dead")
        evidence = ((getattr(account, "last_err_msg", "") or ""),
                    getattr(account, "last_err_at", None),
                    getattr(account, "last_upstream_error", "") or "") if auth_dead else None
        ok = acc_router._refresh_balance(
            account, with_expiry=True, proxy=url,
            on_error=lambda error: maintenance.note_failure(session, account, error))
        if evidence is not None and not ok:
            account.last_err_msg = (evidence[0] or account.last_err_msg or "")[:255]
            account.last_err_at = evidence[1]
            account.last_upstream_error = evidence[2]
        try:
            session.commit()
        except Exception:  # noqa: BLE001
            session.rollback()
        endpoint_id = slots[account.id % len(slots)]["endpoint_id"] if slots else None
        if ok:
            proxy_pool.mark_ok(session, endpoint_id)
        return {"account_id": account.id, "ok": ok,
                "account": _account_label(account),
                "error": "" if ok else (getattr(account, "last_err_msg", "") or "")[:120],
                "endpoint_id": endpoint_id}

    # ---- 只捞 stale 的 id，按批处理 ----
    seen = 0
    for batch_ids in platform_shared.iter_account_batches(
            db, storage=storage, status="active",
            batch=max(workers * 4, 40)):
        if _background_stopping():
            break
        if time.monotonic() > deadline:
            counters["budget_hit"] = True
            break
        # 过滤：只要 stale 的（`balance_synced_at` 空或早于 cutoff）。
        #
        # 顺便在 SQL 层就排掉「冷却 / 熔断 / 降权中」的号 —— 它们进去也是
        # 被 `_reason()` 跳过，白白占一轮的 stale 配额。池子上千时，
        # 光这一条就能把每轮的无效往返砍掉一大块。
        now_utc = datetime.utcnow()
        stale_ids = [int(row[0]) for row in
                     (db.query(Account.id)
                      .filter(Account.id.in_(batch_ids),
                              Account.status == "active",
                              or_(Account.balance_synced_at.is_(None),
                                  Account.balance_synced_at < cutoff),
                              or_(Account.cool_until.is_(None),
                                  Account.cool_until <= now_utc),
                              or_(Account.breaker_until.is_(None),
                                  Account.breaker_until <= now_utc))
                      .order_by(Account.id.asc()).all())]
        if not stale_ids:
            continue
        counters["stale"] += len(stale_ids)
        seen += len(stale_ids)
        rows = platform_shared.run_account_batch(
            stale_ids, worker, concurrency=workers, label="refresh-balances")
        for row in rows:
            if row.get("skipped"):
                counters["skipped"] += 1
                skip_reasons[str(row["skipped"])] += 1
                continue
            if row.get("ok"):
                counters["ok"] += 1
            else:
                counters["fail"] += 1
                if len(failed_names) < 10:
                    failed_names.append(row.get("account") or str(row.get("account_id")))

    elapsed = round(time.monotonic() - started, 1)
    totals = db.query(
        func.coalesce(func.sum(Account.credits_expiring), 0),
        func.coalesce(func.sum(Account.credits_expiring_soon), 0),
    ).filter(Account.status == "active").one()

    summary = ("刷新成功 %d 个" % counters["ok"])
    if counters["stale"]:
        summary += "（本轮 stale %d 个" % counters["stale"]
        if counters["budget_hit"]:
            summary += "，到 %d 分钟预算，剩余下轮继续" % budget_minutes
        summary += "）"
    if counters["skipped"]:
        summary += "，%d 个跳过" % counters["skipped"]
    if counters["fail"]:
        summary += "，%d 个失败：%s" % (counters["fail"], "、".join(failed_names[:3]))
    summary += " · %s" % ("%d 个出口" % len(slots) if slots else "直连")
    summary += " · 并发 %d · 用时 %ss" % (workers, elapsed)

    return {
        "task": "refresh_balances", "ok": True,
        "refreshed": counters["ok"], "failed": counters["fail"],
        "skipped": counters["skipped"], "skip_reasons": dict(skip_reasons),
        "stale_pending": counters["stale"],
        "budget_hit": counters["budget_hit"],
        "concurrency": workers, "proxy_slots": len(slots),
        "proxy_pool": pool_name or "直连",
        "credits_expiring": int(totals[0] or 0),
        "credits_expiring_soon": int(totals[1] or 0),
        "failed_accounts": failed_names,
        "elapsed_s": elapsed,
        "summary": summary,
    }


def _env_int(name: str, default: int) -> int:
    import os

    try:
        return int(os.getenv(name, default) or default)
    except (TypeError, ValueError):
        return default


def _schedule_global_proxy(db) -> dict:
    """「全局出口与并发」默认值（SystemSetting 单键 JSON）。

    读不到 / 坏数据一律返回全零 dict —— 零值在调用侧的含义是
    「这项没配，继续往下落（环境变量 / 内置默认）」。
    任务执行时才查库（一条主键查询，不在请求热路径上），改完立即生效。
    """
    from admin.models import SystemSetting

    try:
        row = db.query(SystemSetting).filter(
            SystemSetting.key == "schedule:global_proxy").first()
        if not row or not row.value:
            return {}
        data = json.loads(row.value)
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 - 配置读不出来不能挡任务
        return {}


def run_refresh_credits(db, schedule=None) -> dict:
    """refresh_credits（从 run_task 抽出，行为不变）。"""
    from admin.routers import accounts as acc_router
    from admin.models import Account
    ok = fail = 0
    skipped = Counter()
    failed_names: list[str] = []
    # 逐号重采积分包明细 → 写回到期快照。选号的「先用快过期的」这条
    # 规则完全建立在这份快照上，所以它必须按自己的节奏刷新，
    # 而不是搭在余额刷新里「顺便做」—— 余额刷新频率高、开销敏感，
    # 一旦为了省钱把 with_expiry 关掉，调度依据就悄悄归零了
    # （这个 bug 真实发生过）。
    for a in _active_accounts(db, schedule):
        if _background_stopping():
            break
        with maintenance.account_slot(a, db) as reason:
            if reason:
                skipped[reason] += 1
                continue
            try:
                sess = None
                try:
                    from admin.backend import AccountSession
                    sess = AccountSession(a.auth_json)
                    packages = sess.fetch_credit_details()
                    a.auth_json = sess.updated_json()
                finally:
                    if sess is not None:
                        try:
                            sess.close()
                        except Exception:
                            pass
                acc_router._sync_credit_snapshot(a, packages)
                collection = getattr(packages, "metadata", None)
                if collection and not collection["complete"]:
                    fail += 1
                    failed_names.append(_account_label(a))
                else:
                    ok += 1
            except Exception as error:
                maintenance.note_failure(db, a, error)
                fail += 1
                failed_names.append(_account_label(a))
            db.commit()
    rows = _active_accounts(db, schedule)
    expiring_soon = sum(int(a.credits_expiring_soon or 0) for a in rows)
    soonest = min((a.credits_soonest_expire_at for a in rows
                   if a.credits_soonest_expire_at), default=None)
    soonest_txt = ""
    if soonest is not None:
        import datetime as _dt
        left = (soonest - _dt.datetime.utcnow()).total_seconds() / 86400.0
        soonest_txt = (f"，最近一个 {int(left)} 天后到期" if left >= 1
                       else "，最近一个 24 小时内到期")
    return {"task": "refresh_credits", "ok": True, "refreshed": ok, "failed": fail,
            "skipped": sum(skipped.values()), "skip_reasons": dict(skipped),
            "credits_expiring_soon": expiring_soon,
            "failed_accounts": failed_names[:10],
            "summary": (f"已更新 {ok} 个账号的积分到期快照"
                        + (f"，7 天内到期 {expiring_soon} 积分" if expiring_soon else "")
                        + soonest_txt
                        + (f"，{fail} 个失败：{'、'.join(failed_names[:3])}"
                           if fail else "")
                        + (f"，{sum(skipped.values())} 个因保护或占用跳过" if skipped else ""))}


def run_sync_models(db, schedule=None) -> dict:
    """sync_models（从 run_task 抽出，行为不变）。"""
    from admin.routers import models as models_router
    res = models_router._do_sync_models(db)
    if isinstance(res, dict) and "summary" not in res:
        res["summary"] = (f"新增 {res.get('added', 0)} 个、"
                          f"更新 {res.get('updated', 0)} 个，"
                          f"共 {res.get('total_in_db', 0)} 个模型")
    return res


#: 任务名 -> 执行函数。
#:
#: **这是给平台模块导出的注册表**：平台通过 `Gateway.task_runners()`
#: 声明自己支持哪些任务，调度层据此分派，不再硬编码任务名。
def _annotate_jar_staleness(db, uid: str, result: dict) -> dict:
    """把 jar 新鲜度写进重登结果（**只在失败时有意义**）。

    抽成公共函数是因为有两条路径会重登：保活里的临时补救
    （`_try_jar_relogin`）和独立调度任务（`run_jar_relogin`）。两边各写一份
    判断，迟早会有一边忘记更新 —— 而这块正好是「面板上看不出为什么失败」
    的病灶（issue #196 A/C）。

    任何异常都吞掉：新鲜度是**注释**，不能因为它拿不到就把重登结论丢了。
    """
    if not isinstance(result, dict) or result.get("applied"):
        return result
    try:
        from admin.platform.workbuddy.core import oneid_jar

        _cookies, saved_at = oneid_jar.load(db, uid)
        result["jar_stale"] = not oneid_jar.fresh(db, uid)
        result["jar_age_days"] = (round((time.time() - saved_at) / 86400, 1)
                                  if saved_at else None)
    except Exception:                                          # noqa: BLE001
        _logger.debug("jar 新鲜度判定失败 uid=%s", uid[:8], exc_info=True)
    return result


def _jar_failure_label(result: dict) -> str:
    """把重登结果压成一句**能指导下一步**的失败原因。

    三种失败必须能分开，否则运维只能一律「重新登录」：

      * 没有 jar      → 从来没导入过，要先导入；
      * jar 太久没更新 → 补一次导入大概率就好（`jar_stale=True`）；
      * jar 是新的还被拒 → 会话已被上游撤销，只能人工重登。

    只输出 verdict / 计数 / 天数，**不含任何 token 或 cookie 明文**。
    """
    verdict = (result.get("verdict")
               or result.get("apply_error")
               or "?")[:120]
    if verdict == "BACKOFF":
        # 不是失败，是「刚试过，还没到下一次」。混进 CHAIN-ERR 会让运维
        # 以为链路坏了，从而手动重登 —— 而手动重登恰恰是最容易被扫到的动作。
        return "退避中（同一号 6 小时内最多 1 次、每天最多 2 次）"
    if not result.get("jar_stale"):
        return verdict
    age = result.get("jar_age_days")
    if age is None:
        return f"{verdict}（jar 超出新鲜度窗口）"
    return f"{verdict}（jar 已 {age} 天未更新）"


# ---------------------------------------------------------------------------
# 保活节奏：轮换 vs 探活（issue #296）
# ---------------------------------------------------------------------------

#: `SystemSetting` 里记录「某号上次轮换 refreshToken 的时刻」。
#: 用键值表而不是给 `accounts` 加列：这是一条**有界**的运维台账（每号一行），
#: 没有迁移成本，坏数据删掉即可。

#: `SystemSetting` 里记录「某号上次探 jar 的时刻」。












# ---------------------------------------------------------------------------
# jar 重登（纯 HTTP，零浏览器）
# ---------------------------------------------------------------------------

#: 同一账号两次重登的最小间隔。登录行为本身就是信号，不能一掉就狂登。
_JAR_RELOGIN_MIN_INTERVAL = 6 * 3600
#: 每账号每天最多重登几次（issue #296 里出现过 22:00 重登、22:32 又被 401）。
_JAR_RELOGIN_MAX_PER_DAY = 2
#: 进程内退避台账：uid -> [上次时间, 当日次数, 当日日期]
_jar_relogin_state: dict[str, list] = {}


def _jar_relogin_allowed(uid: str, now: float) -> bool:
    state = _jar_relogin_state.get(uid)
    if not state:
        return True
    last, count, day = state
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    if day != today:
        return True
    return (now - last) >= _JAR_RELOGIN_MIN_INTERVAL and count < _JAR_RELOGIN_MAX_PER_DAY


def _jar_relogin_mark(uid: str, now: float) -> None:
    today = time.strftime("%Y-%m-%d", time.localtime(now))
    last, count, day = _jar_relogin_state.get(uid, [0, 0, today])
    if day != today:
        last, count = 0, 0
    _jar_relogin_state[uid] = [now, count + 1, today]







def run_jar_relogin(db, schedule=None) -> dict:
    """对**已判死**的号用登录 cookie 走一次纯 HTTP 重登（唯一能真正续命的方式）。

    为什么不再给健康号做「jar 保活探链」
    ----------------------------------
    原实现每 12 小时对每个有 jar 的健康号跑一遍授权链（`relogin.probe`，停在拿到
    code 就收手、不换凭证）。它对登录态**没有任何续命作用**，却持续产生授权链请求
    —— 那是风控眼里最重的信号之一；而且当前链路本身是断的（实测一路
    `OneID 授权地址缺少 state`），天天跑只是天天报错。参考实现没有这一层：
    RT 死了就标 `renew_dead`，等人工重登。

    现在只在**已经判死**（`renew_dead` / `session_dead`）的号上跑，且默认关闭
    （`ADMIN_JAR_RELOGIN_ENABLED=0`）：自动重登属于「救活」，只在人工确认要救时开。
    """
    from admin.models import Account
    from admin.platform.workbuddy.core import oneid_jar
    from admin.platform.workbuddy.core.relogin import relogin

    now = time.time()
    rows = (db.query(Account)
            .filter(Account.platform == "workbuddy")
            .filter(Account.status.in_(("active", "disabled")))
            .all())

    ok = failed = skipped_nojar = backoff = 0
    details: list[str] = []

    for acc in rows:
        if _background_stopping():
            break
        if (acc.cool_kind or "") not in ("renew_dead", "session_dead"):
            continue
        uid = (acc.uid or "").lower()
        if not uid:
            continue
        if not _jar_relogin_allowed(uid, now):
            backoff += 1
            continue
        cookies, _saved_at = oneid_jar.load(db, uid)
        if not cookies:
            skipped_nojar += 1
            continue
        _jar_relogin_mark(uid, now)
        try:
            result = relogin(uid, cookies, db=db, apply_credential=True)
        except Exception as exc:                                   # noqa: BLE001
            db.rollback()
            failed += 1
            details.append(f"#{acc.id}: 重登异常 {type(exc).__name__}")
            continue
        if result.get("applied"):
            ok += 1
            # 新凭证已由 relogin 落库；这里只清掉判死状态。
            acc.status = "active"
            acc.cool_kind = ""
            acc.cool_until = None
            acc.session_dead_fails = 0
            acc.last_err_at = None
            acc.last_err_msg = ""
            acc.last_upstream_error = ""
            db.commit()
            details.append(f"#{acc.id}: 重登成功，已换发新凭证")
        else:
            failed += 1
            details.append(f"#{acc.id}: 重登未成功（{_jar_failure_label(result)}）")

    summary = (f"重登成功 {ok}，失败 {failed}，无 cookie {skipped_nojar}，"
               f"退避 {backoff}")
    return {"task": "jar_relogin", "ok": True, "relogged": ok, "failed": failed,
            "no_jar": skipped_nojar, "backoff": backoff,
            "checked": len(rows), "details": details[:10], "summary": summary}
def _fill_task_runners() -> None:
    """把已定义的函数填进 `TASK_RUNNERS`（幂等）。

    这里的关键是**把签名统一成 `(db, schedule)`**：现有 runner 的签名
    各不相同（有的只要 db、有的不接受参数、`run_growth_plan` 还有
    关键字参数）。统一包装后，平台模块只需 `{任务名: 函数}`，
    调度层永远按 `(db, schedule)` 调用 —— 调用方不必记各家的签名。

    用延迟填表而不是直接写引用，是为了让「表」与「实现」解耦：
    未来平台把自己的 runner 注册进来时，不需要 import 本模块的函数。
    """
    from admin.ban_recheck import run_ban_recheck
    from admin.growth_plan import run_growth_plan

    mapping = {
        "refresh_balances": run_refresh_balances,
        "refresh_credits": run_refresh_credits,
        "sync_models": run_sync_models,
        "daily_checkin": run_daily_checkin,
        "refresh_growth_tasks": run_refresh_growth_tasks,
        "run_growth_tasks": run_growth_tasks,
        "run_growth_plan": run_growth_plan,
        "keepalive_tokens": run_keepalive_tokens,
        "ban_recheck": run_ban_recheck,
        # jar 重登：对「续签已废、AT 还活着」的号，用已存的登录 cookie
        # 纯 HTTP 换一套新凭证。排在保活之后跑，先保活判死、再重登复活。
        "jar_relogin": run_jar_relogin,
        # 每日让每个号真的说一句话：只刷 token 不发对话的号，
        # 在上游眼里就是「机器在养号」，比不发请求更容易吃 11140。
        "daily_activity": _run_daily_activity,
    }
    for name, fn in mapping.items():
        if TASK_RUNNERS.get(name) is None:
            TASK_RUNNERS[name] = _adapt_runner(fn)


def _run_daily_activity(db, schedule=None):
    """调度层包装：把 `run_daily_activity(db)` 的签名对齐成 `(db, schedule)`。"""
    from admin.daily_activity import run_daily_activity

    return run_daily_activity(db)


_KEEPALIVE_DEAD_THRESHOLD = 3


#: 刷新/鉴权返回里代表「服务端会话已被删除」的标记 —— OAuth 标准语义，属**终态**。
#: 与文案式的 12153 抖动区分开：命中这些就没有重试价值，应立即禁用并提示重登。










def run_keepalive_tokens(db, schedule=None) -> dict:
    """委托主实现 `admin.jobs.scheduler.run_keepalive_tokens`。

    这里原先是主实现的一份旧副本，两份各自漂移导致修了一处另一处没修。
    本模块的 `run_keepalive_tokens` 没有任何调用点（`TASK_RUNNERS` 在
    `admin/jobs/scheduler.py` 装配时绑定的是主实现），统一收口到主实现。
    """
    from admin.jobs.scheduler import run_keepalive_tokens as _main_keepalive

    return _main_keepalive(db, schedule=schedule)


def run_growth_tasks() -> dict:
    """自动完成号池内所有账号可自动化的成长任务，并领取奖励。

    与后台「批量做任务」按钮走的是同一套逻辑（growth 路由的 run_accounts），
    因此串行执行、节流规则与「执行后自动领取」的行为完全一致。

    过滤规则（与手动执行一致）：
      - 只处理策略表里 actionable 的任务（其余为需客户端完成，跳过）
      - 已 claimed 的跳过，保证幂等，重复跑无副作用
      - 单次失败只记录、不重试，避免对注定失败的任务反复发请求
    """
    from admin.models import Account
    from admin.routers import growth as growth_router

    started = datetime.utcnow()
    db = SchedulerSessionLocal()
    try:
        # 1) 先刷新任务定义，保证本轮基于最新的任务列表与进度
        try:
            growth_router.growth_tasks(refresh=True, db=db)
        except Exception:
            pass  # 刷新失败不阻断执行（可能只是网络抖动，用旧缓存继续）

        # 只跑**本平台**的账号：成长任务是 WorkBuddy 专属的
        # （每日活跃 / 签到 / 猫猫旅行 / 盲盒），拿 Trae/Qoder/Loomy 的号
        # 去跑必然失败 —— 之前没过滤，结果里 6 个其它平台的号全在 failed。
        accounts = (db.query(Account)
                    .filter(Account.status == "active",
                            Account.platform == _platform_of(_current_schedule()))
                    .order_by(Account.id.asc()).all())
        accounts = growth_eligible(accounts)
        ids = [a.id for a in accounts]
        if not ids:
            return {"task": "run_growth_tasks", "ok": True, "accounts": 0,
                    "msg": "没有可用账号（企业版账号没有成长任务）"}

        run_res = growth_router.run_accounts(
            ids, None, db,
            # 整批预算：定时任务在**调度线程**里同步跑，跑多久占多久。
            # 没有这个上限时，xx 个账号最坏能占住调度线程一个多小时，
            # 期间整点刷新余额 / 签到 / token 保活全部停摆
            # （表现为「定时任务卡住了」）。超出预算的账号如实记录、留待下次。
            soft_budget=growth_router._SCHEDULE_SOFT_BUDGET)
    except Exception as e:
        return {"task": "run_growth_tasks", "ok": False, "error": str(e)}
    finally:
        db.close()

    # 汇总（run_accounts 内部已逐个账号执行 + 领取，无需再单独 claim 一遍）
    results = run_res.get("results") or []
    credit = sum((r.get("credit") or 0) for r in results)
    energy = sum((r.get("energy") or 0) for r in results)
    fired = sum(1 for a in results
                for t in (a.get("tasks") or []) if t.get("ok") and not t.get("skipped"))
    failed_acc = [a["account_id"] for a in results if not a.get("ok")]

    # 逐账号明细：失败原因同样要落到具体账号上，而不是只给一个数字
    labels = {a.id: _account_label(a) for a in accounts}
    detail = []
    for r in results:
        aid = r.get("account_id")
        label = labels.get(aid, f"账号#{aid}")
        credit_i = int(r.get("credit") or 0)
        n_done = sum(1 for t in (r.get("tasks") or [])
                     if t.get("ok") and not t.get("skipped"))
        if r.get("ok"):
            detail.append({"account_id": aid, "account": label,
                           "ok": True, "credit": credit_i,
                           "tasks_done": n_done,
                           "reason": f"完成 {n_done} 个任务、+{credit_i} 积分"
                           if n_done else "无待做任务"})
        else:
            failures = [t.get("last_error") or t.get("accept_message") or t.get("skipped")
                        for t in r.get("tasks", []) if not t.get("ok")]
            detail.append({"account_id": aid, "account": label,
                           "ok": False, "credit": credit_i, "tasks_done": n_done,
                           "reason": _short_error(r.get("msg") or r.get("error")
                                                  or next((f for f in failures if f), None)
                                                  or ("奖励领取失败" if r.get("claim_failed") else "未知原因"))})

    result = {
        "task": "run_growth_tasks",
        "ok": True,
        "accounts": len(ids),
        "tasks_done": fired,
        "credit": credit,
        "energy": energy,
        "failed_accounts": failed_acc[:10],
        "elapsed_s": round((datetime.utcnow() - started).total_seconds(), 1),
        "detail": detail,
    }
    result["summary"] = _growth_summary(result)
    return result


def _growth_summary(r: dict) -> str:
    """成长任务结果的一句话摘要。"""
    parts = []
    done = r.get("tasks_done") or 0
    if done:
        parts.append(f"完成 {done} 个任务")
    if r.get("credit"):
        parts.append(f"+{r['credit']} 积分")
    if r.get("energy"):
        parts.append(f"+{r['energy']} 能量")
    if not done:
        parts.append("本轮无待做任务")
    bad = [d for d in (r.get("detail") or []) if not d.get("ok")]
    if bad:
        who = "；".join(f"{d['account']}（{d['reason']}）" for d in bad[:3])
        more = f" 等 {len(bad)} 个" if len(bad) > 3 else ""
        parts.append(f"{len(bad)} 个账号失败：{who}{more}")
    return "，".join(parts)



def run_refresh_growth_tasks() -> dict:
    """刷新成长任务定义缓存。

    任务定义对所有账号一致，所以只需一个可用登录态即可（不遍历账号，
    避免无谓的上游请求）。失败时保留旧缓存，不影响面板使用。
    """
    from admin.routers import growth as growth_router

    try:
        db = SchedulerSessionLocal()
        try:
            data = growth_router.growth_tasks(refresh=True, db=db)
        finally:
            db.close()
    except Exception as e:
        return {"task": "refresh_growth_tasks", "ok": False, "error": str(e)}

    tasks = data.get("tasks") or []
    actionable = sum(1 for t in tasks if t.get("actionable"))
    if data.get("stale"):
        return {"task": "refresh_growth_tasks", "ok": False, "stale": True,
                "total": len(tasks), "actionable": actionable,
                "synced_at": data.get("synced_at"),
                "error": data.get("error") or "上游任务刷新失败",
                "summary": "刷新失败，当前保留旧任务列表"}
    return {
        "task": "refresh_growth_tasks",
        "ok": True,
        "total": len(tasks),
        "actionable": actionable,
        "synced_at": data.get("synced_at"),
        "source_account_id": data.get("source_account_id"),
        "summary": f"共 {len(tasks)} 个任务，其中 {actionable} 个可自动完成",
    }


def growth_eligible(accounts):
    """过滤掉**企业版账号**。

    企业版（`enterpriseId` 非空）在官方客户端里没有「签到 / 成长任务 /
    猫猫旅行」这些活动：它们属于个人版的运营玩法。用企业号去打这些接口
    只会拿到 1002/1003 之类的"无资格"，既浪费请求、又把结果页刷成一片红。

    判据与 `converter.ClientManager.is_enterprise()` 一致：读落库的
    `enterprise_id`，不额外发请求。

    同时过滤掉**非 WorkBuddy 账号**（修复批次 3 · D2）：签到 / 成长任务 /
    猫猫旅行都是 WorkBuddy 专属玩法，调用方漏了平台条件时这里兜底。
    """
    from admin.platform.workbuddy import scoping as wb_scope

    return [a for a in accounts
            if not (getattr(a, "enterprise_id", "") or "").strip() and wb_scope.is_workbuddy(a)]


def run_daily_checkin(db, schedule: "Schedule | None" = None) -> dict:
    """遍历活跃账号执行每日签到领取积分。

    风控要点：
      - 请求只使用账号凭据和该接口实际需要的字段；不合成桌面设备令牌。
      - 若任务配置了 stop_after（下次停止领取时间），到达后直接跳过，不再发领取请求，
        避免活动下线后继续请求触发上游风控。
      - 若某账号领取返回 EventEnded(1003)，自动把 stop_after 设为今天，后续不再尝试。

    结果里除了计数，还逐账号记录「领到多少分 / 没领成功的原因」：
    只给一个 `failed: 3` 等于没说 —— 用户真正想知道的是**哪个号**失败了、**为什么**。

    ## 并发（2026-11-06）

    这里是**纯网络等待**（每号 2 次上游 HTTP），串行时 100 个号要几分钟，
    期间调度线程一直占着，别的任务只能排队 —— 用户看到的就是「签到一跑，
    整个后台发卡」。现在按批取号 + 线程池并发，每个号独立 Session，
    墙钟时间按并发度成比例下降，内存只保留在当前批。

    并发度默认 `ADMIN_CHECKIN_CONCURRENCY`（缺省 6，比平台通用批处理更保守）：
    WorkBuddy 的签到接口对同 IP 高频请求敏感，太快反而整批 429/风控。
    """
    from admin.models import Account
    from admin.backend import AccountSession
    from admin.platform import shared as platform_shared

    now = datetime.utcnow()

    # 停止领取时间：到达则跳过
    if schedule is not None and schedule.stop_after is not None:
        if now > schedule.stop_after:
            return {"task": "daily_checkin", "ok": True,
                    "skipped": "已超过停止领取时间，不再请求",
                    "stop_after": schedule.stop_after.isoformat()}

    storage = _platform_of(schedule)
    # 分批取号：号池再大，内存里也只有一批对象。
    eligible: list[int] = []
    for ids in platform_shared.iter_account_batches(
            db, storage=storage, status="active", batch=200):
        rows = db.query(Account).filter(Account.id.in_(ids)).all()
        # 企业版没有签到活动，先剔掉再判断「有没有账号」
        eligible.extend(a.id for a in growth_eligible(rows))
    if not eligible:
        return {"task": "daily_checkin", "ok": True, "total": 0,
                "msg": "没有可用账号（企业版账号不参与签到）"}

    import os

    def _concurrency() -> int:
        try:
            value = int(os.getenv("ADMIN_CHECKIN_CONCURRENCY", "6") or 6)
        except (TypeError, ValueError):
            value = 6
        return max(1, min(16, value))

    ended_box = {"ended": False}

    def worker(session, a) -> dict:
        """单个账号的签到（跑在线程池里，`session` 是本任务私有的）。"""
        label = _account_label(a)
        try:
            with AccountSession(a.auth_json) as sess:
                st = sess.get_checkin_status()
                if st.get("today_checked_in"):
                    # token 也可能在这里被刷新过，写回
                    a.auth_json = sess.updated_json()
                    session.commit()
                    return {"account_id": a.id, "account": label,
                            "ok": True, "status": "already",
                            "credit": 0, "reason": "今日已领过"}
                res = sess.claim_daily_checkin()
                if res.get("ok"):
                    credit = int(res.get("credit") or 0)
                    from admin.growth_center import record_result
                    reward_record = record_result(
                        session, a.id, {"ok": True, "credit": credit},
                        source="schedule", action="每日打卡")
                    note = ""
                    try:
                        from admin.routers.accounts import _sync_credit_snapshot
                        balance = sess.fetch_balance()
                        a.balance_total = int(balance.get("total") or 0)
                        a.balance_remain = int(balance.get("remain") or 0)
                        from admin.credit_journal import attach_balance
                        attach_balance(session, [reward_record],
                                       a.balance_remain)
                        a.last_sync_at = datetime.utcnow()
                        _sync_credit_snapshot(a, sess.fetch_credit_details())
                    except Exception as error:
                        note = "奖励已领取，余额或到期快照刷新失败"
                        _logger.warning(
                            "签到后资源刷新失败 account_id=%s: %s",
                            a.id, type(error).__name__)
                    a.auth_json = sess.updated_json()
                    session.commit()
                    return {"account_id": a.id, "account": label, "ok": True,
                            "status": "claimed", "credit": credit,
                            "streak_days": int(res.get("streak_days") or 0),
                            "reason": ("+%d 积分" % credit) + (
                                "（%s）" % note if note else "")}
                if res.get("status") == "event_ended":
                    ended_box["ended"] = True
                    a.auth_json = sess.updated_json()
                    session.commit()
                    return {"account_id": a.id, "account": label,
                            "ok": False, "status": "event_ended",
                            "credit": 0, "reason": "活动已结束"}
                reason = res.get("status") or res.get("msg") or "未知原因"
                a.auth_json = sess.updated_json()
                session.commit()
                return {"account_id": a.id, "account": label,
                        "ok": False, "status": "failed", "credit": 0,
                        "reason": str(reason)}
        except Exception as e:  # noqa: BLE001 - 单号失败不影响其它号
            return {"account_id": a.id, "account": label, "ok": False,
                    "status": "error", "credit": 0,
                    "reason": _short_error(e)}

    rows = platform_shared.run_account_batch(
        eligible, worker, concurrency=_concurrency(), label="wb-checkin")

    claimed = skipped_already = failed = 0
    total_credit = 0
    errors: list[str] = []
    detail: list[dict] = []
    for row in rows:
        status = row.get("status")
        if status == "claimed":
            claimed += 1
            total_credit += int(row.get("credit") or 0)
        elif status == "already":
            skipped_already += 1
        else:
            failed += 1
            errors.append("%s:%s" % (row.get("account") or row.get("account_id"),
                                     row.get("reason") or ""))
        if len(detail) < 60:
            detail.append(row)

    ended = ended_box["ended"]
    # 发现活动已结束：自动把停止时间设为今天，防止后续继续请求
    if ended and schedule is not None:
        schedule.stop_after = now
        db.commit()

    result = {
        "task": "daily_checkin",
        "ok": True,
        "total": len(rows),
        "claimed": claimed,
        "skipped_already": skipped_already,
        "failed": failed,
        "credit": total_credit,
        "activity_ended": ended,
        "errors": errors[:10],
        "detail": detail,
        "detail_truncated": len(rows) > len(detail),
    }
    result["summary"] = _checkin_summary(result)
    return result


def _checkin_summary(r: dict) -> str:
    """把签到结果写成一句人话，后台直接显示这句。"""
    if r.get("skipped"):
        return f"已跳过：{r['skipped']}"
    if r.get("msg"):
        return r["msg"]
    parts = []
    claimed = r.get("claimed") or 0
    credit = r.get("credit") or 0
    if claimed:
        parts.append(f"今日新领 {claimed} 个账号，共 +{credit} 积分")
    already = r.get("skipped_already") or 0
    if already:
        parts.append(f"{already} 个今日已领过")
    failed = r.get("failed") or 0
    if failed:
        # 带上具体是哪个号、什么原因 —— 这才是用户要的信息
        bad = [d for d in (r.get("detail") or []) if not d.get("ok")]
        who = "；".join(f"{d['account']}（{d['reason']}）" for d in bad[:3])
        more = f" 等 {len(bad)} 个" if len(bad) > 3 else ""
        parts.append(f"{failed} 个未领成功：{who}{more}" if who
                     else f"{failed} 个未领成功")
    if r.get("activity_ended"):
        parts.append("活动已结束，已自动停止")
    return "，".join(parts) if parts else "无可领取账号"


"""小浣熊专用的单账号调用节流（避开上游 200109「异常调用行为」）。

## 为什么需要它

上游对 chat 接口有一个**按账号累计**的封禁阈值，而不是速率限制。实测：

* 同一账号在 85 分钟内被调用 **38 次**后，所有 chat 请求变成
  `HTTP 429 {"error":{"code":200109,"message":"检测到异常调用行为，
  当前账号已被临时限制使用 [200109]","type":"rate_limit_error"}}`；
* 而**同一时刻** `GET /model_catalog` 与 `GET /points/v1/balance` 仍然 200
  —— 凭证有效，只有对话侧被按账号封；
* 平均速率只有 0.45 次/分钟，**速率完全不高**。

也就是说：**累计次数**才是阈值，速率不是。号池只有一两个账号时，正常使用
十几分钟就能把账号推到阈值上。所以闸门必须开在**请求上游之前**：

1. `max_calls_per_hour()` —— 单账号每小时上游 chat 次数上限。达到上限时
   **不请求上游**，直接让调用方按 `Retry-After` 退避，把"撞封禁"变成
   "等一会儿"。默认 20，约为实测阈值（38）的一半，留出安全余量。
2. `min_interval_ms()` —— 同账号两次上游请求的最小间隔，避免突发连打。

## 为什么不做成全局配置

全局的 `ADMIN_UPSTREAM_START_INTERVAL_MS` 是**所有平台共用**的，调它会牵连
十来个平台。本模块只在 raccoon 平台内生效，其它平台零影响。

## 参数（全部可用 env 覆盖，0 = 关闭）

| env | 默认 | 含义 |
|---|---|---|
| `ADMIN_RACCOON_MAX_CALLS_PER_HOUR` | 20 | 单账号每小时最多上游 chat 次数 |
| `ADMIN_RACCOON_MIN_INTERVAL_MS` | 2000 | 同账号两次上游请求最小间隔 |
| `ADMIN_RACCOON_THROTTLE_MAX_WAIT_S` | 30 | 等间隔时最多阻塞多少秒 |

## 线程安全

上游调用跑在线程池里（`http_shared.run_blocking`），所以计数器用
`threading.Lock` 保护。本模块只做进程内计数，不做跨进程共享 ——
本服务是单进程（`admin.managed_worker`），不需要分布式限流。
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque


def _env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, "") or "").strip() or default)
    except (TypeError, ValueError):
        return default


def max_calls_per_hour() -> int:
    """单账号每小时上游 chat 次数上限（0 = 不限）。

    ## 为什么默认是 12 而不是 20

    实测阈值是「单账号累计 38 次对话」进入封禁。注意这个累计量**不会因为
    过了几个小时就自动清零**（上游没给衰减曲线），所以按小时配额算：

        20 次/小时 -> 约 2 小时就重新累积到 40，仍会撞线
        12 次/小时 -> 累积到 38 需要 3 小时以上，给上游观察窗口留出衰减时间

    另外 12 也低于 `BAN_COOL_SECONDS`（6h）内可能累积的量，配合冷却机制
    不会出现「刚解封就立刻再封」。

    代价是单账号部署的可用配额只有 12 次/小时。这是**有意的**：
    本平台的号是共享池，单账号本来就不该承载多人流量。
    要支撑更多并发，正确做法是导入更多独立账号（配额 ≈ 账号数 × 12），
    而不是把这里调大去撞上游阈值。
    """
    return max(0, _env_int("ADMIN_RACCOON_MAX_CALLS_PER_HOUR", 12))


def min_interval_ms() -> int:
    """同账号两次上游请求的最小间隔（毫秒，0 = 不限）。"""
    return max(0, _env_int("ADMIN_RACCOON_MIN_INTERVAL_MS", 2000))


def max_wait_seconds() -> float:
    """等待最小间隔时最多阻塞多少秒。"""
    return max(0.0, _env_int("ADMIN_RACCOON_THROTTLE_MAX_WAIT_S", 30))


class Throttled(Exception):
    """触发本地节流（**没有**请求上游）。

    `retry_after` 是给调用方的建议退避秒数。
    """

    def __init__(self, message: str, retry_after: int = 60):
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


_lock = threading.Lock()
#: account_id -> 最近一小时的上游调用时间戳
_calls: dict[int, deque] = {}
#: account_id -> 上一次上游请求的起始时刻
_last_start: dict[int, float] = {}


def _prune(stamps: deque, now: float) -> None:
    while stamps and now - stamps[0] > 3600.0:
        stamps.popleft()


def snapshot() -> dict:
    """当前节流状态（给排障用；不含任何凭证）。"""
    now = time.time()
    with _lock:
        calls = {}
        for account_id, stamps in _calls.items():
            _prune(stamps, now)
            calls[str(account_id)] = len(stamps)
    return {
        "calls_last_hour": calls,
        "max_calls_per_hour": max_calls_per_hour(),
        "min_interval_ms": min_interval_ms(),
    }


def reset(account_id: int | None = None) -> None:
    """清空节流计数（`None` 清全部）。解封后人工排障时用。"""
    with _lock:
        if account_id is None:
            _calls.clear()
            _last_start.clear()
        else:
            _calls.pop(int(account_id), None)
            _last_start.pop(int(account_id), None)


def acquire(account_id: int) -> None:
    """取一次上游调用许可。

    * 超过每小时上限 → 抛 `Throttled`（**不请求上游**）；
    * 距上次太近 → 阻塞等待（最多 `max_wait_seconds()`），等不到也抛。

    调用方在**真正发出请求时**再调用 `mark_started()`。
    拆成两步是为了让"排队等号"本身不被算成一次上游调用。
    """
    account = int(account_id or 0)
    limit = max_calls_per_hour()
    if limit <= 0:
        return

    now = time.time()
    with _lock:
        stamps = _calls.setdefault(account, deque())
        _prune(stamps, now)
        if len(stamps) >= limit:
            # 最早那次什么时候滑出窗口 —— 那就是最早能再调用的时刻。
            retry_after = int(max(1, 3600 - (now - stamps[0]) + 1))
            raise Throttled(
                "小浣熊账号 %d 已达本地调用上限（%d 次/小时），已拦截本次请求；"
                "请稍后重试，或在控制台为小浣熊导入更多账号以提高配额"
                % (account, limit),
                retry_after=retry_after)

    # 最小间隔：在锁外等，避免把其它账号也堵住。
    gap = min_interval_ms() / 1000.0
    if gap > 0:
        with _lock:
            last = _last_start.get(account)
        if last is not None:
            wait = gap - (time.time() - last)
            if wait > 0:
                if wait > max_wait_seconds():
                    raise Throttled(
                        "小浣熊账号 %d 正在节流等待（还需 %.1fs），已拦截本次请求"
                        % (account, wait),
                        retry_after=int(wait) + 1)
                time.sleep(wait)


def mark_started(account_id: int) -> None:
    """真正发起上游请求时调用：记账 + 更新时间戳。"""
    account = int(account_id or 0)
    now = time.time()
    with _lock:
        stamps = _calls.setdefault(account, deque())
        _prune(stamps, now)
        stamps.append(now)
        _last_start[account] = now

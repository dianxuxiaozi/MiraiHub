"""慢速模式：把选号收敛到**单个健康账号**（对齐 hub v2.9.6 的 `slow_mode`）。

## 为什么需要

号池的默认目标是「摊薄并发、谁快用谁」。但在下面这些场景里，摊薄恰恰是坏事：

* 单号机器 / 单号池 —— 本来就没有第二个号可摊；
* CN 侧的按批风控 —— 短时间内多个账号一起出流量，等于把「一批号同时活跃」
  这个形状放大给上游看；
* 排查问题时想复现「就这一个号」的真实序列。

慢速模式把选号收敛到**一个**账号，并（配合 `ADMIN_WB_SLOW_CONCURRENCY`）把这个
号的在途并发压到上限以内；单号繁忙时排队等待，而不是拉起第二个号。

## 切换语义（与 hub 同口径）

只有在当前账号**真的不可用**时才顺延到下一个：限流冷却 / 熔断 / 额度耗尽 /
登录态失效。这些条件已经由 `_select_account` 前面的健康过滤挡掉了，所以本模块
只需要在**过滤之后**把候选收敛成一个 —— 收敛得越晚，删掉的健康号越少。

## 配置

    ADMIN_WB_SLOW_MODE=1            打开慢速模式（默认关，行为不变）
    ADMIN_WB_SLOW_CONCURRENCY=2     单号并发上限（由 POOL.limit_for 执行）
    ADMIN_WB_SLOW_MATCH=<子串>      只对 domain 含该子串的号生效（如 cn）

## 收敛规则

1. 候选按 `id` 升序（确定性：同一批输入永远得到同一个号，便于复现）；
2. 有会话粘性绑定且该号在候选里 → 优先它（多轮对话不跳号）；
3. 否则取第一个。

**不做**「按剩余额度/到期时间」二次排序：那需要读额度快照，会把选号从纯内存
操作变成一次可能打上游的调用 —— 慢速模式的卖点就是稳，不值得。
"""
from __future__ import annotations

import os

#: 视为「打开」的取值。
_ON = ("1", "on", "true", "yes", "enable", "enabled")

_OFF = ("0", "off", "false", "no", "disable", "disabled")


def enabled() -> bool:
    """慢速模式是否打开。默认关 —— 打开它会改变选号行为。"""
    raw = (os.getenv("ADMIN_WB_SLOW_MODE") or "").strip().lower()
    return raw in _ON


def concurrency() -> int:
    """单号并发上限（0 = 不限）。真正的执行点在 `POOL.limit_for`。"""
    try:
        value = int((os.getenv("ADMIN_WB_SLOW_CONCURRENCY") or "").strip() or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, value)


def match_substring() -> str:
    """只对 domain 含该子串的账号生效；空串 = 全部。"""
    return (os.getenv("ADMIN_WB_SLOW_MATCH") or "").strip().lower()


def applies_to(account) -> bool:
    need = match_substring()
    if not need:
        return True
    return need in str(getattr(account, "domain", "") or "").lower()


def collapse(rows, *, sticky_uid: str = ""):
    """把候选收敛成单号。返回 list（空输入原样返回）。

    `sticky_uid` 是当前会话已绑定的号（可能为空）；它在候选里就优先保留，
    否则回落到 id 最小的那个。

    **关闭时原样返回** —— 让「忘了加开关判断」的调用方也不会改变既有行为。
    这一条是刻意的防御：慢速模式一旦被无意打开，代价是整个池子只剩一个号在跑，
    而那种故障在日志里几乎看不出来。
    """
    if not enabled():
        return rows
    if not rows:
        return rows
    ordered = sorted(rows, key=lambda a: int(getattr(a, "id", 0) or 0))
    if sticky_uid:
        for account in ordered:
            if str(getattr(account, "uid", "") or "") == str(sticky_uid):
                return [account]
    return ordered[:1]


def status() -> dict:
    """排障用摘要。"""
    return {
        "enabled": enabled(),
        "concurrency": concurrency(),
        "match": match_substring(),
    }


__all__ = ["enabled", "concurrency", "match_substring", "applies_to",
           "collapse", "status"]

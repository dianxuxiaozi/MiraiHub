"""`X-Device-Token`（Turing 风控令牌）的按号供给。

对齐参考实现 `niyouqianma/workbuddy2api-hub` 的做法（v2.9.0 → v2.9.3）：

  * 官方客户端在**每一条**出站请求上都带 `X-Device-Token`（`main/device-token.js`
    按 origin 注入）。缺了它，调用方在上游眼里就是「不经过风控 SDK 的陌生端」，
    这是 CN 侧被回 401 / 12153 的常见成因之一。
  * 但令牌由 Turing SDK 按**机器**签发 —— 服务端只拿得到同一枚。几十个号共用
    一枚，等于主动告诉上游「这些号都跑在同一台机器上」，与「一号一套设备身份」
    的隔离目标正好相反。所以本仓库原来把它默认关掉（`backend.py` 的老注释）。

解决这两条矛盾的办法是**按号供给**：每个 uid 一枚令牌，落在自己的文件里，
缺号就**严格不回退**（宁可不发这个头，也不把同一枚令牌串到别的号上）。这正是
hub 的 5 层优先级 + 按号目录口径。

## 取值优先级（自上而下，命中即止）

    1. `ADMIN_WB_DEVICE_TOKEN_DIR/<uid>.txt`   按号目录（推荐）
       └ 也接受无扩展名的 `<uid>`
       └ **本号缺文件 = 返回空串，不回退下一层**（隔离优先）
    2. `ADMIN_WB_DEVICE_TOKEN_FILE`            单文件（一台机器只跑一个号时用）
    3. 本机官方 SDK（`turing_token`）            仅在 `ADMIN_WB_DEVICE_TOKEN=1` 时
       └ 同一台机器一枚，只有「一号一机」才该开

## 校验（对齐 hub v2.9.1 的教训）

  * **单行可见 ASCII**（`0x21..0x7e`）：官方真实 v3 令牌是 1054~1250 字节的
    单行串，含换行 / 控制字符的一律判坏 —— 那是文件读错了，不是在传令牌。
  * 长度上限 **128 KiB**（hub v2.9.2 PR #270 放宽后的口径）。历史坑：早期
    1024 字节的上限把真实 v3 令牌整根判空（v2.9.1 修）。
  * 读出来去掉尾部空白；空文件按「没有」处理。

## 热读与缓存

每 uid 独立缓存 **5 秒**（`ADMIN_WB_DEVICE_TOKEN_TTL` 可调）。外部供给器（面板
推送 / 脚本）改写文件后最迟 5 秒生效，不必重启进程 —— 与 hub 的 5s 热读同口径。

本模块**绝不抛异常**：拿不到令牌只返回空串，调用方少发一个头即可。
"""
from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
import time
from pathlib import Path

_logger = logging.getLogger("admin.wb_device_token")

#: 单枚令牌的长度上限（hub v2.9.2 口径：128 KiB）。
MAX_TOKEN_BYTES = 128 * 1024
#: 历史上把真实 v3 令牌判空的那个上限 —— 只用于文档，不再参与判断。
LEGACY_MIN_BYTES = 1024
#: 默认缓存时长（秒）。
DEFAULT_TTL = 5.0

#: 单行可见 ASCII。
_VISIBLE = re.compile(r"^[\x21-\x7e]+$")

#: `{uid: (ts, token)}`
_CACHE: dict = {}
_LOCK = threading.Lock()

_OFF = ("0", "off", "false", "no", "disable", "disabled")


def _off(value: str | None, default: bool = False) -> bool:
    raw = (value if value is not None else "").strip().lower()
    if not raw:
        return default
    return raw in _OFF


def secret_passthrough() -> bool:
    """是否允许使用本机官方桌面端 SDK 产出的 `X-Device-Token`。

    原实现写成 `not _off(env, default=True)`：未设环境变量时 `_off(..., True)`
    返回 True，取反后恒为 False —— 看起来默认值是 True，实际默认是关的。

    口径：显式设 `ADMIN_WB_DEVICE_TOKEN=1` 开启（本机部署已写入 `.env`），
    未设置时保持关闭，避免多号服务器误共用同一枚机器令牌。
    """
    raw = (os.getenv("ADMIN_WB_DEVICE_TOKEN") or "").strip().lower()
    return bool(raw) and raw not in _OFF


def token_dir() -> Path | None:
    raw = (os.getenv("ADMIN_WB_DEVICE_TOKEN_DIR") or "").strip()
    return Path(raw) if raw else None


def token_file() -> Path | None:
    raw = (os.getenv("ADMIN_WB_DEVICE_TOKEN_FILE") or "").strip()
    return Path(raw) if raw else None


def ttl_seconds() -> float:
    try:
        value = float((os.getenv("ADMIN_WB_DEVICE_TOKEN_TTL") or "").strip() or DEFAULT_TTL)
    except (TypeError, ValueError):
        return DEFAULT_TTL
    return max(1.0, min(3600.0, value))


def configured() -> bool:
    """是否配置了**文件类**供给源（不含本机 SDK）。

    用来决定「要不要为了取令牌而去碰源」：都没配就一条路径都不走。
    """
    return token_dir() is not None or token_file() is not None


def enabled() -> bool:
    """整体是否启用本头（文件类供给源 或 本机 SDK 直通）。"""
    return configured() or secret_passthrough()


def sanitize(raw: str) -> str:
    """把读到的内容校验成可用令牌；不合规返回空串。"""
    text = str(raw or "").strip()
    if not text:
        return ""
    if len(text.encode("utf-8", "ignore")) > MAX_TOKEN_BYTES:
        _logger.warning("wb_device_token: 令牌超过 %d 字节上限，丢弃", MAX_TOKEN_BYTES)
        return ""
    if not _VISIBLE.match(text):
        # 含空白 / 换行 / 非 ASCII：文件读错了或写坏了，不能拿去发上游。
        _logger.warning("wb_device_token: 令牌含非可见 ASCII 字符，丢弃（len=%d）", len(text))
        return ""
    return text


def _read_file(path: Path) -> str:
    try:
        if not path.is_file():
            return ""
        return sanitize(path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""


def _from_dir(uid: str) -> tuple[bool, str]:
    """按号目录取值。返回 `(本层是否命中, 令牌)`。

    目录**存在**就视为命中本层：本号缺文件时返回 `(True, "")` —— 严格不回退，
    避免把别的号的令牌串过来（hub 的同款约束）。
    """
    root = token_dir()
    if root is None:
        return False, ""
    if not root.is_dir():
        return False, ""
    for name in (f"{uid}.txt", uid):
        token = _read_file(root / name)
        if token:
            return True, token
    return True, ""


def _from_single_file() -> str:
    path = token_file()
    return _read_file(path) if path is not None else ""


def _from_sdk() -> str:
    if not secret_passthrough():
        return ""
    try:
        from admin.platform.workbuddy.core import turing_token

        return sanitize(turing_token.get_device_token() or "")
    except Exception:                                          # noqa: BLE001
        return ""


def resolve(uid: str) -> tuple[str, str]:
    """按优先级取 `(token, source)`。取不到返回 `("", "")`。"""
    if not enabled():
        return "", ""
    uid = str(uid or "").strip()
    if uid:
        hit, token = _from_dir(uid)
        if hit:
            return token, ("dir" if token else "dir-miss")
    token = _from_single_file()
    if token:
        return token, "file"
    token = _from_sdk()
    if token:
        return token, "sdk"
    return "", ""


def token_for(uid: str) -> str:
    """带缓存的取值入口。**绝不抛异常**。"""
    key = str(uid or "") or "-"
    now = time.monotonic()
    with _LOCK:
        cached = _CACHE.get(key)
        if cached and now - cached[0] < ttl_seconds():
            return cached[1]
    try:
        token, source = resolve(uid)
    except Exception:                                          # noqa: BLE001
        _logger.debug("wb_device_token: 取值失败 uid=%s", key[:8], exc_info=True)
        token, source = "", ""
    with _LOCK:
        _CACHE[key] = (now, token)
    if token and source == "sdk":
        _logger.debug("wb_device_token: uid=%s 使用本机 SDK 令牌", key[:8])
    return token


def store(uid: str, token: str) -> Path | None:
    """把令牌写进按号目录（原子替换）。返回写入路径；未配置目录返回 None。

    给「面板推送 / 外部供给脚本」用。写之前先过 `sanitize()`：坏令牌不落盘，
    免得下一拍把它当真的发出去。
    """
    root = token_dir()
    if root is None:
        return None
    clean = sanitize(token)
    if not clean:
        raise ValueError("令牌为空或含非可见 ASCII 字符")
    uid = str(uid or "").strip()
    if not uid:
        raise ValueError("缺少 uid")
    root.mkdir(parents=True, exist_ok=True)
    target = root / f"{uid}.txt"
    fd, tmp = tempfile.mkstemp(dir=str(root), prefix=".dt-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(clean)
        os.replace(tmp, target)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _CACHE.pop(uid, None)
    return target


def invalidate(uid: str | None = None) -> None:
    with _LOCK:
        if uid is None:
            _CACHE.clear()
        else:
            _CACHE.pop(str(uid), None)


def status() -> dict:
    """排障用：暴露配置与命中情况，**绝不回显令牌原文**。"""
    return {
        "enabled": enabled(),
        "configured": configured(),
        "dir": str(token_dir() or ""),
        "file": str(token_file() or ""),
        "sdk_fallback": secret_passthrough(),
        "ttl_seconds": ttl_seconds(),
        "max_token_bytes": MAX_TOKEN_BYTES,
        "cached_entries": len(_CACHE),
    }


__all__ = ["MAX_TOKEN_BYTES", "sanitize", "enabled", "configured", "resolve",
           "token_for", "store", "invalidate", "status", "token_dir", "token_file",
           "secret_passthrough", "ttl_seconds"]

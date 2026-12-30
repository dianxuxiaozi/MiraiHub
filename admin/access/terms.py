"""使用条款的接受记录 —— 「首次使用必须勾选」的落地点。

## 为什么这件事必须在后端做

免责声明写在 README 里，只能证明「作者写过」；证明不了「使用者读过」。
两者之间的差距，就是争议时最容易断掉的那一环。这里的记录补上后一半：

    谁（设备指纹 / IP）、什么时候（UTC 时间戳）、同意了哪一版（TERMS_VERSION）。

## 版本号是这套机制的总开关

`TERMS_VERSION` 一改，所有历史记录自动失效 —— 使用者下次打开后台会被门页
拦住，必须重新勾选。所以**改条款措辞时必须同步升这个号**，否则老记录会继续
放行，等于新条款没生效。升版本只需要改下面这一个常量。

## 三道闸，从硬到软

1. `POST /api/login` 要求表单里带 `accept_terms=1`，否则 400 且**不发会话**
   （前端被改、勾选框被 JS 删掉也绕不过去）；
2. `admin_index` 已登录但未接受 → 下发门页 `terms.html`，不返回控制台；
3. 管理后台「设置」里展示接受记录，可回查。

## fail-open 的边界

读库异常时**放行**并记 warning。理由是：条款记录不该成为把管理员永久锁在
后台外的原因，而数据库不可用时后台本身也基本不可用。放行不等于没有痕迹 ——
`read_record` 的异常会走 logger.warning，日志里查得到。
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Optional

logger = logging.getLogger("admin.terms")

#: 条款版本。改措辞就升这里 —— 旧记录会立刻失效并要求重新勾选。
TERMS_VERSION = "1.0"

#: 展示名（登录页 / 门页 / README 用同一个名字，避免各处叫法不一致）。
TERMS_TITLE = "MiraiHub 使用条款与免责声明"

#: SystemSetting 里的键。单键 JSON，和 `schedule:global_proxy` 同一套做法。
SETTING_KEY = "terms:accepted"

#: 门页与登录页展示的精简条款（完整版在 README「免责声明与使用条款」）。
#: 只放「禁止什么」，因为这一屏的作用是让人知道红线，不是让他读完全文。
CLAUSES: tuple[str, ...] = (
    "仅供个人学习与技术交流，不提供、不参与、不鼓励任何形式的变现。",
    "禁止二开倒卖 / 销售：不得打包出售、付费社群分发或以「源码+部署」收费。",
    "禁止接码批量注册：不得接入接码平台、虚拟号段或自动化打码批量注册账号。",
    "禁止搭建收费中转站：不得对外提供收费 API 中转、代充、租售额度或二次分发 Key。",
    "禁止钓鱼与欺诈：不得搭建仿冒登录页、伪造注册入口骗取手机号、验证码或凭据。",
    "禁止窃取他人凭据与数据，禁止规避上游平台的风控与使用条款。",
    "使用者须自行遵守所在地法律法规；因使用本项目产生的一切后果由使用者自行承担。",
)

#: 提示语（登录页勾选框旁边那行字，前后端共用同一句）。
ACCEPT_LABEL = f"我已阅读并同意《{TERMS_TITLE}》全部条款"

_TRUTHY = {"1", "true", "on", "yes", "y", "t", "agree", "accepted"}


def is_truthy(value: Any) -> bool:
    """把表单 / JSON 里的各种「同意」写法归一。

    HTML 复选框提交上来是 `"on"`，fetch 里可能写成 `"1"` / `"true"`，
    unittest 里可能是 `True`。三种都要认，否则线上会出现「明明勾了却说没勾」。
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    return str(value or "").strip().lower() in _TRUTHY


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# 读写
# ---------------------------------------------------------------------------

def read_record(db) -> Optional[dict]:
    """读接受记录；没有就返回 None。任何异常都当「没有」。"""
    from admin.models import SystemSetting

    try:
        row = db.get(SystemSetting, SETTING_KEY)
        if row is None or not row.value:
            return None
        data = json.loads(row.value)
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - 记录读不出来不该把后台打挂
        logger.warning("读取使用条款接受记录失败", exc_info=True)
        return None


def is_accepted(db, version: str | None = None) -> bool:
    """当前版本是否已被接受。版本不一致 = 没接受（条款改了就要重新勾）。"""
    record = read_record(db)
    if not record:
        return False
    return str(record.get("version") or "") == (version or TERMS_VERSION)


def accept(db, *, ip: str = "", user_agent: str = "", via: str = "",
           version: str | None = None) -> dict:
    """写接受记录。重复调用会覆盖（保留首次登录那条的语义由 via 区分）。"""
    from admin.models import SystemSetting

    record = {
        "version": version or TERMS_VERSION,
        "title": TERMS_TITLE,
        "accepted_at": _utc_now_iso(),
        # 留痕三件：从哪来、用什么来的、走哪条路径同意的。
        "ip": (ip or "")[:64],
        "user_agent": (user_agent or "")[:400],
        "via": (via or "login")[:32],
    }
    payload = json.dumps(record, ensure_ascii=False)
    row = db.get(SystemSetting, SETTING_KEY)
    if row is None:
        db.add(SystemSetting(key=SETTING_KEY, value=payload))
    else:
        row.value = payload
    db.commit()
    logger.info("使用条款已接受 version=%s via=%s ip=%s",
                record["version"], record["via"], record["ip"] or "-")
    return record


def reset(db) -> bool:
    """清掉接受记录（条款回滚 / 换主体时用）。返回是否确实删了东西。"""
    from admin.models import SystemSetting

    row = db.get(SystemSetting, SETTING_KEY)
    if row is None:
        return False
    db.delete(row)
    db.commit()
    logger.warning("使用条款接受记录已被清除，下次访问需重新勾选")
    return True


# ---------------------------------------------------------------------------
# 便捷判定（自带短连接，给 server.py 的中间环节用）
# ---------------------------------------------------------------------------

def accepted_now(version: str | None = None) -> bool:
    """开一条短连接判断是否已接受。异常 → 放行（见模块顶部 fail-open 说明）。"""
    from admin.db import SessionLocal

    db = None
    try:
        db = SessionLocal()
        return is_accepted(db, version)
    except Exception:  # noqa: BLE001
        logger.warning("条款状态检查失败，按已接受放行（fail-open）", exc_info=True)
        return True
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:  # noqa: BLE001
                pass


def accept_now(*, ip: str = "", user_agent: str = "", via: str = "gate") -> dict:
    """开一条短连接写记录（登录接口用，那里没有现成的 db 依赖）。"""
    from admin.db import SessionLocal

    db = SessionLocal()
    try:
        return accept(db, ip=ip, user_agent=user_agent, via=via)
    finally:
        db.close()


def summary() -> dict:
    """给前端 / 门页的公共信息（不含接受状态，那个要查库）。"""
    return {
        "version": TERMS_VERSION,
        "title": TERMS_TITLE,
        "label": ACCEPT_LABEL,
        "clauses": list(CLAUSES),
    }

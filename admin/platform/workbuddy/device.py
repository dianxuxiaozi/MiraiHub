"""默认平台（WorkBuddy）的设备身份展示：`device_id` + `qimei36`。

一个号一台设备、一套值，绑在该号的凭证里（`core/device_id.py`）：
    `deviceId`（= `X-Device-Id` / `X-Channel-Device-Id`，小写 GUID）
    `qimei36` （= `X-Device-Id-List`）
    `deviceName`（= `X-Device-Name`）
    `umid`（本地统一指纹位，**不发送**）

来源优先级：凭证里的档案（真机导入 = `imported`，本系统生成 = `generated`）
> 老数据的平铺字段 > 空。**这里只读，绝不生成** —— 列表页翻一页不该给一个号
凭空造出设备来，分配发生在登录收尾与 `AccountSession` 构造时。
"""
from __future__ import annotations

import base64
import json
import logging
from datetime import datetime, timezone

from admin.device_identity import EMPTY, row

logger = logging.getLogger("admin.platform.workbuddy.device")

# 离线 IP 归属地查询（GeoLite2-City.mmdb），按 IP 缓存结果，绝不阻塞账号列表请求。
_GEO_DB_PATHS = (
    r"D:\BtSoft\panel\config\GeoLite2-City.mmdb",
    r"C:\ProgramData\clash-verge-service\GeoLite2-City.mmdb",
)
_geo_reader = None
_geo_cache: dict[str, str] = {}


def _lookup_ip_location(ip: str) -> str:
    """离线查 IP 归属地（如「浙江 台州」/「中国 香港」/「Japan Tokyo」），查不到返回空串。"""
    if not ip or len(_geo_cache) > 5000 and ip in _geo_cache:
        return _geo_cache.get(ip, "")
    if ip in _geo_cache:
        return _geo_cache[ip]
    label = ""
    global _geo_reader
    try:
        import maxminddb  # type: ignore
        if _geo_reader is None:
            import os
            for cand in _GEO_DB_PATHS:
                if os.path.exists(cand):
                    _geo_reader = maxminddb.open_database(cand)
                    break
        if _geo_reader is not None:
            info = _geo_reader.get(ip) or {}
            # GeoLite2 自定义精简字段：{'country': {'city', 'country', 'province', 'en_short_code'}}
            if "country" in info and "province" in (info.get("country") or {}):
                c = info["country"]
                country, prov, city = str(c.get("country") or ""), str(c.get("province") or ""), str(c.get("city") or "")
                code = str(c.get("en_short_code") or "")
                parts = ([prov] if prov and prov != country else []) + ([city] if city and city != prov else [])
                label = " ".join(parts) if parts else country
                if code and code != "CN" and label:
                    label = country + " " + label
            else:
                c = info.get("country") or {}
                sub = (info.get("subdivisions") or [{}])[0]
                city = (info.get("city") or {}).get("names") or {}
                names = c.get("names") or {}
                prov_n = (sub.get("names") or {})
                prov_s = prov_n.get("zh-CN") or prov_n.get("en") or ""
                city_s = city.get("zh-CN") or city.get("en") or ""
                cn_s = names.get("zh-CN") or names.get("en") or ""
                parts = [x for x in (prov_s, city_s) if x]
                if (c.get("iso_code") or "") != "CN":
                    parts.insert(0, cn_s)
                label = " ".join(dict.fromkeys(p for p in parts if p))
    except Exception:                                              # noqa: BLE001
        label = ""
    _geo_cache[ip] = label
    return label


def _jwt_claims(token: str) -> dict:
    """本地解析 JWT payload（不验签、不发请求），失败返回空 dict。"""
    if not isinstance(token, str) or token.count(".") != 2:
        return {}
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        obj = json.loads(base64.urlsafe_b64decode(part.encode("ascii")))
        return obj if isinstance(obj, dict) else {}
    except Exception:                                              # noqa: BLE001
        return {}


def _login_claims_of(acc) -> dict:
    """从凭证 AT JWT 里提取本次会话的登录 IP / 真实设备 / 登录方式 / 登录时间。"""
    raw = getattr(acc, "auth_json", "") or ""
    if not raw:
        return {}
    try:
        doc = json.loads(raw)
    except Exception:                                              # noqa: BLE001
        return {}
    auth = doc.get("auth") if isinstance(doc, dict) else None
    at = (auth or {}).get("accessToken") if isinstance(auth, dict) else ""
    claims = _jwt_claims(at or "")
    if not claims:
        return {}
    ctx = claims.get("ctx") if isinstance(claims.get("ctx"), dict) else {}
    login_ip = str(ctx.get("client_host") or claims.get("client_ip") or "").strip()
    ts = claims.get("auth_time") or claims.get("iat")
    auth_at = ""
    try:
        if ts:
            auth_at = datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:                                              # noqa: BLE001
        auth_at = ""
    return {
        "login_ip": login_ip,
        "login_ip_location": _lookup_ip_location(login_ip) if login_ip else "",
        "login_terminal": str(claims.get("terminal_type") or "").strip(),
        "login_method": str(claims.get("login_method") or "").strip(),
        "login_device_id": str(claims.get("device_id") or "").strip(),
        "login_auth_at": auth_at,
    }


def _profile_of(acc) -> dict:
    from admin.platform.workbuddy.core import device_id

    raw = getattr(acc, "auth_json", "") or ""
    if not raw:
        return {}
    try:
        return device_id.profile_of(json.loads(raw)) or {}
    except Exception:                                          # noqa: BLE001
        return {}


def describe_one(acc) -> dict:
    prof = _profile_of(acc)
    extra_login = _login_claims_of(acc)
    # 生效设备号以 **JWT 的 device_id** 为准：签发会话时上游就把这次登录绑在
    # 它上面，之后任何出站请求自报别的设备号都会被判「异地使用」并撤会话
    # （含 sessions/report / heartbeat，见 core/device_id.device_id_from_token）。
    # 档案里的值仍然保留在 profile_device_id 里 —— 那是「发起 auth/state 时
    # 用哪个身份」，登录前唯一可用的来源，排查时要能同时看到两个。
    jwt_device = str(extra_login.get("login_device_id") or "")
    profile_device = str(prof.get("deviceId") or "")
    effective = jwt_device or profile_device
    if effective:
        out = row(effective,
                  "jwt_session" if jwt_device
                  else str(prof.get("source") or "generated"))
        # 附加字段（前端按需渲染，缺了不影响列表）
        out.update({
            "device_name": str(prof.get("deviceName") or ""),
            "qimei36": str(prof.get("qimei36") or ""),
            "umid": str(prof.get("umid") or ""),
            "device_fingerprint": str(prof.get("fingerprint") or ""),
            "profile_device_id": profile_device,
        })
        out.update(extra_login)
        return out
    # 老数据：只有 qimei36 时至少把「这台设备」显示出来。
    try:
        from admin.platform.workbuddy.core import qimei

        legacy = qimei.from_credential(getattr(acc, "auth_json", "") or "")
    except Exception:                                          # noqa: BLE001
        legacy = ""
    device_val = legacy or extra_login.get("login_device_id") or ""
    base = row(device_val, "credential" if legacy else "jwt_device") if device_val else dict(EMPTY)
    base.update(extra_login)
    return base


def describe(accounts) -> dict:
    out: dict = {}
    for acc in accounts or []:
        if getattr(acc, "id", None) is None:
            continue
        out[acc.id] = describe_one(acc)
    return out


__all__ = ["describe", "describe_one", "EMPTY"]

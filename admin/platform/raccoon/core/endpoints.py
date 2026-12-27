"""小浣熊（Raccoon）端点表。

## 上游形态

小浣熊是**桌面客户端 + Web 网关**型服务，没有对外开放的 OAuth：

    LLM 网关   POST {llmBase}/chat/completions
    llmBase    https://xiaohuanxiong.com/api/web/llm/v2
    鉴权        Authorization: Bearer <JWT>   （HS256，iss=xiaohuanxiong.com/iam）
    目录        GET  {llmBase}/model_catalog
    积分        GET  {origin}/api/web/points/v1/balance
    权益        GET  {origin}/api/web/auth/v1/entitlement_info
    续期        POST {origin}/api/web/auth/v1/refresh   body {"refresh_token": ...}

## 实测记录（2026-11-03）

三条只读接口用真实凭证全部返回 `code: 0`：

    /model_catalog        → 9 个模型（raccoon-* / sn-*）
    /points/v1/balance    → available_points / daily_points / reward_points …
    /auth/v1/entitlement_info → office.pro_enable / active_plan …

## 为什么没有「本机扫描」

小浣熊客户端把登录态存在 Electron 的 LevelDB 里（不是明文 JSON），
且本机当前**并未安装**该客户端。凭证只能由用户从别处导入（本项目走
agent2api 导出的 `agent2api-account` JSON）。所以 `supports_local_scan=False`，
`scan()` 返回 `{"supported": False}` —— 明确说不支持，而不是假装能扫。

## 为什么「额度」口径要小心

`/points/v1/balance` 里：
    available_points        可用总额（含每日额度）
    daily_points            当日额度（**每日重置，会过期**）
    reward_points           奖励积分
    monthly_points          月度额度
所以 `balance_remain = available_points`，
`credits_expiring_soon = daily_points`（对齐 Loomy 的「当日额度」口径）。

## ⚠️ 积分接口对本批账号返回 403（实测 50/50）

    2026-11-03 全量核对：
      GET /api/web/llm/v2/model_catalog  -> 200 × 32、401 × 18
      GET /api/web/points/v1/balance     -> 403 × 50（全部）

「目录 200 而积分 403」证明 **token 有效**，积分接口有独立的访问门槛
（子账号权限 / 风控 / 灰度）。因此：
  * 凭证有效性**只由目录接口**判定；
  * 积分读不到时沿用上次快照，**不把可用的号标 disabled，也不写 0**。
把 403 当 auth 的后果是整批好号被永久禁用 —— 早期实现踩过。
"""
from __future__ import annotations

import os

PLATFORM = "raccoon"

#: 区域：小浣熊目前只有国内站
REGIONS = {
    "cn": {
        "label": "小浣熊",
        "origin": "https://xiaohuanxiong.com",
        "llm_base": "https://xiaohuanxiong.com/api/web/llm/v2",
    },
}

REALM_IDS = {"cn": "raccoon"}

# ---- 路径 ----
CHAT_PATH = "/chat/completions"
MODELS_PATH = "/model_catalog"
POINTS_BALANCE_PATH = "/api/web/points/v1/balance"
POINTS_BILLS_PATH = "/api/web/points/v1/bills"
ENTITLEMENT_PATH = "/api/web/auth/v1/entitlement_info"
AUTH_REFRESH_PATH = "/api/web/auth/v1/refresh"

#: 默认 UA。上游对 UA 异常会返回风控页而非 JSON（该注释来自早期实测）。
#:
#: ## 为什么要把它做成可配置（2026-11-03 实测结论）
#:
#: 用无效 token 对 `/api/web/llm/v2/model_catalog` 做对照实验，四种 UA：
#: 无 UA / Chrome / Electron 式 / curl 式 —— 得到的**业务响应一字不差**
#: （都是 401 + code=200003）。同一实验里「不存在的路径返回 404」、
#: 「无 token 返回 200001 而无效 token 返回 200003」，证明请求确实到达
#: 应用层、鉴权在按 token 真实判断。**结论：UA 不是该站的鉴权元素。**
#:
#: 那为什么仍要认真设置 UA：它影响**风控评分累积**。本平台的号是批量
#: 导入的（几十上百个），一旦因"明显的脚本特征"被整体标记，损失是整批号。
#: 所以发一个与官方 Web 端一致的浏览器 UA 是低成本的保险。
#:
#: 环境变量 `ADMIN_RACCOON_UA` 可覆盖：上游若改版、或需要复现风控行为时，
#: 不必改代码。
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")

# ---------------------------------------------------------------------------
# 出站画像：按端点分「web」与「desktop」两套
# ---------------------------------------------------------------------------
#
# ## 为什么要分两套（2026-12-27 逆官方客户端 1.3.7 实测）
#
# 小浣熊官方桌面客户端对上游是**两条链路、两种画像**：
#
#   1. **Web API**（目录 / 积分 / 权益 / 签到 / 续期）
#      由 Electron 渲染进程的 `fetch` 发出 —— 就是**真实浏览器画像**：
#      Chrome UA + `Accept-Language` + `sec-ch-ua` + `sec-fetch-*`
#      + `Origin` / `Referer`。
#
#   2. **chat/completions**
#      由随客户端分发的 **box-agent**（Python 进程）发出，走 **openai SDK**：
#      UA 是 `OpenAI/Python <版本>`，带一整套 `X-Stainless-*`，再叠加客户端
#      身份头 `X-Client-*` 与关联头 `X-Raccoon-*`。**没有** `Origin` /
#      `Referer` / `sec-ch-ua`。
#
# 本平台此前**所有**上游请求都只用一套头（Chrome UA + `Origin` + `Referer`），
# 于是 chat 请求成了「自称 Chrome、却一个浏览器头都没有、也没有任何客户端
# 身份头」的混合体 —— 既不像桌面客户端，也不像浏览器。这种自相矛盾的流量
# 会持续推高上游的风控评分。
#
# 现在按端点分流：`profile="web"` 给业务接口，`profile="desktop"` 给 chat。
#
# ## 所有画像参数都可 env 覆盖
#
# 客户端升级（版本号 / OS / channel 变化）时改 env 即可，不必改代码。

#: 客户端身份头（对齐 `box_agent.client_info.ClientInfo.headers_for_url`）
CLIENT_NAME = os.getenv("ADMIN_RACCOON_CLIENT_NAME", "raccoon-work")
CLIENT_PLATFORM = os.getenv("ADMIN_RACCOON_CLIENT_PLATFORM", "desktop-windows")
CLIENT_VERSION = os.getenv("ADMIN_RACCOON_CLIENT_VERSION", "1.3.7")
CLIENT_OS_VERSION = os.getenv("ADMIN_RACCOON_CLIENT_OS_VERSION", "10.0.26200")
CLIENT_CHANNEL = os.getenv("ADMIN_RACCOON_CLIENT_CHANNEL", "official")

#: openai SDK 的默认头（对齐 `openai._base_client.platform_headers`）
STAINLESS_VERSION = os.getenv("ADMIN_RACCOON_STAINLESS_VERSION", "2.8.0")
STAINLESS_OS = os.getenv("ADMIN_RACCOON_STAINLESS_OS", "Windows")
STAINLESS_ARCH = os.getenv("ADMIN_RACCOON_STAINLESS_ARCH", "x64")
STAINLESS_RUNTIME = os.getenv("ADMIN_RACCOON_STAINLESS_RUNTIME", "CPython")
STAINLESS_RUNTIME_VERSION = os.getenv(
    "ADMIN_RACCOON_STAINLESS_RUNTIME_VERSION", "3.12.12")
#: `x-stainless-read-timeout` —— 本次请求的读超时（秒）。
#: 默认取本平台 `client.TIMEOUT.read`（600s），如实声明而不谎报。
STAINLESS_READ_TIMEOUT = os.getenv("ADMIN_RACCOON_STAINLESS_READ_TIMEOUT", "600")

#: SDK 的 UA 形如 `OpenAI/Python <包版本>`（`BaseClient.user_agent`）
SDK_UA = "OpenAI/Python %s" % STAINLESS_VERSION

#: 浏览器画像的补充头（仅 Web API 使用；chat 链路**不带**）
ACCEPT_LANGUAGE = os.getenv("ADMIN_RACCOON_ACCEPT_LANGUAGE",
                            "zh-CN,zh;q=0.9,en;q=0.8")
SEC_CH_UA = os.getenv(
    "ADMIN_RACCOON_SEC_CH_UA",
    '"Chromium";v="141", "Google Chrome";v="141", "Not?A_Brand";v="24"')
SEC_CH_UA_PLATFORM = os.getenv("ADMIN_RACCOON_SEC_CH_UA_PLATFORM", '"Windows"')


def user_agent() -> str:
    """Web API 的 UA（`ADMIN_RACCOON_UA` 可覆盖）。"""
    value = (os.getenv("ADMIN_RACCOON_UA") or "").strip()
    return value or DEFAULT_UA


def sdk_user_agent() -> str:
    """chat 链路的 UA（官方客户端走 openai SDK，不是浏览器）。

    `ADMIN_RACCOON_SDK_UA` 可覆盖 —— 客户端升级 SDK 后不必改代码。
    """
    value = (os.getenv("ADMIN_RACCOON_SDK_UA") or "").strip()
    return value or SDK_UA


def origin_of(realm: str) -> str:
    """站点 origin（env 可覆盖：`ADMIN_RACCOON_ORIGIN`）。"""
    value = (os.getenv("ADMIN_RACCOON_ORIGIN") or "").strip()
    if value:
        return value.rstrip("/")
    conf = REGIONS.get(realm or "cn") or REGIONS["cn"]
    return str(conf["origin"]).rstrip("/")


def llm_base_of(realm: str) -> str:
    """LLM 网关 base（env 可覆盖：`ADMIN_RACCOON_LLM_BASE_URL`）。

    保留这个口子是为了联调：指向本地 mock 才能稳定复现
    「流式分帧」「429 重试」这类故障，真上游不会按你的节奏出错。
    """
    import os as _os

    value = (_os.getenv("ADMIN_RACCOON_LLM_BASE_URL") or "").strip()
    if value:
        return value.rstrip("/")
    conf = REGIONS.get(realm or "cn") or REGIONS["cn"]
    return str(conf["llm_base"]).rstrip("/")


def _jwt_subject(token: str) -> str:
    """从 JWT 里取 `sub`（账号 id）；解不出就退回 token 摘要。

    只解码不验签 —— 这里只要一个**稳定、每账号唯一**的种子来派生设备/会话
    标识，不参与任何鉴权判断。
    """
    import base64
    import hashlib
    import json as _json

    try:
        payload = str(token or "").split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = _json.loads(base64.urlsafe_b64decode(payload.encode("utf-8")))
        subject = str(data.get("sub") or "").strip()
        if subject:
            return subject
    except Exception:  # noqa: BLE001
        pass
    return "sha1:" + hashlib.sha1(str(token or "").encode("utf-8")).hexdigest()


def _stable_id(seed: str, namespace: str) -> str:
    """由种子派生一个**稳定**的 UUID 形态标识。

    ## 为什么必须稳定

    * 随机 ⇒ 每个请求都是一台"新设备"，风控眼里像脚本在批量开新会话；
    * 稳定 ⇒ 同一账号在云端始终呈现为**同一台设备**，跨进程重启也不变。
    """
    import uuid as _uuid

    return str(_uuid.uuid5(_uuid.NAMESPACE_URL,
                           "raccoon:%s:%s" % (namespace, seed)))


def _new_id() -> str:
    """新的 UUID（用于每请求都会变的 turn id / request id）。"""
    import uuid as _uuid

    return str(_uuid.uuid4())


def client_headers(token: str, realm: str = "cn") -> dict:
    """官方桌面客户端 chat 请求的身份头（2026-12-27 逆 1.3.7 实测）。

    来源：
      * `X-Client-*`   → `box_agent.client_info.ClientInfo.headers_for_url`
      * `X-Raccoon-*`  → `box_agent.llm.base.LLMClientBase._agent_headers`
      * `X-Stainless-*`→ openai SDK 的 `platform_headers`

    `X-Client-Device-Id` / `X-Raccoon-Session-Id` **默认按账号稳定派生**
    （每账号唯一、跨重启不变）；如需让云端呈现为某台真机，用 env 显式指定：

        ADMIN_RACCOON_CLIENT_DEVICE_ID=...
        ADMIN_RACCOON_SESSION_ID=...
    """
    seed = _jwt_subject(token)
    device_id = (os.getenv("ADMIN_RACCOON_CLIENT_DEVICE_ID") or "").strip()
    if not device_id:
        device_id = _stable_id(seed, "device")
    session_id = (os.getenv("ADMIN_RACCOON_SESSION_ID") or "").strip()
    if not session_id:
        session_id = _stable_id(seed, "session")

    headers = {
        "X-Client-Name": CLIENT_NAME,
        "X-Client-Platform": CLIENT_PLATFORM,
        "X-Client-Version": CLIENT_VERSION,
        "X-Client-OS-Version": CLIENT_OS_VERSION,
        "X-Client-Channel": CLIENT_CHANNEL,
        "X-Client-Device-Id": device_id,
        # 会话 id 在一次会话内不变；turn id 每一轮都换。
        "X-Raccoon-Session-Id": session_id,
        "X-Raccoon-Turn-Id": _new_id(),
        # openai SDK 的平台指纹
        "X-Stainless-Lang": "python",
        "X-Stainless-Package-Version": STAINLESS_VERSION,
        "X-Stainless-OS": STAINLESS_OS,
        "X-Stainless-Arch": STAINLESS_ARCH,
        "X-Stainless-Runtime": STAINLESS_RUNTIME,
        "X-Stainless-Runtime-Version": STAINLESS_RUNTIME_VERSION,
        "X-Stainless-Retry-Count": "0",
        "X-Stainless-Read-Timeout": STAINLESS_READ_TIMEOUT,
        "X-Stainless-Request-Id": _new_id(),
    }
    title = (os.getenv("ADMIN_RACCOON_CLIENT_TITLE") or "").strip()
    if title:
        headers["X-Raccoon-Title"] = title
    call_kind = (os.getenv("ADMIN_RACCOON_CALL_KIND") or "").strip()
    if call_kind:
        headers["X-Raccoon-Call-Kind"] = call_kind
    return headers


def auth_headers(token: str, realm: str = "cn", *,
                 profile: str = "web") -> dict:
    """出站请求头。

    ## profile

    * `"web"`（默认）—— Web API（目录 / 积分 / 权益 / 签到 / 续期）。
      浏览器画像，与官方客户端渲染进程发出的请求同构。

    * `"desktop"` —— `chat/completions`。官方桌面客户端画像：openai SDK 的
      UA + `X-Stainless-*` + `X-Client-*` + `X-Raccoon-*`。
      **刻意不带** `Origin` / `Referer` / `sec-ch-ua` —— 真实客户端就不带。

    ## Origin / Referer 跟随实际 origin

    早期这里把 `Origin` / `Referer` **硬编码**成 `https://xiaohuanxiong.com`，
    而 base URL 支持 `ADMIN_RACCOON_ORIGIN` 覆盖 —— 覆盖时只改了一半：
    请求发去了新地址，却仍宣称自己来自旧站点。浏览器对跨站请求的
    `Origin` 是强一致的，这种"头与目标不符"本身就是可疑特征。
    现在跟随 `origin_of(realm)`，覆盖时才是一致的一套。
    """
    origin = origin_of(realm)
    headers = {
        "Authorization": "Bearer " + str(token or ""),
        "Accept": "application/json",
    }
    if profile == "desktop":
        headers["User-Agent"] = sdk_user_agent()
        headers.update(client_headers(token, realm))
        return headers

    headers["User-Agent"] = user_agent()
    headers["Accept-Language"] = ACCEPT_LANGUAGE
    headers["Sec-Ch-Ua"] = SEC_CH_UA
    headers["Sec-Ch-Ua-Mobile"] = "?0"
    headers["Sec-Ch-Ua-Platform"] = SEC_CH_UA_PLATFORM
    headers["Sec-Fetch-Dest"] = "empty"
    headers["Sec-Fetch-Mode"] = "cors"
    headers["Sec-Fetch-Site"] = "same-origin"
    headers["Origin"] = origin
    headers["Referer"] = origin + "/"
    return headers

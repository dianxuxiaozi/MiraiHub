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
#: 浏览器画像的 UA（仅 `ADMIN_RACCOON_WEB_PROFILE=browser` 的回退形态用）。
#: 版本号对齐客户端的 Electron 45.8.2 → Chromium 154。
DEFAULT_UA = os.getenv(
    "ADMIN_RACCOON_WEB_UA",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36")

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
#:
#: ## 这三个值之前取错了字段（2026-12-28 逐字节核对 asar + box-agent 字节码后修正）
#:
#: 官方客户端 1.3.7 的 `buildBoxAgentClientInfo()`（asar L3447397）取值链：
#:
#:     name     = readOfficePackageName()          → package.json 的 **name**
#:                                             = "@raccoon/office-desktop"
#:     platform = normalizeDesktopPlatform(plat, arch)
#:                                             → `desktop-{os}-{arch}`
#:                                             = "desktop-windows-x64"
#:     version  = normalizeClientVersion(app.getVersion())
#:                                             → 强制加 "v" 前缀 = "v1.3.7"
#:
#: ⚠️ 之前用的 `raccoon-work` 是 package.json 的 **`clientName`** 字段，
#: 也是 Electron relay WSS 硬编码的 `X-App-Id` 值 —— **串了字段**：
#: box-agent 这条链路要的是 package.json 的 `name`。
#:
#: ⚠️ `x-client-version` 的 `v` 前缀**只属于 box-agent 这条链路**：
#: Electron relay 的 `X-Client-Version` 直接取 `app.getVersion()`，**不带** `v`。
#: 两条链路本就不同名不同格式，不要混用。
CLIENT_NAME = os.getenv("ADMIN_RACCOON_CLIENT_NAME", "@raccoon/office-desktop")
CLIENT_PLATFORM = os.getenv("ADMIN_RACCOON_CLIENT_PLATFORM", "desktop-windows-x64")
CLIENT_VERSION = os.getenv("ADMIN_RACCOON_CLIENT_VERSION", "v1.3.7")
CLIENT_OS_VERSION = os.getenv("ADMIN_RACCOON_CLIENT_OS_VERSION", "10.0.26200")
CLIENT_CHANNEL = os.getenv("ADMIN_RACCOON_CLIENT_CHANNEL", "official")

#: openai SDK 的默认头（对齐 `openai._base_client.platform_headers`）
STAINLESS_VERSION = os.getenv("ADMIN_RACCOON_STAINLESS_VERSION", "2.8.0")
STAINLESS_OS = os.getenv("ADMIN_RACCOON_STAINLESS_OS", "Windows")
#: `X-Stainless-Arch` —— openai SDK 用 `platform.machine()` 再归一化；
#: Windows 上 `platform.machine()` 是 "AMD64"，SDK 归一成 **"other:amd64"**
#: （2026-12-28 在客户端自己的运行时里跑 openai 2.8.0 实测得到）。
STAINLESS_ARCH = os.getenv("ADMIN_RACCOON_STAINLESS_ARCH", "other:amd64")
STAINLESS_RUNTIME = os.getenv("ADMIN_RACCOON_STAINLESS_RUNTIME", "CPython")
#: `X-Stainless-Runtime-Version` —— openai SDK 用 `platform.python_version()`，
#: 即**真实**的 Python 版本。客户端 box-agent-acp.exe 内嵌的是 **3.12.13**
#: （`python312.dll` FileVersion 实测），平台运行时也已升到 3.12.13 ⇒ 一致。
STAINLESS_RUNTIME_VERSION = os.getenv(
    "ADMIN_RACCOON_STAINLESS_RUNTIME_VERSION", "3.12.13")
#: `x-stainless-read-timeout` —— 本次请求的读超时（秒）。
#: 默认取本平台 `client.TIMEOUT.read`（600s），如实声明而不谎报。
STAINLESS_READ_TIMEOUT = os.getenv("ADMIN_RACCOON_STAINLESS_READ_TIMEOUT", "600")

#: SDK 的 UA 形如 `OpenAI/Python <包版本>`（`BaseClient.user_agent`）
SDK_UA = "OpenAI/Python %s" % STAINLESS_VERSION

#: `X-RACCOON-Title` 的缺省值。
#:
#: 官方客户端每次 chat 请求都带这个头（值是会话标题）。平台在网关路径上
#: 会传真实标题（`_chat_title(body)`），但直接调用 `auth_headers` 时可能
#: 没有标题 —— 那样这个头又会缺失，于是这里兜底，保证它**永远存在**。
#:
#: ⚠️ 缺省值改成 **`Box-Agent`**（2026-12-28）：客户端的兜底常量就是它
#: （`box_agent/llm/llm_wrapper.py` 的 `SessionBoundLLM.set_request_context`
#: —— `title.strip()` 为空时写 `_title = 'Box-Agent'`）。
#: 之前的 `"New Chat"` 是平台自己编的，客户端**从来没有**发过这个值。
DEFAULT_CHAT_TITLE = "Box-Agent"

#: Web API（目录 / 积分 / 权益 / 续期）的出站画像。
#:
#: ## 官方客户端实际是怎么发的（2026-12-28 实测）
#:
#: 客户端的这些接口由 **Electron 主进程**发出
#: （`src/main/.../localConversationWorkspace.js` → `MobileRelayModelBindingResolver`），
#: 构造时**没有注入** `fetchImpl`，于是用全局 `fetch` = **Node 内置 undici**，
#: 不是 Chromium。调用点只有**一个**自定义头：
#:
#:     headers: { Authorization: `Bearer ${accessToken}` }
#:
#: Node v22 实测 undici fetch 的原始头：
#:
#:     host, connection: keep-alive, Authorization, accept: */*,
#:     accept-language: *, sec-fetch-mode: cors, user-agent: node,
#:     accept-encoding: gzip, deflate
#:
#: 也就是**一个浏览器头都没有**：没有 Origin / Referer / sec-ch-ua* /
#: sec-fetch-dest / sec-fetch-site，UA 是 `node`，Accept 是 `*/*`。
#:
#: 平台此前用的是「Chrome 141 + Origin + Referer + 整组 sec-fetch-*」——
#: 那是**浏览器网页版**的形态，既不是桌面客户端的，也不是真实客户端会发的。
#: 按「还原原客户端」的原则，这里改成 undici 形态。
#:
#: ## 回退开关
#:
#: `ADMIN_RACCOON_WEB_PROFILE=browser` 可切回旧的浏览器画像（env 可配，
#: 出问题改 env 即可，不必改代码）。
WEB_PROFILE = (os.getenv("ADMIN_RACCOON_WEB_PROFILE") or "undici").strip().lower()

#: undici（Node fetch）画像的头
NODE_ACCEPT = "*/*"
NODE_ACCEPT_LANGUAGE = "*"
NODE_SEC_FETCH_MODE = "cors"
NODE_USER_AGENT = os.getenv("ADMIN_RACCOON_WEB_UA", "node")

#: 浏览器（网页版）画像的补充头 —— 仅 `WEB_PROFILE=browser` 时使用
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


def _uuid_shape(raw: bytes, version: int) -> str:
    """把 16 字节重排成指定 version 的 UUID 形态。

    ## 为什么连"版本位"都要对齐

    官方客户端的标识不是随便一种 UUID：

    * `x-client-device-id` ← Electron `randomUUID()` ⇒ **uuid v4** 形态
      （第三段首位是 `4`，第四段首位是 `8/9/a/b`）
    * `X-RACCOON-Session-ID` / `X-RACCOON-Turn-ID` ← box-agent 的 **ULID**
      （第三段首位是 `7`，如 `01a2b081-9f36-7010-9c4a-de5499a4ba4a`）

    本平台原来用 `uuid5`（第三段首位 `5`）与 `uuid4`（`4`）派生，两种形态
    官方客户端**一个都不会出现**。风控只要做一次格式校验就能看出这批流量
    不是任何真实客户端产生的 —— 头补齐了，id 形态却露馅。

    这里只重排 version / variant 位，**不改变稳定性**：同一账号派生出的值
    仍然恒定。
    """
    b = bytearray(raw[:16])
    b[6] = (b[6] & 0x0F) | ((int(version) & 0x0F) << 4)
    b[8] = (b[8] & 0x3F) | 0x80
    h = bytes(b).hex()
    return "-".join([h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]])


def _stable_id(seed: str, namespace: str, version: int = 5) -> str:
    """由种子派生一个**稳定**的 UUID 形态标识。

    ## 为什么必须稳定

    * 随机 ⇒ 每个请求都是一台"新设备"，风控眼里像脚本在批量开新会话；
    * 稳定 ⇒ 同一账号在云端始终呈现为**同一台设备**，跨进程重启也不变。
    """
    import uuid as _uuid

    raw = _uuid.uuid5(_uuid.NAMESPACE_URL,
                      "raccoon:%s:%s" % (namespace, seed)).bytes
    return _uuid_shape(raw, version)


def _new_id(version: int = 4) -> str:
    """新的 UUID（用于每请求都会变的 turn id / request id）。"""
    import uuid as _uuid

    return _uuid_shape(_uuid.uuid4().bytes, version)


def _header_value(text):
    """把头值转成 httpx 能发出的形式。

    ## 为什么非 ASCII 要转成 bytes

    httpx 的 `_normalize_header_value` 对 `str` 用 **ascii** 编码 ——
    中文标题会直接抛 `UnicodeEncodeError`；只有传 `bytes` 才原样发出。

    官方客户端 `box_agent.llm.base.LLMClientBase._agent_headers` 就是这么做的
    （常量里有 `'utf-8'`，names 里有 `isascii` / `encode`）：
    值是 ASCII 就原样给，不是 ASCII 就 `value.encode("utf-8")` 成 bytes。

    `X-RACCOON-Title` 的值是会话标题（用户消息摘要），**中文是常态**，
    不做这一步就必然报错。

    ## 为什么必须清掉 CR/LF（2026-12-28）

    RFC 7230 §3.2：field-value 不得含 CR / LF。httpx 在**发包前**校验头值，
    命中就抛 `LocalProtocolError: Illegal header value` —— 请求根本不会出网。

    之前的实现只做 `.strip()`（去首尾空白），**内部换行原样穿透**。
    标题一旦来自用户正文（多行正文、`<system-reminder>` 块），整条链路直接 502。

    ⇒ 在**出站边界**统一去掉 C0 控制字符（含 CR/LF）与 DEL。
    这是所有头值的最后一道闸，不只是 Title。
    """
    cleaned = "".join(
        ch for ch in str(text or "")
        if ord(ch) >= 0x20 and ord(ch) != 0x7F
    ).strip()
    if not cleaned:
        return cleaned
    if cleaned.isascii():
        return cleaned
    return cleaned.encode("utf-8")


def egress_proxy() -> str:
    """小浣熊出站要走的代理（家宽出口）。

    ## 为什么这里必须显式取

    `http_shared.client_kwargs(name, timeout=...)` **只有显式传 `proxy=` 时**
    才会把代理装进 transport；而且 httpx 的 `trust_env` 默认是 False，
    所以进程 env 里的 `HTTP_PROXY` / `HTTPS_PROXY` **默认根本不生效**。

    2026-12-28 实测（改动前）：`client_kwargs("raccoon")` 的出口是
    **8.134.221.243（阿里云 ECS 机房 IP）**，而不是家宽 `120.235.54.217`。
    也就是说小浣熊的对话流量一直是从**机房 IP** 打出去的 ——
    这是"批量脚本调用"最典型的信号，也是上一轮排查里被误判为
    "已经改成家宽出口"的地方。

    取值顺序：平台专用 → 通用家宽出口 → 环境代理。
    """
    names = ("MIRAIHUB_RACCOON_PROXY",
             "MIRAIHUB_HOME_EGRESS_PROXY",
             "HTTPS_PROXY",
             "HTTP_PROXY")
    for name in names:
        value = (os.getenv(name) or "").strip()
        if value:
            return value
    # 兜底读 env 文件：服务进程由 run-admin.sh 加载了 `/etc/miraihub/admin.env`，
    # 但**独立进程**（排障脚本 / 离线工具 / 测试）读不到那个 env ——
    # 于是 `egress_proxy()` 返回空，悄悄退回机房直连，且没有任何报错。
    # 这里补一次文件解析，让"走没走代理"在任何上下文里都判得准。
    for path in ("/etc/miraihub/admin.env", "/etc/miraihub/home-egress.env"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        found = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            found[key.strip()] = value.strip().strip('"').strip("'")
        for name in names:
            value = (found.get(name) or "").strip()
            if value:
                return value
    return ""


def client_headers(token: str, realm: str = "cn", *,
                    title: str = "", call_kind: str = "",
                    retry_count: int = 0) -> dict:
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
    session_id = (os.getenv("ADMIN_RACCOON_SESSION_ID") or "").strip()
    if not session_id:
        # ULID 形态（version 位 7）：官方客户端的 session id 就是 ULID。
        session_id = _stable_id(seed, "session", version=7)

    headers = {
        # ⚠️ 头名大小写与官方客户端**逐字一致**：
        #   `x-client-*`   小写    ← box_agent.client_info.ClientInfo
        #   `X-RACCOON-*`  全大写  ← box_agent.llm.base._agent_headers
        #   `X-Stainless-*` 大写   ← openai SDK 2.8.0 platform_headers
        # HTTP 头本身大小写不敏感，但上游若按**原始报文**做风控指纹，
        # 大小写就是指纹的一部分 —— 客户端发小写，平台发大写就是差异。
        "x-client-name": CLIENT_NAME,
        "x-client-platform": CLIENT_PLATFORM,
        "x-client-version": CLIENT_VERSION,
        "x-client-os-version": CLIENT_OS_VERSION,
        "x-client-channel": CLIENT_CHANNEL,
        # 会话 id 在一次会话内不变；turn id 每一轮都换。
        "X-RACCOON-Session-ID": session_id,
        "X-RACCOON-Turn-ID": _new_id(version=7),
        # openai SDK 的平台指纹
        # ── openai SDK 的 `platform_headers()`（**大写**）──
        "X-Stainless-Lang": "python",
        "X-Stainless-Package-Version": STAINLESS_VERSION,
        "X-Stainless-OS": STAINLESS_OS,
        "X-Stainless-Arch": STAINLESS_ARCH,
        "X-Stainless-Runtime": STAINLESS_RUNTIME,
        "X-Stainless-Runtime-Version": STAINLESS_RUNTIME_VERSION,
        # ── SDK 的 `_build_headers()`（**小写**！这两个是 SDK 自己拼的，
        #    与上面 platform_headers 的全大写风格不同 —— 平台之前写成大写
        #    就是一个"不是这个 SDK 发出来的"信号）──
        #    每次重试计数 +1；平台自己换号重试时也应当如实递增。
        "x-stainless-retry-count": str(max(0, int(retry_count or 0))),
        "x-stainless-read-timeout": STAINLESS_READ_TIMEOUT,
        # ── SDK 的 async 标记（同步 client → false）──
        "X-Stainless-Async": "false",
        # ⚠️ **不发** `X-Stainless-Request-Id`：openai **Python** SDK 2.8.0
        # 的请求头里没有它（那是 openai-node 才发的）。box-agent 的
        # `debug_logging` 里出现 `x-stainless-request-id` 是**响应头**
        # （上游返回的 request id），不是请求头。
    }

    # ── `x-client-device-id` ──
    #
    # ⚠️ 官方客户端的 chat 请求**根本不发**这个头（2026-12-28 字节码核对）：
    #   `buildBoxAgentClientInfo()`（asar L3447397）产出的 meta 里
    #   **没有 device_id** → `ClientInfo.from_meta` 读到空 →
    #   `_clean_header_value('')` 返回 `''` → `headers_for_url` 跳过该头。
    #
    #   客户端把设备身份放在**别的头**里（`X-Client-Device-ID`，走 relay
    #   那条链路），chat 这条链路没有。
    #
    # 所以：**默认不发**。env 显式给了才发（需要按设备聚合时用）。
    if device_id:
        headers["x-client-device-id"] = device_id

    # ── `X-RACCOON-Title` / `X-RACCOON-Call-Kind` ──
    #
    # 官方客户端 `_agent_headers` 的规则：**值 strip 后为空 → 整个头省略**；
    # 非 ASCII → 转 utf-8 bytes。平台此前无条件发这两个头，且给 call_kind
    # 编了个客户端从来没有的取值 `main_chat`。
    #
    # 客户端的真实取值域（`box_agent.acp` 字节码）：
    #   * `title_generate`    —— purpose 含 "title"
    #   * `context_summary`   —— purpose 含 "context_summary"
    #   * `utility`           —— 其它工具类请求
    #   * **主对话轮不传 call_kind** ⇒ 该头**不出现**
    #     （`BoxACPAgent._prompt_for_session` 的
    #      `set_request_context(session_id=…, turn_id=…, title=…)`
    #      —— 没有 call_kind 形参）
    #
    # ⇒ 主对话轮**不发** `X-RACCOON-Call-Kind`；要模拟工具类请求，
    #   用 `ADMIN_RACCOON_CALL_KIND=utility` 之类。
    resolved_title = ((os.getenv("ADMIN_RACCOON_CLIENT_TITLE") or "").strip()
                      or str(title or "").strip()
                      or DEFAULT_CHAT_TITLE)
    headers["X-RACCOON-Title"] = _header_value(resolved_title[:120])
    resolved_kind = ((os.getenv("ADMIN_RACCOON_CALL_KIND") or "").strip()
                     or str(call_kind or "").strip())
    if resolved_kind:
        headers["X-RACCOON-Call-Kind"] = _header_value(resolved_kind[:64])
    return headers


def profile_user_agent(profile: str = "web") -> str:
    """该画像**实际**使用的 User-Agent。

    出站净化要用它做「UA 是否被改写」的判据 —— 判据必须和实际产出同源，
    否则会出现「web 画像明明发 `node`，净化却按 Chrome 判」这种自相矛盾。
    """
    if profile == "desktop":
        return sdk_user_agent()
    if WEB_PROFILE == "browser":
        return user_agent()
    return NODE_USER_AGENT


def auth_headers(token: str, realm: str = "cn", *,
                 profile: str = "web", title: str = "",
                 call_kind: str = "", retry_count: int = 0) -> dict:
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
    }
    if profile == "desktop":
        headers["Accept"] = "application/json"
        headers["User-Agent"] = sdk_user_agent()
        headers.update(client_headers(token, realm, title=title,
                                      call_kind=call_kind,
                                      retry_count=retry_count))
        return headers

    if WEB_PROFILE == "browser":
        # 回退形态：浏览器网页版画像。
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

    # 默认：还原官方桌面客户端（Electron 主进程 → Node undici fetch）。
    # 头名用**小写**，与 undici 的 rawHeaders 一致（`Authorization` 保持大写 ——
    # 那是调用方自己写的）。
    headers["accept"] = NODE_ACCEPT
    headers["accept-language"] = NODE_ACCEPT_LANGUAGE
    headers["sec-fetch-mode"] = NODE_SEC_FETCH_MODE
    headers["user-agent"] = NODE_USER_AGENT
    return headers

"""小浣熊出站请求头画像 + 本地节流的回归测试（2026-12-27）。

## 锁的是什么

真机现场：某个账号在 85 分钟内被调用 38 次后，上游回

    HTTP 429 {"error":{"code":200109,
              "message":"检测到异常调用行为，当前账号已被临时限制使用 [200109]",
              "type":"rate_limit_error"}}

而**同一时刻** `GET /model_catalog` 仍返回 200（凭证有效）—— 只有对话侧
被按账号封。

对照官方桌面客户端（1.3.7）的源码后发现，它发出的 chat 请求带一整套
客户端身份头，而本平台此前一条都不带，且 UA 是浏览器 UA：

  * 官方客户端 chat 走随包分发的 box-agent（Python + openai SDK）：
    UA 是 `OpenAI/Python <版本>`，带 `X-Client-*` / `X-Raccoon-*` /
    `X-Stainless-*`，**不带** `Origin` / `Referer`；
  * 本平台只发 5 个头，UA 却是 Chrome，且带 `Origin` / `Referer` ——
    既不像桌面客户端，也不像浏览器。

下面每条断言都对应一个「改回去就静默复现」的点。
"""
import os
import sys
import unittest
from pathlib import Path

os.environ.setdefault(
    "ADMIN_DATABASE_URL",
    "sqlite:///" + str(Path(os.environ.get("TEMP", "/tmp"))
                       / "raccoon_headers_test.db"),
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from admin.platform.raccoon import gateway  # noqa: E402
from admin.platform.raccoon.core import client  # noqa: E402
from admin.platform.raccoon.core import endpoints  # noqa: E402
from admin.platform.raccoon.core import throttle  # noqa: E402

#: 官方桌面客户端 chat 请求必带的客户端身份头
#:
#: ⚠️ **大小写与官方客户端逐字一致**（2026-12-28 第 2 批）：
#:   `x-client-*`   小写    ← box_agent.client_info.ClientInfo
#:   `X-RACCOON-*`  全大写  ← box_agent.llm.base.LLMClientBase._agent_headers
#:   `X-Stainless-*` 大写   ← openai SDK 2.8.0 platform_headers
#:
#: ⚠️ `x-client-device-id` **不在此列**（2026-12-28 第 3 批修正）：
#:   客户端的 `buildBoxAgentClientInfo()`（asar L3447397）产出的 meta 里
#:   **没有 device_id** → `ClientInfo.from_meta` 读到空 →
#:   `_clean_header_value('')` 返回 `''` → `headers_for_url` **跳过该头**。
#:   也就是说官方客户端的 chat 请求**根本不发** `x-client-device-id`
#:   （设备身份走 relay 那条链路的 `X-Client-Device-ID`）。
DESKTOP_IDENTITY_HEADERS = (
    "x-client-name",
    "x-client-platform",
    "x-client-version",
    "x-client-os-version",
    "x-client-channel",
    "X-RACCOON-Session-ID",
    "X-RACCOON-Turn-ID",
)

#: openai SDK 的平台指纹（**大小写严格照抄**客户端实测清单）
#:
#: `platform_headers()` 是大写；`_build_headers()` 拼的两个是**小写**
#: （`x-stainless-retry-count` / `x-stainless-read-timeout`）；
#: 另外有 `X-Stainless-Async`。
#:
#: ⚠️ 客户端**不发** `X-Stainless-Request-Id`（那是 openai-node 的头）。
STAINLESS_HEADERS = (
    "X-Stainless-Lang",
    "X-Stainless-Package-Version",
    "X-Stainless-OS",
    "X-Stainless-Arch",
    "X-Stainless-Runtime",
    "X-Stainless-Runtime-Version",
    "x-stainless-retry-count",
    "x-stainless-read-timeout",
    "X-Stainless-Async",
)

#: 浏览器（网页版）画像才有的头 —— 官方桌面客户端**一个都不带**
BROWSER_ONLY_HEADERS = (
    "Accept-Language",
    "Sec-Ch-Ua",
    "Sec-Ch-Ua-Mobile",
    "Sec-Ch-Ua-Platform",
    "Sec-Fetch-Dest",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Site",
    "Origin",
    "Referer",
)

#: 官方客户端的 Web API 走 **Electron 主进程的 Node undici fetch**，
#: 实测（Node v22）原始头：`Authorization` + `accept: */*` +
#: `accept-language: *` + `sec-fetch-mode: cors` + `user-agent: node`
NODE_PROFILE_HEADERS = (
    "accept",
    "accept-language",
    "sec-fetch-mode",
    "user-agent",
)


def _make_jwt(subject: str = "pu-00000000-0000-0000-0000-000000000001",
              sid: str = "ses-test") -> str:
    """造一个结构合法的假 JWT（不验签，只为验证派生与读取逻辑）。"""
    import base64
    import json

    def seg(obj) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    header = seg({"alg": "HS256", "typ": "JWT"})
    payload = seg({"sid": sid, "ver": 0, "iss": "xiaohuanxiong.com/iam",
                   "sub": subject, "aud": ["xiaohuanxiong.com"],
                   "exp": 1800845669, "nbf": 1798253664, "iat": 1798253669})
    return "%s.%s.signature" % (header, payload)


TOKEN = _make_jwt()


class DesktopProfileTests(unittest.TestCase):
    """chat 链路（`profile="desktop"`）的画像。"""

    def setUp(self):
        self.headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")

    def test_identity_headers_present(self):
        for name in DESKTOP_IDENTITY_HEADERS:
            self.assertIn(name, self.headers, "缺客户端身份头 %s" % name)
            self.assertTrue(str(self.headers[name]).strip(),
                            "%s 不能为空" % name)

    def test_stainless_headers_present(self):
        for name in STAINLESS_HEADERS:
            self.assertIn(name, self.headers, "缺 SDK 指纹头 %s" % name)

    def test_user_agent_is_sdk_not_browser(self):
        """UA 必须是 openai SDK 的，不能是 Chrome。

        官方客户端 chat 走 box-agent（Python + openai SDK），UA 就是
        `OpenAI/Python <版本>`。发 Chrome UA 却不带任何浏览器头，是自曝脚本。
        """
        ua = self.headers["User-Agent"]
        self.assertTrue(ua.startswith("OpenAI/Python"),
                        "UA 应为 OpenAI/Python，实际 %r" % ua)
        self.assertNotIn("Mozilla", ua)
        self.assertNotIn("Chrome", ua)

    def test_no_browser_headers_on_desktop_profile(self):
        """桌面画像**不带**浏览器头 —— 真实客户端就不带。"""
        for name in BROWSER_ONLY_HEADERS:
            self.assertNotIn(name, self.headers,
                             "桌面画像不应带 %s" % name)

    def test_authorization_kept(self):
        self.assertEqual(self.headers["Authorization"], "Bearer " + TOKEN)

    def test_token_not_leaked_into_other_headers(self):
        """除 Authorization 外，任何头都不能带 token 片段。"""
        for name, value in self.headers.items():
            if name == "Authorization":
                continue
            self.assertNotIn(TOKEN, str(value), "%s 泄露了 token" % name)
            self.assertNotIn("eyJ", str(value), "%s 疑似携带 JWT" % name)


class WebProfileTests(unittest.TestCase):
    """Web API（`profile="web"`）= 官方客户端的 **Node undici fetch** 画像。

    官方客户端的这些接口由 Electron 主进程发出（`MobileRelayModelBindingResolver`
    用全局 `fetch`，没有注入 `fetchImpl`），调用点只有 `Authorization` 一个
    自定义头。Node v22 实测 undici 的原始头：

        Authorization, accept: */*, accept-language: *,
        sec-fetch-mode: cors, user-agent: node

    平台此前发的是「Chrome 141 + Origin + Referer + 整组 sec-fetch-*」——
    那是浏览器网页版的形态，真实客户端**一个浏览器头都不带**。
    """

    def setUp(self):
        self.headers = endpoints.auth_headers(TOKEN, "cn", profile="web")

    def test_node_profile_headers_present(self):
        for name in NODE_PROFILE_HEADERS:
            self.assertIn(name, self.headers, "undici 画像缺 %s" % name)

    def test_accept_is_wildcard(self):
        self.assertEqual(self.headers["accept"], "*/*")

    def test_user_agent_is_node(self):
        self.assertEqual(self.headers["user-agent"], "node")

    def test_no_browser_only_headers(self):
        """真实客户端一个浏览器头都不带 —— 带了就是自曝。"""
        for name in BROWSER_ONLY_HEADERS:
            self.assertNotIn(name, self.headers,
                             "官方客户端不带 %s" % name)

    def test_web_profile_has_no_client_identity_headers(self):
        """Web API 不带 `x-client-*` —— 与真实客户端一致。"""
        for name in DESKTOP_IDENTITY_HEADERS:
            self.assertNotIn(name, self.headers)

    def test_browser_profile_can_be_restored_by_env(self):
        """回退开关：`ADMIN_RACCOON_WEB_PROFILE=browser` 切回旧形态。"""
        old = os.environ.get("ADMIN_RACCOON_WEB_PROFILE")
        os.environ["ADMIN_RACCOON_WEB_PROFILE"] = "browser"
        try:
            import importlib
            reloaded = importlib.reload(endpoints)
            headers = reloaded.auth_headers(TOKEN, "cn", profile="web")
            self.assertIn("Chrome", headers["User-Agent"])
            self.assertEqual(headers["Origin"], reloaded.origin_of("cn"))
        finally:
            if old is None:
                os.environ.pop("ADMIN_RACCOON_WEB_PROFILE", None)
            else:
                os.environ["ADMIN_RACCOON_WEB_PROFILE"] = old
            import importlib
            importlib.reload(endpoints)


class IdentityStabilityTests(unittest.TestCase):
    """设备 / 会话标识必须稳定，且每账号不同。

    ⚠️ 2026-12-28 第 3 批：官方客户端的 chat 请求**不发**
    `x-client-device-id`，所以默认只有**会话标识**需要稳定；
    设备标识改为「env 显式指定才发」。
    """

    def test_device_and_session_are_stable(self):
        first = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        second = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(first["X-RACCOON-Session-ID"],
                         second["X-RACCOON-Session-ID"])

    def test_device_id_not_sent_by_default(self):
        """官方客户端 chat **不发** `x-client-device-id`。

        `buildBoxAgentClientInfo()` 不产出 device_id ⇒ 客户端清洗后为空 ⇒
        `headers_for_url` 省略该头。平台多发一个就是露馅。
        """
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotIn("x-client-device-id", headers)

    def test_turn_id_changes_per_request(self):
        first = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        second = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotEqual(first["X-RACCOON-Turn-ID"],
                            second["X-RACCOON-Turn-ID"])

    def test_different_accounts_get_different_session_ids(self):
        """会话标识按账号（JWT 的 `sub`）派生 —— 不同账号不能共用同一会话。"""
        mine = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        theirs = endpoints.auth_headers(
            _make_jwt(subject="pu-99999999-1111-2222-3333-444444444444"),
            "cn", profile="desktop")
        self.assertNotEqual(mine["X-RACCOON-Session-ID"],
                            theirs["X-RACCOON-Session-ID"])

    def test_same_subject_same_session(self):
        """同一账号（`sub` 相同）必须落到同一个会话标识。"""
        a = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        b = endpoints.auth_headers(
            _make_jwt(subject="pu-00000000-0000-0000-0000-000000000001",
                      sid="ses-another"),
            "cn", profile="desktop")
        self.assertEqual(a["X-RACCOON-Session-ID"], b["X-RACCOON-Session-ID"])

    def test_env_override_wins(self):
        os.environ["ADMIN_RACCOON_CLIENT_DEVICE_ID"] = "fixed-device-id"
        try:
            headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
            self.assertEqual(headers["x-client-device-id"], "fixed-device-id")
        finally:
            os.environ.pop("ADMIN_RACCOON_CLIENT_DEVICE_ID", None)

    def test_garbage_token_still_derives_stable_id(self):
        """解不出 JWT 时也不能崩，且仍然稳定。"""
        first = endpoints.auth_headers("not-a-jwt", "cn", profile="desktop")
        second = endpoints.auth_headers("not-a-jwt", "cn", profile="desktop")
        self.assertEqual(first["X-RACCOON-Session-ID"],
                         second["X-RACCOON-Session-ID"])


class GatewayCallSiteTests(unittest.TestCase):
    """网关的 chat 调用点必须显式传 `profile="desktop"`。

    ## 为什么用源码级断言

    这一条是整条链路的最后一环：网关 → `client.request_json/open_stream` →
    `endpoints.auth_headers(profile=...)`。前两环各有别的测试覆盖，唯独
    「网关有没有传对 profile」没有 —— 漏传时网关会**静默**退回浏览器画像，
    而这正是 200109 的诱因之一。这里直接锁源码，删掉就立刻红。
    """

    def _read(self, *parts) -> str:
        path = Path(__file__).resolve().parents[1].joinpath(*parts)
        return path.read_text(encoding="utf-8")

    def test_chat_call_site_uses_desktop_profile(self):
        src = self._read("admin", "platform", "raccoon", "gateway.py")
        self.assertIn('profile="desktop"', src,
                      '网关的 chat 调用点必须传 profile="desktop"')

    def test_open_stream_is_desktop_profile(self):
        src = self._read("admin", "platform", "raccoon", "core", "client.py")
        self.assertIn('profile="desktop"', src,
                      "client.open_stream 必须用 desktop 画像")


class StreamPathLoopSafetyTests(unittest.TestCase):
    """流式路径**不得**在事件循环上阻塞。

    ## 这个用例为什么存在（审查发现）

    第一版把 `throttle.acquire()` 直接调在 `_forward_stream()` 里。流式路径是
    `async def`，而 `acquire()` 在等最小间隔时用 `time.sleep()` —— 于是

        默认配置: max_calls_per_hour=20, min_interval_ms=2000, max_wait_s=30
        acquire() 阻塞事件循环 2.01 秒
        本该 0.20s 跑完的协程实际耗时 2.20 秒

    本网管是单进程（`admin.managed_worker`），一次同账号连续流式请求会把
    整个 loop 按住（最坏 30 秒）—— 期间其它平台、其它用户、健康检查全停。

    ## 怎么锁

    1. **源码级**：断言流式调用点是 `await asyncio.to_thread(throttle.acquire, ...)`，
       而不是裸调用。这一条最直接，删掉/改回去立刻红。
    2. **行为级**：真的起一个事件循环，用一个"占满 `min_interval`"的节流状态去
       调 `acquire()`，同时跑一个心跳协程，量它的计时漂移。裸调用会漂移 ≥
       间隔时长；`to_thread` 后漂移可以忽略。

    行为级用例不能只测 `acquire` 本身（它在两种情况下都阻塞），必须测
    **网关的调用方式**。所以这里直接模拟那两行：裸调用 vs `to_thread`。

    ⚠️ 注意分工：行为级用例是**自证式**的 —— 它自己构造两种调用方式，
    所以即使把网关改回裸调用它也不会红（它测的是"`to_thread` 确实能解决"，
    而不是"网关当前用了 `to_thread`"）。**真正的回归守卫是上面那条源码级
    断言**，已用「改回裸调用 -> 测试变红」反向验证过。
    """

    MIN_INTERVAL_MS = 400      # 观察窗口：够长到漂移可测，够短到跑得快
    HEARTBEAT_S = 0.01

    def _read_gateway(self) -> str:
        return (Path(__file__).resolve().parents[1] / "admin" / "platform" /
                "raccoon" / "gateway.py").read_text(encoding="utf-8")

    def test_stream_call_site_awaits_to_thread(self):
        """流式路径必须 `await asyncio.to_thread(throttle.acquire, ...)`。"""
        src = self._read_gateway()
        self.assertIn(
            "await asyncio.to_thread(throttle.acquire", src,
            "流式路径（async def）必须把 throttle.acquire 丢到线程池，"
            "否则 time.sleep 会阻塞事件循环")
        # 裸调用（前面不是 to_thread 的 `throttle.acquire(`）不应出现在流式函数里
        stream_fn = src[src.find("async def _forward_stream"):]
        self.assertNotIn(
            "\n                    throttle.acquire(",
            stream_fn,
            "流式函数里仍有裸 throttle.acquire() 调用")

    def test_non_stream_call_site_stays_sync(self):
        """非流式 `_attempt` 是同步函数、跑在线程池里，保持裸调用即可。

        取函数体要精确到 `_attempt` 自己的范围：简单地从 `def _attempt` 切到
        文件尾会把后面的 `async def _forward` 也圈进来（那里本来就有
        `await asyncio.to_thread`），断言会误报。
        """
        src = self._read_gateway()
        start = src.find("def _attempt")
        self.assertGreater(start, 0, "找不到 _attempt")
        # 到下一个顶层 def / async def 为止
        nxt = len(src)
        for marker in ("\ndef _bill(", "\nasync def _forward(", "\ndef _cool_"):
            idx = src.find(marker, start)
            if idx > 0:
                nxt = min(nxt, idx)
        body = src[start:nxt]
        self.assertIn("throttle.acquire(int(account.id or 0))", body)
        self.assertNotIn("await ", body, "_attempt 是同步函数，不能 await")
        self.assertNotIn("asyncio.to_thread", body,
                         "_attempt 跑在线程池里，不需要再套 to_thread")

    def test_await_in_thread_does_not_block_loop(self):
        """行为级：`to_thread` 版 acquire 不得让心跳漂移。

        用真实的 `throttle.acquire()` 造出"需要在最小间隔内等待"的状态，
        然后在事件循环里按两种方式调用，量心跳最大间隔。
        """
        import asyncio

        old_interval = os.environ.get("ADMIN_RACCOON_MIN_INTERVAL_MS")
        old_wait = os.environ.get("ADMIN_RACCOON_THROTTLE_MAX_WAIT_S")
        old_limit = os.environ.get("ADMIN_RACCOON_MAX_CALLS_PER_HOUR")
        os.environ["ADMIN_RACCOON_MIN_INTERVAL_MS"] = str(self.MIN_INTERVAL_MS)
        os.environ["ADMIN_RACCOON_THROTTLE_MAX_WAIT_S"] = "30"
        # ⚠️ 上限必须足够大：`acquire()` 在 `limit <= 0` 时直接 return，
        # 那样根本走不到间隔等待，用例会退化成"什么都没测"。
        os.environ["ADMIN_RACCOON_MAX_CALLS_PER_HOUR"] = "100"
        try:
            acc = 424242
            throttle.reset()

            async def measure(use_thread: bool):
                throttle.reset()
                # 先占掉一次，制造"下一次要等 min_interval"的状态
                throttle.mark_started(acc)

                gaps = []
                stop = False

                async def heartbeat():
                    last = asyncio.get_running_loop().time()
                    while not stop:
                        await asyncio.sleep(self.HEARTBEAT_S)
                        now = asyncio.get_running_loop().time()
                        gaps.append(now - last)
                        last = now

                task = asyncio.create_task(heartbeat())
                # ⚠️ 预热：`create_task` 只是排队，不 await 的话 heartbeat 一次
                # 都还没跑过，`gaps` 是空的 —— 裸调用阻塞期间没有基准时间点，
                # 反例就会测成"0 漂移"，用例静默失效。
                await asyncio.sleep(self.HEARTBEAT_S * 4)
                gaps.clear()

                t0 = asyncio.get_running_loop().time()
                if use_thread:
                    await asyncio.to_thread(throttle.acquire, acc)
                else:
                    throttle.acquire(acc)          # 故意裸调用（反例）
                elapsed = asyncio.get_running_loop().time() - t0
                # 收尾：把阻塞期间累积的那个大 gap 也记下来
                await asyncio.sleep(self.HEARTBEAT_S * 4)
                stop = True
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                return elapsed, (max(gaps) if gaps else 0.0)

            loop = asyncio.new_event_loop()
            try:
                el_block, gap_block = loop.run_until_complete(measure(False))
                el_thread, gap_thread = loop.run_until_complete(measure(True))
            finally:
                loop.close()

            interval = self.MIN_INTERVAL_MS / 1000.0
            # 两者都应该等够 interval（语义正确）
            self.assertGreaterEqual(el_block, interval * 0.8)
            self.assertGreaterEqual(el_thread, interval * 0.8)
            # 裸调用必然把心跳按住（这就是 bug 的表现）
            self.assertGreater(
                gap_block, interval * 0.3,
                "反例应呈现阻塞 —— 若此处不阻塞说明用例本身失效")
            # to_thread 版不得阻塞
            self.assertLess(
                gap_thread, interval * 0.3,
                "to_thread 版仍在阻塞事件循环：心跳漂移 %.3fs（间隔 %.3fs）"
                % (gap_thread, interval))
        finally:
            throttle.reset()
            for name, old in (("ADMIN_RACCOON_MIN_INTERVAL_MS", old_interval),
                              ("ADMIN_RACCOON_THROTTLE_MAX_WAIT_S", old_wait),
                              ("ADMIN_RACCOON_MAX_CALLS_PER_HOUR", old_limit)):
                if old is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = old


class ThrottleTests(unittest.TestCase):
    """本地节流：上游阈值是「单账号累计几十次」，不是速率。"""

    def setUp(self):
        throttle.reset()
        os.environ["ADMIN_RACCOON_MAX_CALLS_PER_HOUR"] = "3"
        os.environ["ADMIN_RACCOON_MIN_INTERVAL_MS"] = "0"

    def tearDown(self):
        os.environ.pop("ADMIN_RACCOON_MAX_CALLS_PER_HOUR", None)
        os.environ.pop("ADMIN_RACCOON_MIN_INTERVAL_MS", None)
        throttle.reset()

    def test_blocks_after_limit(self):
        for _ in range(3):
            throttle.acquire(9999)
            throttle.mark_started(9999)
        with self.assertRaises(throttle.Throttled) as ctx:
            throttle.acquire(9999)
        self.assertGreater(ctx.exception.retry_after, 0)

    def test_does_not_block_other_accounts(self):
        for _ in range(3):
            throttle.acquire(1)
            throttle.mark_started(1)
        throttle.acquire(2)  # 另一个号必须还能用

    def test_zero_limit_disables(self):
        os.environ["ADMIN_RACCOON_MAX_CALLS_PER_HOUR"] = "0"
        for _ in range(50):
            throttle.acquire(3)
            throttle.mark_started(3)

    def test_snapshot_reports_per_account_counts(self):
        throttle.acquire(7)
        throttle.mark_started(7)
        snap = throttle.snapshot()
        self.assertEqual(snap["calls_last_hour"].get("7"), 1)
        self.assertEqual(snap["max_calls_per_hour"], 3)

    def test_fail_returns_429_with_retry_after(self):
        exc = client.UpstreamError("本地节流", kind="rate", status=429)
        exc.retry_after = 42
        response = gateway._fail(exc)
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "42")


class EgressProxyTests(unittest.TestCase):
    """出站必须走**家宽代理**。

    ## 这条锁的是 2026-12-28 修掉的真问题

    `http_shared.client_kwargs(name, timeout=...)` **只有显式传 `proxy=` 时**
    才会把代理装进 transport；而 httpx 的 `trust_env` 默认是 False，所以进程
    env 里的 `HTTP_PROXY` / `HTTPS_PROXY` **默认完全不生效**。

    改动前实测：`client_kwargs("raccoon")` 的出口是 `8.134.221.243`
    （**阿里云 ECS 机房 IP**），不是家宽 `120.235.54.217`。
    小浣熊的对话流量一直是从机房 IP 打出去的 —— 这是"批量脚本调用"
    最典型的信号，也是上一轮排查误判为"已改成家宽出口"的地方。
    """

    def test_egress_proxy_prefers_platform_setting(self):
        os.environ["MIRAIHUB_RACCOON_PROXY"] = "http://127.0.0.1:18080"
        try:
            self.assertEqual(endpoints.egress_proxy(),
                             "http://127.0.0.1:18080")
        finally:
            os.environ.pop("MIRAIHUB_RACCOON_PROXY", None)

    def test_egress_proxy_falls_back_to_env_proxy(self):
        for name in ("MIRAIHUB_RACCOON_PROXY", "MIRAIHUB_HOME_EGRESS_PROXY"):
            os.environ.pop(name, None)
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:19099"
        try:
            self.assertEqual(endpoints.egress_proxy(), "http://127.0.0.1:19099")
        finally:
            os.environ.pop("HTTPS_PROXY", None)

    def test_both_client_call_sites_pass_proxy(self):
        """源码级：两处 `client_kwargs` 都必须传 `proxy=`。"""
        src = (Path(__file__).resolve().parents[1] / "admin" / "platform" /
               "raccoon" / "core" / "client.py").read_text(encoding="utf-8")
        self.assertIn("proxy=endpoints.egress_proxy()", src)
        self.assertEqual(src.count("proxy=endpoints.egress_proxy()"), 2,
                         "raccoon 有两处出站（request_json / open_stream），"
                         "两处都必须显式传 proxy=")


class IdentifierShapeTests(unittest.TestCase):
    """标识**形态**必须与官方客户端一致。

    官方客户端的 id 不是随便一种 UUID：

    * `X-RACCOON-Session-ID` / `X-RACCOON-Turn-ID` ← box-agent 的 **ULID**
      （version 位 7，如 `01a2b081-9f36-7010-9c4a-de5499a4ba4a`）
    * `x-client-device-id` ← 客户端 chat **不发**该头（见
      `IdentityStabilityTests`）；平台若 env 指定了才发，那时按
      uuid v4 形态（Electron `randomUUID()`）。

    平台原来派生的是 `uuid5`（第三段首位 `5`）与 `uuid4`（`4`）——
    头补齐了，id 形态却露馅。
    """

    UUID4 = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
    ULID = r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"

    def test_device_id_absent_by_default(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotIn("x-client-device-id", headers)

    def test_device_id_when_env_set_is_uuid4_shape(self):
        os.environ["ADMIN_RACCOON_CLIENT_DEVICE_ID"] = (
            "3f2b1c4d-5e6f-4a8b-9c0d-1e2f3a4b5c6d")
        try:
            headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
            self.assertRegex(headers["x-client-device-id"], self.UUID4)
        finally:
            os.environ.pop("ADMIN_RACCOON_CLIENT_DEVICE_ID", None)

    def test_session_and_turn_are_ulid_shape(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        for name in ("X-RACCOON-Session-ID", "X-RACCOON-Turn-ID"):
            self.assertRegex(headers[name], self.ULID)

    def test_shape_is_stable_across_calls(self):
        a = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        b = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(a["X-RACCOON-Session-ID"], b["X-RACCOON-Session-ID"])


class AgentCorrelationHeaderTests(unittest.TestCase):
    """`X-RACCOON-Title` 必发；`X-RACCOON-Call-Kind` **默认不发**。

    ## ⚠️ 2026-12-28 第 3 批修正：Call-Kind 的语义反了

    之前平台**无条件**发 `X-RACCOON-Call-Kind`，且给了一个客户端从来没有的
    取值 `main_chat`。逐字节核对 box-agent 之后的真相：

    * 客户端 `_agent_headers` 的规则是「**值 strip 后为空 → 整个头省略**」；
    * 客户端的取值域只有 `title_generate` / `context_summary` / `utility`；
    * **主对话轮根本不传 call_kind**
      （`BoxACPAgent._prompt_for_session` 的
      `set_request_context(session_id=…, turn_id=…, title=…)` 没有
      call_kind 形参）⇒ 该头**不出现**。

    ⇒ 平台主对话轮也应当**不发**这个头；工具/摘要类请求才按用途取值。
    """

    def test_title_present_by_default(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertTrue(headers.get("X-RACCOON-Title"))

    def test_call_kind_absent_by_default(self):
        """主对话轮**不发** `X-RACCOON-Call-Kind`。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotIn("X-RACCOON-Call-Kind", headers)

    def test_call_kind_emitted_when_given(self):
        """显式给出 call_kind 时才发（且必须是客户端的真实取值域）。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         call_kind="utility")
        self.assertEqual(headers["X-RACCOON-Call-Kind"], "utility")

    def test_call_kind_env_override(self):
        os.environ["ADMIN_RACCOON_CALL_KIND"] = "context_summary"
        try:
            headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
            self.assertEqual(headers["X-RACCOON-Call-Kind"], "context_summary")
        finally:
            os.environ.pop("ADMIN_RACCOON_CALL_KIND", None)

    def test_title_uses_given_value(self):
        """非 ASCII 的标题按官方客户端语义转成 **utf-8 bytes**。

        httpx 的 `_normalize_header_value` 对 `str` 用 ascii 编码 —— 中文会
        直接抛 `UnicodeEncodeError`；只有传 `bytes` 才原样发出。官方客户端
        `box_agent.llm.base.LLMClientBase._agent_headers` 就是这么做的
        （`isascii` 判断 → `encode("utf-8")`）。
        """
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         title="帮我看下这段代码")
        self.assertEqual(headers["X-RACCOON-Title"],
                         "帮我看下这段代码".encode("utf-8"))

    def test_ascii_title_stays_str(self):
        """ASCII 标题保持 str（与官方客户端一致：不 encode）。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         title="hello world")
        self.assertEqual(headers["X-RACCOON-Title"], "hello world")
        self.assertIsInstance(headers["X-RACCOON-Title"], str)

    def test_chat_title_is_constant_not_user_content(self):
        """标题**不再**取用户正文（2026-12-28 的 502 根因）。

        之前取「首条 user 消息前 64 字符」，ZCode 的首条消息带换行
        （`<system-reminder>\n# Environment\n...`）⇒ 换行进到 HTTP 头 ⇒
        httpx `LocalProtocolError: Illegal header value` ⇒ 请求不出网 ⇒ 502。
        """
        body = {"messages": [{"role": "system", "content": "sys"},
                              {"role": "user", "content": "第一句"},
                              {"role": "user", "content": "第二句"}]}
        self.assertEqual(gateway._chat_title(body), "Box-Agent")

    def test_chat_title_never_carries_newline(self):
        """任何正文（含多行 / <system-reminder> 块）都不得影响标题。"""
        body = {"messages": [{"role": "user",
                              "content": "<system-reminder>\n# Environment\n你好\n</system-reminder>"}]}
        title = gateway._chat_title(body)
        self.assertNotIn("\n", title)
        self.assertNotIn("\r", title)

    def test_chat_title_default(self):
        """缺省标题 = **`Box-Agent`**（客户端的兜底常量）。

        客户端 `SessionBoundLLM.set_request_context` 在 `title.strip()`
        为空时写 `_title = 'Box-Agent'`。之前的 `"New Chat"` 是平台自己
        编的，客户端从来没有发过这个值。
        """
        self.assertEqual(gateway._chat_title({"messages": []}), "Box-Agent")


class RetryCountHeaderTests(unittest.TestCase):
    """换号重试时 `X-Stainless-Retry-Count` 必须如实递增。

    openai SDK 每次内部重试都会把这个计数 +1；平台自己换号重试时
    也应当如实反映，否则这个头就是个恒定值 —— 又一个"不是真客户端"的信号。
    """

    def test_retry_count_reflected(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         retry_count=2)
        self.assertEqual(headers["x-stainless-retry-count"], "2")

    def test_gateway_passes_retry_count(self):
        src = (Path(__file__).resolve().parents[1] / "admin" / "platform" /
               "raccoon" / "gateway.py").read_text(encoding="utf-8")
        self.assertIn("retry_count=tried", src)


class UpstreamSanitizeTests(unittest.TestCase):
    """出站边界净化：下游客户端的头一律不得带到上游。

    MiraiHub 是多客户端网关 —— ZCode / Claude Code / Cursor / 各类 agent 用
    **自己的** UA（`claude-cli/…`、`python-httpx/0.29.0`、`cursor/…`）来请求
    `/v1`，而请求最终打到小浣熊上游。上游看到什么，决定它会不会判成
    「异常调用行为」—— 所以下游的头**一个都不许出站**。
    """

    def test_drops_foreign_headers(self):
        headers = client.sanitize_upstream_headers({
            "Authorization": "Bearer x",
            "User-Agent": "OpenAI/Python 2.8.0",
            "X-Request-Id": "downstream-req-123",
            "X-Client-Id": "claude-code",
            "Cookie": "a=b",
            "User-Agent": "OpenAI/Python 2.8.0",
        })
        self.assertNotIn("X-Request-Id", headers)
        self.assertNotIn("X-Client-Id", headers)
        self.assertNotIn("Cookie", headers)
        self.assertEqual(headers["Authorization"], "Bearer x")

    def test_rewrites_user_agent_to_our_profile(self):
        headers = client.sanitize_upstream_headers(
            {"User-Agent": "claude-cli/2.1.7 (external, cli)"},
            profile="desktop")
        self.assertEqual(headers["User-Agent"], "OpenAI/Python 2.8.0")
        self.assertEqual(len([k for k in headers
                              if k.lower() == "user-agent"]), 1)

    def test_web_profile_ua_is_node(self):
        headers = client.sanitize_upstream_headers(
            {"user-agent": "python-httpx/0.29.0"}, profile="web")
        self.assertEqual(headers.get("User-Agent")
                         or headers.get("user-agent"), "node")

    def test_real_headers_pass_through(self):
        """平台自己构造的头必须**一个不少**地通过净化。"""
        src = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                     title="标题")
        out = client.sanitize_upstream_headers(dict(src), profile="desktop")
        for name in src:
            self.assertIn(name, out)


class HeaderCaseFidelityTests(unittest.TestCase):
    """头名大小写必须与官方客户端逐字一致。

    HTTP 头本身大小写不敏感，但上游若按**原始报文**做风控指纹，
    大小写就是指纹的一部分。
    """

    def test_client_headers_lowercase(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        for name in ("x-client-name", "x-client-platform", "x-client-version",
                     "x-client-os-version", "x-client-channel"):
            self.assertIn(name, headers)
            self.assertNotIn(name.upper(), headers)

    def test_raccoon_headers_uppercase(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        for name in ("X-RACCOON-Session-ID", "X-RACCOON-Turn-ID",
                     "X-RACCOON-Title"):
            self.assertIn(name, headers)

    def test_stainless_headers_keep_sdk_case(self):
        """头名大小写必须与 openai SDK 2.8.0 完全一致。

        2026-12-28 在客户端自己的运行时里跑 openai 2.8.0 拦截真实请求得到：
        `platform_headers()` 全大写、`_build_headers()` 的两个是**小写**。
        """
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        for name in ("X-Stainless-Lang", "X-Stainless-Package-Version",
                     "X-Stainless-OS", "X-Stainless-Arch",
                     "X-Stainless-Runtime", "X-Stainless-Runtime-Version",
                     "x-stainless-retry-count", "x-stainless-read-timeout",
                     "X-Stainless-Async"):
            self.assertIn(name, headers)

    def test_no_request_id_header(self):
        """openai **Python** SDK 不发 `X-Stainless-Request-Id`。

        那是 openai-node 的头；客户端（Python）从不发 —— 多发一个
        客户端没有的头，就是"不是这个客户端发出来的"信号。
        """
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotIn("X-Stainless-Request-Id", headers)
        self.assertNotIn("x-stainless-request-id", headers)

    def test_stainless_arch_is_other_amd64(self):
        """Windows 上 `platform.machine()` = "AMD64"，SDK 归一成 other:amd64。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(headers["X-Stainless-Arch"], "other:amd64")

    def test_runtime_version_matches_client(self):
        """客户端 box-agent-acp.exe 内嵌 Python 3.12.13（python312.dll 实测）。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(headers["X-Stainless-Runtime-Version"], "3.12.13")


class ClientIdentityValueTests(unittest.TestCase):
    """客户端身份头的**取值**必须与官方客户端一致（2026-12-28 第 3 批）。

    ## 这三个值之前取错了字段

    官方客户端 1.3.7 的 `buildBoxAgentClientInfo()`（asar L3447397）取值链：

        name     = package.json 的 **name**        = "@raccoon/office-desktop"
        platform = `desktop-{os}-{arch}`           = "desktop-windows-x64"
        version  = normalizeClientVersion(1.3.7)   = "v1.3.7"（强制加 v）

    平台之前用的是 `raccoon-work`（那是 package.json 的 **`clientName`**，
    也是 relay WSS 硬编码的 `X-App-Id` —— **串了字段**）、`desktop-windows`
    （少了 arch 段）、`1.3.7`（少了 `v` 前缀）。

    ⚠️ `v` 前缀**只属于 box-agent 这条链路**：Electron relay 的
    `X-Client-Version` 直接取 `app.getVersion()`，不带 `v`。
    """

    def test_client_name_is_package_json_name(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(headers["x-client-name"], "@raccoon/office-desktop")

    def test_client_platform_includes_arch(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(headers["x-client-platform"], "desktop-windows-x64")

    def test_client_version_has_v_prefix(self):
        """版本必须带 `v` 前缀。

        客户端 `normalizeClientVersion()` 强制加 `v`；
        `headers_for_url` 的正则 `v?(0|[1-9][0-9]*)\\.(…)` 校验后**仍加** `v`。
        校验不过（不是三段 semver）时该头**整个消失** —— 所以形态必须对。
        """
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(headers["x-client-version"], "v1.3.7")
        self.assertRegex(headers["x-client-version"],
                         r"^v\d+\.\d+\.\d+$")


class WhitelistParityTests(unittest.TestCase):
    """出站白名单必须与「画像实际产出的头」**同源**。

    ## 这条曾经是现网 bug

    白名单漏了 `accept-language` / `sec-fetch-mode` / 浏览器头 / `x-org-code`
    ⇒ `endpoints.auth_headers()` 明明产出它们，出站净化却**丢掉**：

      * web 画像（undici）实际只发出 `accept` + `user-agent`，画像残缺；
      * `ADMIN_RACCOON_WEB_PROFILE=browser` 切回浏览器画像时所有浏览器头
        被全部丢掉 —— 切了等于没切；
      * `X-Org-Code` 永远发不出去。

    白名单与产出不同源 ⇒ 净化把画像改坏了。
    """

    def _passes(self, headers, profile):
        out = client.sanitize_upstream_headers(dict(headers), profile=profile)
        return out

    def test_undici_profile_headers_survive_sanitize(self):
        headers = endpoints.auth_headers(TOKEN, "cn", profile="web")
        out = self._passes(headers, "web")
        for name in ("accept", "accept-language", "sec-fetch-mode",
                     "user-agent"):
            self.assertIn(name, out, "undici 画像的 %s 被净化丢了" % name)

    def test_browser_profile_headers_survive_sanitize(self):
        old = os.environ.get("ADMIN_RACCOON_WEB_PROFILE")
        os.environ["ADMIN_RACCOON_WEB_PROFILE"] = "browser"
        try:
            import importlib
            reloaded = importlib.reload(endpoints)
            headers = reloaded.auth_headers(TOKEN, "cn", profile="web")
            out = self._passes(headers, "web")
            for name in ("Accept-Language", "Sec-Ch-Ua", "Sec-Fetch-Dest",
                         "Sec-Fetch-Mode", "Sec-Fetch-Site", "Origin",
                         "Referer"):
                self.assertIn(name, out,
                              "浏览器画像的 %s 被净化丢了" % name)
        finally:
            if old is None:
                os.environ.pop("ADMIN_RACCOON_WEB_PROFILE", None)
            else:
                os.environ["ADMIN_RACCOON_WEB_PROFILE"] = old
            import importlib
            importlib.reload(endpoints)

    def test_org_code_header_allowed(self):
        """`X-Org-Code`（企业身份）必须在白名单里，否则永远发不出去。"""
        self.assertIn("x-org-code", client._ALLOWED_UPSTREAM_HEADERS)

    def test_web_profile_headers_survive_sanitize(self):
        """两个画像**自己产出的头**都必须原样通过净化。"""
        for profile in ("web", "desktop"):
            headers = endpoints.auth_headers(TOKEN, "cn", profile=profile)
            out = self._passes(headers, profile)
            for name in headers:
                self.assertIn(name, out,
                              "%s 画像的 %s 被净化丢了" % (profile, name))


if __name__ == "__main__":
    unittest.main()


class TitleHeaderCrlfTests(unittest.TestCase):
    """出站头值绝不能带 CR/LF（2026-12-28 网关 502 的根因）。

    ## 事故还原

    ZCode 走 `/v1/responses`，首条 user 消息是
    `<system-reminder>\n# Environment\nYou have been invoked in ...`。
    平台把「首条 user 消息前 64 字符」当会话标题塞进 `X-RACCOON-Title`，
    换行直接进到 HTTP 头 —— httpx 发包前校验失败：

        LocalProtocolError: Illegal header value b'<system-reminder>\n# Environment\n...'

    请求根本没出网 ⇒ 网关 502 ⇒ 小浣熊「完全无法使用」。
    """

    def test_header_value_strips_crlf(self):
        out = endpoints._header_value("abc\r\ndef\nghi")
        raw = out if isinstance(out, bytes) else out.encode("utf-8")
        self.assertNotIn(b"\n", raw)
        self.assertNotIn(b"\r", raw)

    def test_header_value_keeps_chinese(self):
        out = endpoints._header_value("你好\r\n世界")
        text = out.decode("utf-8") if isinstance(out, bytes) else out
        self.assertIn("你好", text)
        self.assertIn("世界", text)
        self.assertNotIn("\n", text)

    def test_no_header_value_contains_crlf(self):
        """整组出站头逐个校验 —— 任何一头带换行都会让发包失败。"""
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         title="a\nb\r\nc")
        for name, value in headers.items():
            raw = value if isinstance(value, bytes) else str(value).encode("utf-8")
            self.assertNotIn(b"\n", raw, name)
            self.assertNotIn(b"\r", raw, name)

    def test_httpx_accepts_the_header(self):
        """真 httpx 能把这份头构造出来（发包前的校验不炸）。"""
        import httpx
        headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop",
                                         title="x\ny")
        req = httpx.Request(
            "POST",
            "https://xiaohuanxiong.com/api/web/llm/v2/chat/completions",
            headers=headers, json={"model": "m", "messages": []})
        for name, value in req.headers.multi_items():
            raw = value if isinstance(value, bytes) else value.encode("utf-8")
            self.assertNotIn(b"\n", raw, name)
            self.assertNotIn(b"\r", raw, name)

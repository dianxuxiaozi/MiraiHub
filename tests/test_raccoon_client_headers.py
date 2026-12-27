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
DESKTOP_IDENTITY_HEADERS = (
    "X-Client-Name",
    "X-Client-Platform",
    "X-Client-Version",
    "X-Client-OS-Version",
    "X-Client-Channel",
    "X-Client-Device-Id",
    "X-Raccoon-Session-Id",
    "X-Raccoon-Turn-Id",
)

#: openai SDK 的平台指纹
STAINLESS_HEADERS = (
    "X-Stainless-Lang",
    "X-Stainless-Package-Version",
    "X-Stainless-OS",
    "X-Stainless-Arch",
    "X-Stainless-Runtime",
    "X-Stainless-Runtime-Version",
    "X-Stainless-Retry-Count",
    "X-Stainless-Request-Id",
)

#: 浏览器画像才该有的头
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
    """Web API（`profile="web"`）的浏览器画像。"""

    def setUp(self):
        self.headers = endpoints.auth_headers(TOKEN, "cn", profile="web")

    def test_browser_headers_present(self):
        for name in BROWSER_ONLY_HEADERS:
            self.assertIn(name, self.headers, "浏览器画像缺 %s" % name)

    def test_user_agent_is_browser(self):
        self.assertIn("Chrome", self.headers["User-Agent"])

    def test_origin_follows_origin_of(self):
        self.assertEqual(self.headers["Origin"], endpoints.origin_of("cn"))
        self.assertEqual(self.headers["Referer"],
                         endpoints.origin_of("cn") + "/")

    def test_web_profile_has_no_client_identity_headers(self):
        """Web API 走浏览器，不需要 `x-client-*` —— 与真实客户端一致。"""
        for name in DESKTOP_IDENTITY_HEADERS:
            self.assertNotIn(name, self.headers)


class IdentityStabilityTests(unittest.TestCase):
    """设备 / 会话标识必须稳定，且每账号不同。"""

    def test_device_and_session_are_stable(self):
        first = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        second = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertEqual(first["X-Client-Device-Id"],
                         second["X-Client-Device-Id"])
        self.assertEqual(first["X-Raccoon-Session-Id"],
                         second["X-Raccoon-Session-Id"])

    def test_turn_id_changes_per_request(self):
        first = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        second = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        self.assertNotEqual(first["X-Raccoon-Turn-Id"],
                            second["X-Raccoon-Turn-Id"])

    def test_different_accounts_get_different_device_ids(self):
        """设备标识按账号（JWT 的 `sub`）派生 —— 不同账号不能共用同一台"设备"。"""
        mine = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        theirs = endpoints.auth_headers(
            _make_jwt(subject="pu-99999999-1111-2222-3333-444444444444"),
            "cn", profile="desktop")
        self.assertNotEqual(mine["X-Client-Device-Id"],
                            theirs["X-Client-Device-Id"])
        self.assertNotEqual(mine["X-Raccoon-Session-Id"],
                            theirs["X-Raccoon-Session-Id"])

    def test_same_subject_same_device(self):
        """同一账号（`sub` 相同）必须落到同一个设备标识。"""
        a = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
        b = endpoints.auth_headers(
            _make_jwt(subject="pu-00000000-0000-0000-0000-000000000001",
                      sid="ses-another"),
            "cn", profile="desktop")
        self.assertEqual(a["X-Client-Device-Id"], b["X-Client-Device-Id"])

    def test_env_override_wins(self):
        os.environ["ADMIN_RACCOON_CLIENT_DEVICE_ID"] = "fixed-device-id"
        try:
            headers = endpoints.auth_headers(TOKEN, "cn", profile="desktop")
            self.assertEqual(headers["X-Client-Device-Id"], "fixed-device-id")
        finally:
            os.environ.pop("ADMIN_RACCOON_CLIENT_DEVICE_ID", None)

    def test_garbage_token_still_derives_stable_id(self):
        """解不出 JWT 时也不能崩，且仍然稳定。"""
        first = endpoints.auth_headers("not-a-jwt", "cn", profile="desktop")
        second = endpoints.auth_headers("not-a-jwt", "cn", profile="desktop")
        self.assertEqual(first["X-Client-Device-Id"],
                         second["X-Client-Device-Id"])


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


if __name__ == "__main__":
    unittest.main()

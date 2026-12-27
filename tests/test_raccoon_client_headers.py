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

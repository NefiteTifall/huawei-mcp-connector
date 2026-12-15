"""Credential-based login manager.

Drives the Huawei ID web login once (username + password + a one-time SMS code),
then marks the browser profile as trusted. After that it re-logs in silently with
only the username and password whenever the access token expires, so tools never
have to ask for a code again unless Huawei drops the trust.

The browser is used *only* to obtain the access token; data requests use httpx with
that token. A single persistent Playwright context lives for the server's lifetime;
its profile directory (the trust cookie) is persisted on a mounted volume.
"""

from __future__ import annotations

import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

import httpx
from playwright.sync_api import Page, sync_playwright

log = logging.getLogger(__name__)

TRAINING_CAMP_URL = "https://health.cloud.huawei.com/TrainingCamp"
USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
)
TOKEN_REFRESH_MARGIN_S = 120  # refresh when under 2 min remain
CODE_PLACEHOLDER = re.compile("code", re.I)

# Maps Huawei's numeric "site" to the client.py region key.
SITE_TO_REGION = {1: "drcn", 5: "dra", 7: "dre"}

# The Huawei ID login host (id5 / id7 ...) tells which region the account lives in.
ID_HOST = re.compile(r"//id(\d+)\.cloud\.huawei\.com")

# health.cloud.huawei.com is geo-routed. Some nodes (e.g. Europe) answer the
# TrainingCamp H5 page with a 404 "Failed to find h5 package info". The mainland
# China nodes serve it, so we can pin the hostname to one of them. Candidate IPs
# are looked up through DNS-over-HTTPS with a China EDNS client subnet.
HEALTH_HOST = "health.cloud.huawei.com"
DOH_URL = "https://dns.google/resolve"
CN_CLIENT_SUBNET = "202.108.0.0/24"


class LoginError(Exception):
    """Login could not complete without human input (SMS code or captcha)."""


class CaptchaRequired(LoginError):
    pass


CAPTCHA_MESSAGE = (
    "Huawei requires a captcha. Open the /login page of this server in your browser, "
    "solve the captcha there (and enter the SMS code if asked), then call login_status."
)


class CodeRequired(LoginError):
    pass


@dataclass
class Token:
    value: str
    expires_at: float  # unix seconds
    region: str

    @property
    def valid(self) -> bool:
        return bool(self.value) and time.time() < self.expires_at - TOKEN_REFRESH_MARGIN_S


class LoginManager:
    """Thread-safe holder of the trusted browser context and current token."""

    def __init__(self, account: str, password: str, profile_dir: str, headless: bool = True):
        if not account or not password:
            raise ValueError("HUAWEI_ACCOUNT and HUAWEI_PASSWORD are required")
        self._account = account
        self._password = password
        self._profile_dir = profile_dir
        self._headless = headless
        # All Playwright work runs in this single thread (sync API is not
        # thread-safe, and FastMCP dispatches tools across a thread pool).
        self._exec = ThreadPoolExecutor(max_workers=1, thread_name_prefix="hw-login")
        self._pw = None
        self._ctx = None
        self._token: Token | None = None
        self._pending_page: Page | None = None  # page parked at the verify modal
        # Optional pin of health.cloud.huawei.com to a specific node IP.
        self._host_ip: str | None = os.environ.get("HUAWEI_HEALTH_IP") or None
        # Region override: env var wins, otherwise inferred from the ID host seen at login.
        hint = os.environ.get("HUAWEI_REGION") or None
        self._region_hint: str | None = hint if hint in SITE_TO_REGION.values() else None

    def _run(self, fn, *args):
        return self._exec.submit(fn, *args).result()

    # --- browser lifecycle --------------------------------------------------

    def _context(self):
        if self._ctx is None:
            if self._pw is None:
                self._pw = sync_playwright().start()
            args = []
            if self._host_ip:
                args.append(f"--host-resolver-rules=MAP {HEALTH_HOST} {self._host_ip}")
            self._ctx = self._pw.chromium.launch_persistent_context(
                self._profile_dir,
                headless=self._headless,
                args=args,
                user_agent=USER_AGENT,
                viewport={"width": 1280, "height": 900},
                locale="en-US",
            )
        return self._ctx

    def close(self) -> None:
        def _close():
            for obj in (self._ctx, self._pw):
                try:
                    obj and (obj.close() if self._ctx is obj else obj.stop())
                except Exception:
                    pass
            self._ctx = self._pw = self._pending_page = None
        try:
            self._run(_close)
        finally:
            self._exec.shutdown(wait=False)

    # --- page helpers -------------------------------------------------------

    @staticmethod
    def _click_exact(page: Page, text: str) -> bool:
        loc = page.get_by_text(text, exact=True)
        for i in range(loc.count()):
            b = loc.nth(i)
            try:
                if b.is_visible():
                    b.click()
                    return True
            except Exception:
                pass
        return False

    def _read_token(self, page: Page) -> Token | None:
        self._note_region(page)
        try:
            d = page.evaluate(
                "() => ({t: sessionStorage.getItem('accessToken'),"
                " e: sessionStorage.getItem('expireTime'),"
                " s: sessionStorage.getItem('site')})"
            )
        except Exception:
            return None
        if not d or not d.get("t"):
            return None
        expires_at = int(d["e"]) / 1000 if d.get("e") else time.time() + 3000
        region = SITE_TO_REGION.get(int(d["s"]), "dra") if d.get("s") else "dra"
        # The page may have been served by a different region's node than the one the
        # account lives in; trust the ID host / explicit override over the stored site.
        region = self._region_hint or region
        return Token(value=d["t"], expires_at=expires_at, region=region)

    def _note_region(self, page: Page) -> None:
        """Remember the account's region from the Huawei ID host (id5 -> dra, id7 -> dre)."""
        if os.environ.get("HUAWEI_REGION"):
            return
        m = ID_HOST.search(self._safe(lambda: page.url, "") or "")
        if m and (region := SITE_TO_REGION.get(int(m.group(1)))):
            self._region_hint = region

    def _captcha_visible(self, page: Page) -> bool:
        body = self._safe(lambda: page.inner_text("body"), "") or ""
        if "complete verification" in body.lower() or "drag the pieces" in body.lower():
            return True
        for sel in ("[class*=yidun]", "iframe[src*=captcha]", "#capaccount"):
            el = self._safe(lambda s=sel: page.query_selector(s))
            if el and self._safe(el.is_visible):
                return True
        return False

    @staticmethod
    def _safe(fn, default=None):
        """Run a page query that may race with a navigation."""
        try:
            return fn()
        except Exception:
            return default

    def _has_phone_field(self, page: Page) -> bool:
        return bool(self._safe(lambda: page.query_selector("input[placeholder*='Phone']")))

    def _page(self) -> Page:
        ctx = self._context()
        return ctx.pages[0] if ctx.pages else ctx.new_page()

    @staticmethod
    def _goto_training_camp(page: Page) -> int:
        resp = page.goto(TRAINING_CAMP_URL, wait_until="domcontentloaded", timeout=60000)
        return resp.status if resp else 0

    def _restart_context(self, host_ip: str | None) -> None:
        """Relaunch the browser (same trusted profile), optionally pinning the health host."""
        self._host_ip = host_ip
        try:
            self._ctx and self._ctx.close()
        except Exception:
            pass
        self._ctx = None
        self._pending_page = None

    @staticmethod
    def _china_node_ips() -> list[str]:
        try:
            r = httpx.get(
                DOH_URL,
                params={"name": HEALTH_HOST, "type": "A", "edns_client_subnet": CN_CLIENT_SUBNET},
                timeout=10,
            )
            return [a["data"] for a in r.json().get("Answer", []) if a.get("type") == 1]
        except Exception:
            log.warning("DNS-over-HTTPS lookup of %s failed", HEALTH_HOST, exc_info=True)
            return []

    def _open_login_form(self) -> Page:
        page = self._page()
        status = self._goto_training_camp(page)
        if status == 404 and not self._host_ip:
            # This node does not host the H5 login app: pin to a node that does.
            for ip in self._china_node_ips():
                log.info("TrainingCamp returned 404; retrying through node %s", ip)
                self._restart_context(ip)
                page = self._page()
                if self._goto_training_camp(page) != 404:
                    break
            else:
                self._restart_context(None)
                page = self._page()
                self._goto_training_camp(page)
        page.wait_for_timeout(3000)
        tok = self._read_token(page)  # session may still be alive
        if tok and tok.valid:
            self._token = tok
            return page
        # Poll until a token appears (SSO still alive), the phone field appears,
        # or the landing "Log in" button renders so we can click it.
        clicked = False
        for _ in range(40):
            if self._read_token(page) or self._has_phone_field(page):
                break
            if not clicked:
                if btn := self._safe(lambda: page.query_selector("button.login-button")):
                    self._safe(btn.click)
                    clicked = True
            page.wait_for_timeout(1000)
        return page

    # --- public API ---------------------------------------------------------

    def status(self) -> dict:
        if self._token and self._token.valid:
            return {"logged_in": True, "expires_in_seconds": round(self._token.expires_at - time.time())}
        return {"logged_in": False, "awaiting_sms_code": self._pending_page is not None}

    def invalidate(self) -> None:
        """Drop the cached token so the next get_token refreshes."""
        self._token = None

    def get_token(self) -> Token:
        """Return a valid token, refreshing silently if needed.

        Raises CodeRequired if the trust was lost and a first-time SMS login is
        needed (the caller should run start_login), or CaptchaRequired on captcha.
        """
        def _impl() -> Token:
            if self._token and self._token.valid:
                return self._token
            return self._silent_login()
        return self._run(_impl)

    def _silent_login(self) -> Token:
        page = self._open_login_form()
        if self._token and self._token.valid:
            return self._token
        if tok := self._read_token(page):  # SSO completed on its own
            self._token = tok
            return tok
        if not self._has_phone_field(page):
            # token may land right after SSO redirect
            if tok := self._wait_token(page, 8):
                return tok
            raise LoginError("Unexpected login page state during silent login")
        page.fill("input[placeholder*='Phone']", self._account)
        page.fill("input[placeholder*='Password']", self._password)
        page.wait_for_timeout(400)
        self._click_exact(page, "LOG IN")
        # trusted device -> token directly; untrusted -> verify modal (needs code)
        for _ in range(15):
            page.wait_for_timeout(1500)
            if self._too_many_attempts(page):
                raise LoginError("Huawei is rate-limiting logins ('Too many attempts'); wait a while and retry")
            if self._captcha_visible(page):
                self._pending_page = page  # keep it open: solve it on the /login page
                raise CaptchaRequired(CAPTCHA_MESSAGE)
            if self._code_field_visible(page):
                # The verify modal does NOT auto-send; request the SMS explicitly.
                self._safe(lambda: self._click_exact(page, "Get code"))
                page.wait_for_timeout(1500)
                if self._captcha_visible(page):
                    self._pending_page = page
                    raise CaptchaRequired(CAPTCHA_MESSAGE)
                self._pending_page = page  # parked at verify modal
                raise CodeRequired("SMS verification required; call start_login/submit_sms_code")
            if tok := self._read_token(page):
                self._token = tok
                return tok
        self._pending_page = page  # let a human look at it on the /login page
        raise LoginError("Silent login did not produce a token. " + self._page_snapshot(page))

    def _page_snapshot(self, page: Page) -> str:
        """Short description of what the page currently shows (for error messages)."""
        url = (self._safe(lambda: page.url, "") or "").split("?")[0]
        text = self._safe(lambda: page.inner_text("body"), "") or ""
        return f"[url={url} body={' '.join(text.split())[:300]!r}]"

    def _too_many_attempts(self, page: Page) -> bool:
        body = self._safe(lambda: page.inner_text("body"), "") or ""
        return "Too many attempts" in body

    def _code_field_visible(self, page: Page) -> bool:
        def check():
            cf = page.get_by_placeholder(CODE_PLACEHOLDER)
            return bool(cf.count()) and cf.first.is_visible()
        return bool(self._safe(check, False))

    def start_login(self) -> dict:
        """Begin an interactive login. Sends the SMS and parks at the code prompt."""
        def _impl() -> dict:
            try:
                tok = self._silent_login()
                return {"status": "logged_in", "expires_in_seconds": round(tok.expires_at - time.time())}
            except CodeRequired:
                return {"status": "sms_sent", "message": "Enter the SMS code with submit_sms_code"}
            except CaptchaRequired as e:
                return {"status": "captcha_required", "message": str(e)}
        return self._run(_impl)

    def submit_sms_code(self, code: str) -> dict:
        def _impl() -> dict:
            page = self._pending_page
            if page is None:
                raise LoginError("No login in progress; call start_login first")
            cf = page.get_by_placeholder(CODE_PLACEHOLDER)
            cf.first.fill(code.strip())
            page.wait_for_timeout(500)
            if not self._click_exact(page, "OK"):
                cf.first.press("Enter")
            # "Trust this browser?" -> TRUST so future logins skip the code
            for _ in range(12):
                if self._click_exact(page, "TRUST"):
                    break
                page.wait_for_timeout(1500)
            tok = self._wait_token(page, 40)
            self._pending_page = None
            if not tok:
                raise LoginError("Code accepted but no token; the code may be wrong or expired")
            return {"status": "logged_in", "expires_in_seconds": round(tok.expires_at - time.time())}
        return self._run(_impl)

    # --- remote control (used by the /login page so a human can solve a captcha) ---

    def remote_screenshot(self) -> bytes | None:
        """PNG of the page parked by the last login attempt, if any."""
        def _impl() -> bytes | None:
            page = self._pending_page
            if page is None:
                return None
            return self._safe(lambda: page.screenshot(type="png"))
        return self._run(_impl)

    def remote_input(self, ev: dict) -> dict:
        """Forward one mouse/keyboard event from the /login page to the parked page."""
        def _impl() -> dict:
            page = self._pending_page
            if page is None:
                return {"state": "idle", "logged_in": bool(self._token and self._token.valid)}
            kind = ev.get("type")
            x, y = float(ev.get("x", 0)), float(ev.get("y", 0))
            if kind == "move":
                page.mouse.move(x, y)
            elif kind == "down":
                page.mouse.move(x, y)
                page.mouse.down()
            elif kind == "up":
                page.mouse.move(x, y)
                page.mouse.up()
            elif kind == "click":
                page.mouse.click(x, y)
            elif kind == "text":
                page.keyboard.type(str(ev.get("text", ""))[:64])
            elif kind == "key":
                page.keyboard.press(str(ev.get("key", "Enter")))
            return self._remote_state(page)
        return self._run(_impl)

    def remote_state(self) -> dict:
        def _impl() -> dict:
            page = self._pending_page
            if page is None:
                return {"state": "idle", "logged_in": bool(self._token and self._token.valid)}
            return self._remote_state(page)
        return self._run(_impl)

    def _remote_state(self, page: Page) -> dict:
        self._safe(lambda: self._click_exact(page, "TRUST"))  # "Trust this browser?" dialog
        if tok := self._read_token(page):
            self._token = tok
            self._pending_page = None
            return {"state": "logged_in", "logged_in": True,
                    "expires_in_seconds": round(tok.expires_at - time.time())}
        return {"state": "pending", "logged_in": False}

    def _wait_token(self, page: Page, tries: int) -> Token | None:
        for _ in range(tries):
            if tok := self._read_token(page):
                self._token = tok
                return tok
            page.wait_for_timeout(2000)
        return None

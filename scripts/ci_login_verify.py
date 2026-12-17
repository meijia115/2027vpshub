#!/usr/bin/env python3
"""CI-only browser-like verification of password login, TOTP enrollment and 2FA.

Reads the temporary administrator password from standard input, never from
arguments. Prints no password, TOTP secret, recovery code or cookie. This file
is a review-CI helper and is never shipped to target VPS hosts.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import json
import ssl
import sys
import time
import urllib.error
import urllib.request


def totp(secret: str, step: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


class Client:
    def __init__(self, origin: str, entry: str, cafile: str) -> None:
        self.origin = origin
        self.prefix = f"/{entry}"
        context = ssl.create_default_context(cafile=cafile)
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def request(self, method: str, path: str, body: dict | None = None, csrf: str | None = None) -> dict:
        url = self.origin + self.prefix + "/api/" + path
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Origin"] = self.origin
        if csrf is not None:
            headers["X-CSRF-Token"] = csrf
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=15) as response:
                raw = response.read(2 * 1024 * 1024)
                if response.status != 200:
                    raise RuntimeError(f"{method} /{path} returned HTTP {response.status}")
        except urllib.error.HTTPError as exc:
            # Do not print bodies: a successful setup/confirm body contains secrets.
            raise RuntimeError(f"{method} /{path} returned HTTP {exc.code}") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RuntimeError(f"{method} /{path} failed: {type(exc).__name__}") from None
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise RuntimeError(f"{method} /{path} returned a non-object JSON response")
        return parsed


def run(origin: str, entry: str, username: str, password: str, cafile: str) -> None:
    browser = Client(origin, entry, cafile)
    context = browser.request("GET", "auth/context")
    preauth = context["csrf_token"]
    login = browser.request("POST", "auth/login", {"username": username, "password": password}, preauth)
    if login.get("ok") is not True or login.get("requires_totp") is not False:
        raise RuntimeError("password-only first login did not create a session as expected")
    session = browser.request("GET", "session")
    if session.get("authenticated") is not True or session.get("username") != username:
        raise RuntimeError("new session is not authenticated as the installed administrator")
    session_csrf = session["csrf_token"]

    setup = browser.request("POST", "security/totp/setup", {"password": password}, session_csrf)
    secret = setup.get("secret")
    if not isinstance(secret, str) or len(secret) != 32 or not str(setup.get("otpauth_uri", "")).startswith("otpauth://totp/"):
        raise RuntimeError("TOTP setup did not return an expected secret/otpauth URI")
    confirm_code = totp(secret, int(time.time()) // 30)
    confirm = browser.request("POST", "security/totp/confirm", {"code": confirm_code}, session_csrf)
    recovery_codes = confirm.get("recovery_codes")
    if confirm.get("ok") is not True or not isinstance(recovery_codes, list) or len(recovery_codes) != 10:
        raise RuntimeError("TOTP confirmation did not return ten recovery codes")
    enabled = browser.request("GET", "session")
    if enabled.get("totp_enabled") is not True or enabled.get("recovery_codes_remaining") != 10:
        raise RuntimeError("TOTP was not enabled after correct confirmation")
    logout = browser.request("POST", "auth/logout", {}, session_csrf)
    if logout.get("ok") is not True:
        raise RuntimeError("logout failed")

    context2 = browser.request("GET", "auth/context")
    preauth2 = context2["csrf_token"]
    login2 = browser.request("POST", "auth/login", {"username": username, "password": password}, preauth2)
    if login2.get("ok") is not True or login2.get("requires_totp") is not True:
        raise RuntimeError("password login did not require TOTP after enrollment")
    # The confirmation code's time step is recorded as used. Use the next step
    # (within M2's allowed ±1 window) so the second factor is not a replay.
    second_factor = browser.request("POST", "auth/totp", {"code": totp(secret, int(time.time()) // 30 + 1)}, preauth2)
    if second_factor.get("ok") is not True or second_factor.get("used_recovery_code") is not False:
        raise RuntimeError("fresh TOTP second factor was not accepted")
    overview = browser.request("GET", "session")
    if (
        overview.get("authenticated") is not True
        or overview.get("totp_enabled") is not True
        or overview.get("recovery_codes_remaining") != 10
    ):
        raise RuntimeError("2FA session overview did not confirm an authenticated TOTP-enabled admin")
    print("E2E_LOGIN_PASSWORD_AND_TOTP_OK")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="HTTPS origin including port")
    parser.add_argument("--entry", required=True)
    parser.add_argument("--username", required=True)
    parser.add_argument("--cafile", required=True, help="installed self-signed server certificate")
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        print("E2E_LOGIN_SETUP_ERROR: no temporary password on stdin", file=sys.stderr)
        return 1
    try:
        run(args.origin, args.entry, args.username, password, args.cafile)
    except Exception as exc:  # noqa: BLE001 - CI helper must fail closed without echoing secrets
        print(f"E2E_LOGIN_SETUP_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

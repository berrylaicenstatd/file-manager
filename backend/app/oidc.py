"""Configurable OIDC login. Local accounts remain available when no IdP is set."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from urllib.parse import urlencode

import httpx

from app.config import Settings


def _sign(secret: str, payload: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{mac}"


def make_state(secret: str) -> str:
    payload = f"{int(time.time())}:{secrets.token_urlsafe(16)}"
    return _sign(secret, payload)


def valid_state(secret: str, token: str, max_age: int = 600) -> bool:
    if not secret or "." not in token:
        return False
    payload, mac = token.rsplit(".", 1)
    expected = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected):
        return False
    try:
        issued = int(payload.split(":", 1)[0])
    except ValueError:
        return False
    return 0 <= time.time() - issued <= max_age


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def http_get(url: str, params: dict | None = None) -> dict:
    response = httpx.get(url, params=params, timeout=15)
    response.raise_for_status()
    return response.json()


def http_post(url: str, data: dict) -> dict:
    response = httpx.post(url, data=data, timeout=15)
    response.raise_for_status()
    return response.json()


def discovery(settings: Settings) -> dict:
    return http_get(settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration")


def authorization_redirect(settings: Settings, state: str, challenge: str) -> str:
    document = discovery(settings)
    query = urlencode(
        {
            "response_type": "code",
            "client_id": settings.oidc_client_id,
            "redirect_uri": settings.oidc_redirect_uri,
            "scope": settings.oidc_scopes,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return document["authorization_endpoint"] + "?" + query


def exchange_code(settings: Settings, code: str, verifier: str) -> dict:
    document = discovery(settings)
    token = http_post(
        document["token_endpoint"],
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.oidc_redirect_uri,
            "client_id": settings.oidc_client_id,
            "client_secret": settings.oidc_client_secret,
            "code_verifier": verifier,
        },
    )
    access = token.get("access_token")
    if not access:
        raise RuntimeError("oidc token missing")
    userinfo = http_get(document["userinfo_endpoint"], params={"access_token": access})
    # Some IdPs want the bearer header. Retry once if the subject is missing.
    if "sub" not in userinfo:
        response = httpx.get(document["userinfo_endpoint"], headers={"Authorization": f"Bearer {access}"}, timeout=15)
        response.raise_for_status()
        userinfo = response.json()
    return userinfo

"""Shared HTTP helpers used by the WordPress engine and intelligence layer.

Uses httpx with sensible timeouts, redirect handling, TLS verification and
a per-target user agent. Proxies come from the environment/configuration.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

import httpx

from .config import get_config


class HttpResult:
    def __init__(self, ok: bool, status_code: Optional[int], headers: Dict[str, str],
                 body: str, final_url: str, error: Optional[str] = None,
                 response: Optional[httpx.Response] = None):
        self.ok = ok
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.final_url = final_url
        self.error = error
        self.response = response

    @property
    def url(self) -> str:
        return self.final_url


def _client() -> httpx.Client:
    cfg = get_config()
    headers = {
        "User-Agent": cfg.user_agent,
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    headers.update(cfg.http_extra_headers)
    return httpx.Client(
        headers=headers,
        timeout=cfg.http_timeout,
        verify=True,
        follow_redirects=True,
        max_redirects=cfg.max_redirects,
        proxy=cfg.proxy,
        http2=False,
    )


def request(url: str, method: str = "GET", params: Optional[dict] = None,
            data: Optional[dict] = None, body: Optional[str] = None,
            allow_redirects: bool = True, timeout: Optional[float] = None,
            headers: Optional[Dict[str, str]] = None,
            max_body: int = 2_000_000) -> HttpResult:
    """Safe HTTP request that never raises for network errors."""
    cfg = get_config()
    client = httpx.Client(
        headers={
            "User-Agent": cfg.user_agent, "Accept": "*/*",
            **(headers or {}),
        },
        timeout=timeout or cfg.http_timeout,
        verify=True,
        follow_redirects=allow_redirects,
        max_redirects=cfg.max_redirects,
        proxy=cfg.proxy,
    )
    try:
        req_headers = dict(client.headers)
        req_headers.update(headers or {})
        resp = client.request(method, url, params=params, data=data or body,
                              headers=req_headers)
        raw = resp.content[:max_body]
        text = raw.decode(resp.encoding or "utf-8", errors="replace") if raw else ""
        return HttpResult(
            ok=True,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=text,
            final_url=str(resp.url),
            response=resp,
        )
    except httpx.TimeoutException as e:
        return HttpResult(False, None, {}, "", url, error=f"timeout: {e}")
    except Exception as e:
        return HttpResult(False, None, {}, "", url, error=str(e))
    finally:
        try:
            client.close()
        except Exception:
            pass


def get(url: str, **kw: Any) -> HttpResult:
    return request(url, "GET", **kw)

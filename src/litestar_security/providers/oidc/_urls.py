"""Issuer URL normalization built on the shared provider HTTP URL parser."""

from dataclasses import dataclass
from urllib.parse import unquote

from litestar_security.providers._http import parse_http_url

__all__ = ("NormalizedURL", "normalize_url", "optional_url_value")


@dataclass(frozen=True, slots=True)
class NormalizedURL:
    value: str
    origin: str
    host: str
    port: int


def normalize_url(
    value: str, *, require_https: bool, allowed_ports: frozenset[int], allow_origin_only: bool
) -> NormalizedURL:
    parsed = parse_http_url(value, allow_query=False)
    decoded_path = unquote(parsed.raw_path)
    if (
        (require_https and parsed.scheme != "https")
        or parsed.port not in allowed_ports
        or any(segment in {".", ".."} for segment in decoded_path.split("/"))
        or "%2f" in parsed.raw_path.lower()
        or "%5c" in parsed.raw_path.lower()
        or (parsed.raw_path not in {"", "/"} and parsed.raw_path.endswith("/"))
    ):
        raise ValueError
    path = "" if parsed.path == "/" else parsed.path
    if allow_origin_only and path:
        raise ValueError
    return NormalizedURL(value=f"{parsed.origin}{path}", origin=parsed.origin, host=parsed.host, port=parsed.port)


def optional_url_value(value: NormalizedURL | None) -> str | None:
    return value.value if value is not None else None

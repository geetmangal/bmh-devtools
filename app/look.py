"""The V6.2 look (same as bookmyhost.com), behind TOOLS_UI_V62 = off (default) | preview | on.

off      every response is what it was before this module existed.
preview  visitors get the current pages; ?look=v62 sets a cookie for the new look, ?look=old clears it.
         New-look answers are never cached or indexed.
on       new look for everybody.

New-look templates live in app/templates_v62 (they override app/templates by name) and its files in app/static_v62,
so neither the current pages, tools.css nor the current static build id depend on them.
"""
from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, PrefixLoader
from starlette.responses import Response

from app.core.config import BASE_URL, STATIC_PREFIX, TOOLS_PREFIX


def parse_mode(value: str | None) -> str:
    v = (value or "").strip().lower()
    return v if v in ("preview", "on") else "off"


MODE = parse_mode(os.getenv("TOOLS_UI_V62"))
COOKIE = "bmh_tools_look"
COOKIE_DAYS = 30
ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "static_v62"
PICTURE_DIR = ASSETS / "img"

# The one picture name list. A missing file just means no picture; adding one is copying
# <name>-300*.webp and <name>-560*.webp into app/static_v62/img.
HUB_PICTURE = "s-tools"
GROUP_PICTURES = {"email": "s-mail", "dns": "s-dns", "web": "s-web", "network": "s-network"}
CALC_PICTURES = {"cloud-cost-gst-calculator": "s-wallet", "vps-sizing-calculator": "s-vps", "noida-latency-test": "s-network"}


# Set here, not guessed: the slim production image has no system type list and sent webp and woff2 as text/plain.
FILE_TYPES = {".webp": "image/webp", ".woff2": "font/woff2", ".css": "text/css; charset=utf-8",
              ".txt": "text/plain; charset=utf-8"}


def _asset_build() -> str:
    digest = hashlib.sha256()
    for f in sorted(p for p in ASSETS.rglob("*") if p.is_file()):
        digest.update(f.relative_to(ASSETS).as_posix().encode() + b"\0")
        digest.update(f.read_bytes())
    digest.update(repr(sorted(FILE_TYPES.items())).encode())  # answers are cached for a year: new types, new URLs
    return digest.hexdigest()[:12]


URL_PREFIX = f"{STATIC_PREFIX}/v62/{_asset_build()}"


def asset_url(rel: str) -> str:
    return f"{URL_PREFIX}/{rel.lstrip('/')}"


def _webp_size(path: Path) -> tuple[int, int]:
    b = path.read_bytes()[:30]
    kind = b[12:16]
    if kind == b"VP8X":
        return int.from_bytes(b[24:27], "little") + 1, int.from_bytes(b[27:30], "little") + 1
    if kind == b"VP8L":
        bits = struct.unpack("<I", b[21:25])[0]
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    w, h = struct.unpack("<HH", b[26:30])  # lossy "VP8 "
    return w & 0x3FFF, h & 0x3FFF


def picture(name: str | None) -> dict | None:
    """{src, srcset, w, h} for a shipped picture, or None so the template leaves it out."""
    if not name:
        return None
    found = {}
    for size in (300, 560):
        hit = sorted(PICTURE_DIR.glob(f"{name}-{size}.*webp"))
        if hit:
            found[size] = hit[0]
    if 300 not in found:
        return None
    w, h = _webp_size(found[300])
    urls = {size: asset_url(f"img/{p.name}") for size, p in found.items()}
    return {"src": urls[300], "srcset": ", ".join(f"{u} {s}w" for s, u in sorted(urls.items())), "w": w, "h": h}


class LookFiles(StaticFiles):
    """app/static_v62. With the switch off these URLs answer like any other unknown file."""

    async def get_response(self, path, scope):
        if MODE == "off" and scope["method"] in ("GET", "HEAD"):
            raise HTTPException(status_code=404)
        response = await super().get_response(path, scope)
        kind = FILE_TYPES.get(Path(path).suffix)
        if kind and response.status_code in (200, 206):
            response.headers["content-type"] = kind
        return response


def make_templates(current: Jinja2Templates) -> Jinja2Templates:
    """Same names, new-look overrides first; "base/<name>" is the current template."""
    original = FileSystemLoader(ROOT / "templates")
    env = Environment(loader=ChoiceLoader([FileSystemLoader(ROOT / "templates_v62"), original,
                                           PrefixLoader({"base": original})]), autoescape=True)
    env.globals.update(current.env.globals)
    env.globals.update(asset_url=asset_url, picture=picture, hub_picture=HUB_PICTURE,
                       group_pictures=GROUP_PICTURES, calc_pictures=CALC_PICTURES)
    return Jinja2Templates(env=env)


def wants_new(request: Request) -> bool:
    if MODE != "preview":
        return MODE == "on"
    asked = request.query_params.get("look")
    if asked in ("v62", "old"):
        return asked == "v62"
    return request.cookies.get(COOKIE) == "v62"


def finish(request: Request, response: Response, new: bool) -> Response:
    """Preview only: keep new-look answers out of caches and search, and remember or forget the choice."""
    if MODE != "preview":
        return response
    if new:
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Robots-Tag"] = "noindex"
    asked = request.query_params.get("look")
    opts = {"path": TOOLS_PREFIX or "/", "secure": BASE_URL.startswith("https"), "httponly": True, "samesite": "lax"}
    if asked == "v62":
        response.set_cookie(COOKIE, "v62", max_age=COOKIE_DAYS * 86400, **opts)
    elif asked == "old":
        response.delete_cookie(COOKIE, **opts)
    return response

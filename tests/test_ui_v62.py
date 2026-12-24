"""The V6.2 look behind TOOLS_UI_V62 = off (default) | preview | on."""
import re
import secrets
import shutil
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app import look
from app.core.config import TOOLS
from app.main import app

ROOT = Path(__file__).resolve().parent.parent
PAGES = ["/tools/"] + [f"/tools/{t['slug']}" for t in TOOLS]
EMBEDS = [f"/tools/embed/{t['slug']}" for t in TOOLS if t.get("embeddable")]
ALL = PAGES + EMBEDS
COOKIE = {"cookie": "bmh_tools_look=v62"}
NEW = 'data-look="v62"'
NEW_EMBED = "look.css"


@pytest.fixture(autouse=True)
def fixed_nonce(monkeypatch):
    monkeypatch.setattr(secrets, "token_urlsafe", lambda n=16: "NONCE")


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


def mode(monkeypatch, value):
    monkeypatch.setattr(look, "MODE", value)


async def fetch(client, path, **kw):
    r = await client.get(path, **kw)
    client.cookies.clear()
    return r


def same(a, b):
    assert a.status_code == b.status_code
    assert sorted(a.headers.multi_items()) == sorted(b.headers.multi_items())
    assert a.content == b.content


def with_query(path, q):
    return f"{path}{'&' if '?' in path else '?'}{q}"


def is_new(path, html):
    return (NEW_EMBED if "/embed/" in path else NEW) in html


def test_switch_values():
    assert [look.parse_mode(v) for v in (None, "", "off", "1", "true", "preview", " Preview ", "on", "ON")] == [
        "off", "off", "off", "off", "off", "preview", "preview", "on", "on"]


def test_default_is_off(monkeypatch):
    monkeypatch.delenv("TOOLS_UI_V62", raising=False)
    assert look.parse_mode(__import__("os").getenv("TOOLS_UI_V62")) == "off"


@pytest.mark.parametrize("path", ALL)
async def test_off_ignores_query_and_cookie(client, monkeypatch, path):
    mode(monkeypatch, "off")
    plain = await fetch(client, path)
    assert plain.status_code == 200 and not is_new(path, plain.text)
    for r in (await fetch(client, with_query(path, "look=v62")), await fetch(client, path, headers=COOKIE)):
        same(plain, r)
        assert "set-cookie" not in r.headers


async def test_off_serves_no_look_assets(client, monkeypatch):
    mode(monkeypatch, "off")
    r = await fetch(client, look.asset_url("look.css"))
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"} and r.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", ALL)
async def test_preview_ordinary_visitor_gets_todays_page(client, monkeypatch, path):
    mode(monkeypatch, "off")
    before = await fetch(client, path)
    mode(monkeypatch, "preview")
    same(before, await fetch(client, path))


@pytest.mark.parametrize("path", ALL)
async def test_preview_query_and_cookie_give_new_look(client, monkeypatch, path):
    mode(monkeypatch, "preview")
    for r in (await fetch(client, with_query(path, "look=v62")), await fetch(client, path, headers=COOKIE)):
        assert r.status_code == 200 and is_new(path, r.text)
        assert r.headers["cache-control"] == "private, no-store"
        assert r.headers["x-robots-tag"] == "noindex"


async def test_preview_cookie_set_and_cleared(client, monkeypatch):
    mode(monkeypatch, "preview")
    on = await fetch(client, "/tools/?look=v62")
    cookie = on.headers["set-cookie"]
    assert cookie.startswith("bmh_tools_look=v62;")
    low = cookie.lower()
    assert "path=/tools" in low and "httponly" in low and "samesite=lax" in low and "max-age=" in low
    plain = await fetch(client, "/tools/dns-lookup")
    old = await fetch(client, "/tools/dns-lookup?look=old", headers=COOKIE)
    assert old.content == plain.content and old.headers["cache-control"] == plain.headers["cache-control"]
    assert old.headers["set-cookie"].startswith('bmh_tools_look=""') and "max-age=0" in old.headers["set-cookie"].lower()


async def test_preview_leaves_non_pages_alone(client, monkeypatch):
    for path in ("/tools/sitemap.xml", "/tools/llms.txt", "/tools/healthz", "/tools/api/v1/openapi.json", "/tools/embed.js"):
        mode(monkeypatch, "off")
        before = await fetch(client, path)
        mode(monkeypatch, "preview")
        r = await fetch(client, with_query(path, "look=v62"), headers=COOKIE)
        assert r.content == before.content and "set-cookie" not in r.headers, path


@pytest.mark.parametrize("path", ALL)
async def test_on_is_new_for_all_with_todays_headers(client, monkeypatch, path):
    mode(monkeypatch, "off")
    before = await fetch(client, path)
    mode(monkeypatch, "on")
    r = await fetch(client, path, headers={"cookie": "bmh_tools_look=old"})
    assert is_new(path, r.text) and "set-cookie" not in r.headers
    for h in ("cache-control", "content-security-policy", "x-frame-options", "x-robots-tag"):
        assert r.headers.get(h) == before.headers.get(h), h


class Page(HTMLParser):
    """What a page says and does, without its styling."""

    def __init__(self, html):
        super().__init__()
        self.words, self.links, self.ids, self.fields, self.head, self.scripts, self.data = \
            Counter(), Counter(), Counter(), [], [], [], []
        self.imgs, self.styles = [], 0
        self._skip = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids[a["id"]] += 1
        if tag == "a" and "href" in a:
            self.links[a["href"]] += 1
        if tag in ("input", "select", "textarea", "button", "form", "option"):
            self.fields.append((tag, tuple(sorted((k, v or "") for k, v in attrs if k != "class"))))
        if tag == "meta" and a.get("name") != "theme-color":
            self.head.append(tuple(sorted((k, v or "") for k, v in attrs)))
        if tag == "link" and a.get("rel") in ("canonical", "alternate"):
            self.head.append(tuple(sorted((k, v or "") for k, v in attrs)))
        if tag == "img":
            self.imgs.append(a)
        if tag == "style":
            self.styles += 1
        if tag == "script":
            assert "src" in a or "nonce" in a, "inline script without nonce"
            self.scripts.append((a.get("src"), a.get("type")))
            self._skip = "script"
        if tag == "title":
            self._skip = "title"

    def handle_endtag(self, tag):
        if tag == self._skip:
            self._skip = None

    def handle_data(self, text):
        if self._skip:
            self.data.append(text.strip())
        else:
            self.words.update(text.split())


@pytest.mark.parametrize("path", ALL)
async def test_new_look_keeps_words_links_ids_fields_meta_and_data(client, monkeypatch, path):
    mode(monkeypatch, "off")
    old = Page((await fetch(client, path)).text)
    mode(monkeypatch, "on")
    new = Page((await fetch(client, path)).text)
    assert not old.words - new.words, old.words - new.words
    assert not old.links - new.links, old.links - new.links
    assert old.ids == new.ids
    it = iter(new.fields)
    assert all(f in it for f in old.fields), "a form field, button or option changed or moved"
    assert old.head == new.head
    assert old.scripts == new.scripts and old.data == new.data  # JSON-LD, config, glossary, titles
    assert new.styles == 0  # the CSP allows no inline style element
    for img in new.imgs:
        assert img.get("alt") == "" and img.get("width") and img.get("height"), img


def picture_dir(tmp_path, monkeypatch, *names):
    src = next((look.ASSETS / "img").glob("s-network-300*.webp"))
    big = next((look.ASSETS / "img").glob("s-network-560*.webp"))
    d = tmp_path / "img"
    d.mkdir()
    for n in names:
        shutil.copy(src, d / f"{n}-300.abc.webp")
        shutil.copy(big, d / f"{n}-560.abc.webp")
    monkeypatch.setattr(look, "PICTURE_DIR", d)


async def test_missing_pictures_leave_a_clean_page(client, monkeypatch, tmp_path):
    picture_dir(tmp_path, monkeypatch)
    mode(monkeypatch, "on")
    for path in PAGES:
        t = (await fetch(client, path)).text
        assert "<img" not in t and "v6-shot" not in t and "v6-gpic" not in t and "has-pic" not in t, path


async def test_every_group_shows_its_picture_once_the_files_exist(client, monkeypatch, tmp_path):
    picture_dir(tmp_path, monkeypatch, "s-tools", "s-mail", "s-dns", "s-web", "s-network", "s-wallet", "s-vps")
    mode(monkeypatch, "on")
    hub = (await fetch(client, "/tools/")).text
    for name in ("s-tools", "s-mail", "s-dns", "s-web", "s-network", "s-wallet", "s-vps"):
        assert f"/img/{name}-300.abc.webp" in hub, name
    assert hub.count('class="v6-gpic"') == 4
    for t in TOOLS:
        name = look.GROUP_PICTURES[t["category"]]
        page = (await fetch(client, f"/tools/{t['slug']}")).text
        imgs = Page(page).imgs
        assert len(imgs) == 1 and f"/img/{name}-" in imgs[0]["src"], t["slug"]
        assert (imgs[0]["width"], imgs[0]["height"]) == ("300", "240") and "loading" not in imgs[0]
    for path in EMBEDS:
        assert "<img" not in (await fetch(client, path)).text


async def test_shipped_pictures_are_served_and_sized(client, monkeypatch):
    mode(monkeypatch, "on")
    imgs = Page((await fetch(client, "/tools/looking-glass")).text).imgs
    assert len(imgs) == 1 and (imgs[0]["width"], imgs[0]["height"]) == ("300", "240")
    r = await fetch(client, imgs[0]["src"])
    assert r.status_code == 200 and r.headers["content-type"] == "image/webp"
    assert r.headers["cache-control"] == "public, max-age=31536000, immutable"


async def test_stylesheet_is_self_hosted_and_every_file_exists(client, monkeypatch):
    mode(monkeypatch, "on")
    html = (await fetch(client, "/tools/")).text
    href = look.asset_url("look.css")
    assert f'href="{href}"' in html
    r = await fetch(client, href)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/css")
    urls = re.findall(r"url\(([^)]+)\)", r.text)
    assert len(urls) >= 3
    for u in urls:
        u = u.strip("\"'")
        assert "//" not in u and not u.startswith("data:")
        got = await fetch(client, look.asset_url(u))
        assert got.status_code == 200, u
    for pre in re.findall(r'rel="preload" as="font"[^>]*href="([^"]+)"', html):
        assert (await fetch(client, pre)).status_code == 200
    assert (look.ASSETS / "fonts" / "OFL.txt").read_text(encoding="utf-8").count("SIL OPEN FONT LICENSE") >= 1


def _block(css, start):
    """Text of the {...} block that opens at or after `start`."""
    i = css.index("{", start)
    depth = 0
    for j in range(i, len(css)):
        depth += {"{": 1, "}": -1}.get(css[j], 0)
        if depth == 0:
            return css[i + 1:j]
    raise AssertionError("unbalanced braces")


def test_motion_is_short_once_and_off_for_reduced_motion():
    css = re.sub(r"/\*.*?\*/", "", (look.ASSETS / "look.css").read_text(encoding="utf-8"), flags=re.S)
    assert "infinite" not in css
    for m in re.finditer(r"@keyframes [\w-]+", css):
        props = set(re.findall(r"([\w-]+)\s*:", _block(css, m.start())))
        assert props and props <= {"opacity", "transform", "stroke-dashoffset"}, props
    start = css.index("@media (prefers-reduced-motion: no-preference)")
    moving = _block(css, start)
    rest = css.replace(moving, "")
    assert re.search(r"animation:\s*v6-rise", moving) and "translateY(-3px)" in moving
    assert not re.search(r"(?<![\w-])(animation|transition)\s*:(?!\s*none)", rest)
    assert "@media (prefers-reduced-motion: reduce)" in css
    for seconds in re.findall(r"(\d*\.?\d+)s\b", moving):
        assert float(seconds) <= 1


async def test_look_files_do_not_change_todays_build_id():
    from app.main import BUILD, _compute_build
    assert _compute_build() == BUILD
    assert look.ASSETS.name == "static_v62" and not (ROOT / "app" / "static" / "v62").exists()
    tw = (ROOT / "tailwind.config.js").read_text()
    assert "templates_v62" not in tw and "static_v62" not in tw  # tools.css stays byte-identical


def test_compose_ships_the_look_as_preview_never_on():
    # Production shows today's pages; the new look needs ?look=v62. Going public is a separate decision.
    assert "TOOLS_UI_V62: ${TOOLS_UI_V62:-preview}" in (ROOT / "docker-compose.yml").read_text()


@pytest.mark.parametrize("pattern,kind", [("img/*.webp", "image/webp"), ("fonts/*.woff2", "font/woff2"), ("look.css", "text/css; charset=utf-8")])
async def test_look_files_name_their_type_without_a_system_type_list(client, monkeypatch, pattern, kind):
    # python:3.12-slim has no /etc/mime.types: webp and woff2 went out as text/plain on 24 Dec 2026.
    import starlette.responses
    mode(monkeypatch, "preview")
    monkeypatch.setattr(starlette.responses, "guess_type", lambda *a, **k: (None, None))
    files = sorted(look.ASSETS.glob(pattern))
    assert files
    for f in files:
        r = await client.get(look.asset_url(f.relative_to(look.ASSETS).as_posix()))
        assert r.status_code == 200 and r.headers["content-type"] == kind, f.name


def test_every_look_file_has_a_known_type():
    assert {f.suffix for f in look.ASSETS.rglob("*") if f.is_file()} <= set(look.FILE_TYPES)

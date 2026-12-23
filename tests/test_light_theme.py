"""BookMyHost light theme: tokens, no automatic dark palette, brand header."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "assets" / "tools.css").read_text()
SHELL = (ROOT / "app" / "templates" / "shell.html").read_text()
JS = (ROOT / "app" / "static" / "js" / "shell.js").read_text()
HEAD = (ROOT / "app" / "templates" / "_head.html").read_text()


def test_light_tokens_present():
    low = CSS.lower()
    assert "#fcf8f1" in low and "#c2410c" in low
    assert "#2f5bff" not in low


def test_no_automatic_dark_palette():
    assert "prefers-color-scheme: dark" not in CSS
    assert "prefers-color-scheme" not in JS
    assert 'content="light"' in HEAD


def test_dark_navy_gone_from_default_tokens():
    root_block = CSS.split("@layer base {", 1)[1].split("html { -webkit", 1)[0]
    default = root_block.split(':root[data-theme="dark"]')[0]
    assert "#0a0f1d" not in default and "#111a2e" not in default


def test_header_brand_and_nav():
    assert "Toolbox" in SHELL and "M16 3.9 26.8 10v12L16 28.1 5.2 22V10z" in SHELL
    for p in ("/build", "/pricing", "/contact", "/guides"):
        assert f'href="https://bookmyhost.com{p}"' in SHELL

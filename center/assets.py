import base64
from pathlib import Path

_STATIC_DIR = Path(__file__).resolve().parent / "static"
SITE_ICON_SVG = (_STATIC_DIR / "icon.svg").read_text(encoding="utf-8")
SITE_ICON_ICO = (_STATIC_DIR / "icon.ico").read_bytes()
HTML = (_STATIC_DIR / "index.html").read_text(encoding="utf-8")
CSS = (_STATIC_DIR / "app.css").read_text(encoding="utf-8")
JS = (_STATIC_DIR / "app.js").read_text(encoding="utf-8")

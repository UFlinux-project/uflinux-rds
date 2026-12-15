"""Generate localized, CSP-compatible HTML and a table of dynamic labels."""
import gettext
import html
import io
import json
from pathlib import Path
import re
import subprocess
import sys

here = Path(__file__).resolve().parent
root = here.parents[1]
templates = {p.stem: p.read_text() for p in (root / "gateway/templates").glob("*.html")}
labels = re.compile(r'(?<=>)([^<>\n]+)(?=<)|(?<=title=")([^"]+)(?=")')
sources = ["web/src/console.rs", "web/src/error.rs", "gateway/assets/login.js",
           "scripts/build-wasm.sh", "gateway/src/http.rs"]
dynamic = set()
for file in sources:
    text = (root / file).read_text().split("#[cfg(test)]")[0]
    for msg in re.findall(r'"([^"\n\\]+)"', text):
        if re.match(r"[A-Z][a-z-]+ ", msg) or msg.startswith(("clipboard ", "remote clipboard ", "ctrl-alt-del ")):
            dynamic.add(msg)
dynamic.update(["connected", "disconnected", "connecting"])
if sys.argv[1] == "extract":
    for msg in sorted(dynamic | {m.group().strip() for t in templates.values()
                                for m in labels.finditer(t)}):
        if msg and msg not in ("UFlinux", "."):
            print("_(" + json.dumps(msg, ensure_ascii=False) + ")")
    sys.exit()

out = Path(sys.argv[1])
locales = json.loads((here / "locales.json").read_text())
rows = []
for locale, metadata in locales.items():
    if locale == "en":
        continue
    po = here / f"{locale}.po"
    catalog = gettext.GNUTranslations(io.BytesIO(subprocess.check_output(
        ["msgfmt", "--check", "-o", "-", po])))
    parent = locale.split("_")[0] if "_" in locale and locale not in {
        "az_IR", "zh_CN", "zh_HK", "zh_TW",
    } else {"ca@valencia": "ca", "sr@ije": "sr", "zh_HK": "zh_TW"}.get(locale)
    if parent and (here / f"{parent}.po").is_file():
        catalog.add_fallback(gettext.GNUTranslations(io.BytesIO(subprocess.check_output(
            ["msgfmt", "-o", "-", here / f"{parent}.po"]))))
    code = metadata["tag"]
    for name, template in templates.items():
        def replace(m):
            msg = m.group().strip()
            return html.escape(catalog.gettext(msg)) if msg else m.group()
        page = labels.sub(replace, template)
        data = html.escape(json.dumps({k: catalog.gettext(k) for k in sorted(dynamic)}, ensure_ascii=False))
        page = page.replace('lang="en"', f'lang="{code}" dir="{metadata["dir"]}" data-messages="{data}"')
        (out / f"{name}-{code}.html").write_text(page)
    rows.append(f'("{code}", include_str!("login-{code}.html"), include_str!("session-{code}.html")),')
(out / "pages.rs").write_text("&[\n" + "\n".join(rows) + "\n]\n")

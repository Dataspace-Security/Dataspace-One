#!/usr/bin/env python3
"""Check the generated docs site for broken internal links.

Run after build_docs.py: python3 web/site/check_docs_links.py

Every href and src in web/site/docs/**/index.html that points inside the site
(a path starting with "/", or a relative one) must name a file that exists
under web/site, and a "#fragment" on a docs page must name an id on that
page. External links (http, https, mailto) are not fetched. The navigation
in site-assets/docs.js and the docs list in llms.txt are checked too.
Exits 1 and lists every broken link if there is one.
"""

import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, unquote

SITE = Path(__file__).resolve().parent
DOCS = SITE / "docs"
ORIGIN = "https://one.dataspacesecurity.com"


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "id" and value:
                self.ids.add(value)
            if name in ("href", "src") and value:
                self.links.append(value)


def parse(path, cache={}):
    if path not in cache:
        p = Links()
        p.feed(path.read_text(encoding="utf-8"))
        cache[path] = p
    return cache[path]


def target_file(page, href):
    """The file under SITE an internal href names, or None for external."""
    parts = urlsplit(href)
    if parts.scheme in ("http", "https"):
        if not href.startswith(ORIGIN):
            return None, None
        path = parts.path
    elif parts.scheme:
        return None, None
    else:
        path = parts.path
    frag = unquote(parts.fragment)
    if not path:
        return page, frag
    if path.startswith("/"):
        f = SITE / unquote(path).lstrip("/")
    else:
        f = (page.parent / unquote(path)).resolve()
    if path.endswith("/") or f.is_dir():
        f = f / "index.html"
    return f, frag


def main():
    broken = []
    pages = sorted(DOCS.rglob("index.html"))
    for page in pages:
        for href in parse(page).links:
            f, frag = target_file(page, href)
            if f is None:
                continue
            if not f.exists():
                broken.append(f"{page.relative_to(SITE)}: {href} (no such file)")
                continue
            if frag and f.suffix == ".html" and f.is_relative_to(DOCS):
                if frag not in parse(f).ids:
                    broken.append(f"{page.relative_to(SITE)}: {href} (no #{frag} on that page)")

    js = (SITE / "site-assets" / "docs.js").read_text()
    m = re.search(r"var NAV = (\[[\s\S]*?\]);", js)
    if not m:
        broken.append("site-assets/docs.js: NAV block not found")
    else:
        for group in json.loads(m.group(1)):
            for _title, href in group["items"]:
                f, _ = target_file(DOCS / "index.html", href)
                if f is not None and not f.exists():
                    broken.append(f"site-assets/docs.js NAV: {href}")

    for href in re.findall(r"\]\((https://[^)]+)\)", (SITE / "llms.txt").read_text()):
        f, _ = target_file(DOCS / "index.html", href)
        if f is not None and not f.exists():
            broken.append(f"llms.txt: {href}")

    if broken:
        print(f"{len(broken)} broken link(s):")
        for b in broken:
            print("  " + b)
        return 1
    print(f"checked {len(pages)} docs pages: no broken internal links")
    return 0


if __name__ == "__main__":
    sys.exit(main())

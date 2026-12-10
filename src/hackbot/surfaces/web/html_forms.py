"""Deterministic stdlib HTML form, input, hidden-field, CSRF, and link extractor (`surfaces/web/html_forms.py`)."""

from __future__ import annotations

import json
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from hackbot.core.paths import SafePathError, safe_read_text, safe_write_text


class _FormAndLinkParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.base_host = (urlparse(base_url).hostname or "").lower()
        self.title = ""
        self._in_title = False
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.meta_csrf: list[dict[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self._cur_form: dict[str, Any] | None = None
        self._cur_select: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t == "meta":
            name = amap.get("name", "")
            if "csrf" in name.lower() or "xsrf" in name.lower():
                self.meta_csrf.append({"name": name, "content": amap.get("content", "")[:120]})
        elif t == "a":
            href = amap.get("href", "").strip()
            if href and not href.startswith(("#", "mailto:", "javascript:", "tel:")):
                full = urljoin(self.base_url, href)
                pu = urlparse(full)
                if pu.scheme in ("http", "https") and (pu.hostname or "").lower() == self.base_host:
                    if full not in self.links:
                        self.links.append(full)
        elif t == "script":
            src = amap.get("src", "").strip()
            if src:
                full = urljoin(self.base_url, src)
                if full not in self.scripts:
                    self.scripts.append(full)
        elif t == "form":
            raw_action = amap.get("action", "").strip()
            action_url = urljoin(self.base_url, raw_action) if raw_action else self.base_url
            ap = urlparse(action_url)
            self._cur_form = {
                "page_url": self.base_url,
                "action": action_url,
                "action_path": ap.path or "/",
                "method": (amap.get("method", "GET").strip() or "GET").upper(),
                "enctype": amap.get("enctype", "application/x-www-form-urlencoded").strip() or "application/x-www-form-urlencoded",
                "id": amap.get("id", "").strip() or None,
                "name": amap.get("name", "").strip() or None,
                "fields": [],
                "hidden_fields": [],
                "csrf_fields": [],
            }
        elif self._cur_form is not None:
            if t == "input":
                fname = amap.get("name", "").strip()
                ftype = (amap.get("type", "text").strip() or "text").lower()
                if fname:
                    entry: dict[str, Any] = {
                        "name": fname,
                        "type": ftype,
                        "required": "required" in amap,
                    }
                    if ftype == "hidden":
                        entry["value_preview"] = amap.get("value", "")[:80]
                        if fname not in self._cur_form["hidden_fields"]:
                            self._cur_form["hidden_fields"].append(fname)
                    elif amap.get("placeholder"):
                        entry["placeholder"] = amap["placeholder"][:80]
                    if any(tok in fname.lower() for tok in ("csrf", "xsrf", "authenticity_token")):
                        if fname not in self._cur_form["csrf_fields"]:
                            self._cur_form["csrf_fields"].append(fname)
                    self._cur_form["fields"].append(entry)
            elif t == "textarea":
                fname = amap.get("name", "").strip()
                if fname:
                    self._cur_form["fields"].append({"name": fname, "type": "textarea", "required": "required" in amap})
            elif t == "select":
                fname = amap.get("name", "").strip()
                if fname:
                    self._cur_select = {"name": fname, "type": "select", "required": "required" in amap, "options": []}
                    self._cur_form["fields"].append(self._cur_select)
            elif t == "option" and self._cur_select is not None:
                val = amap.get("value", "").strip()
                if val and len(self._cur_select["options"]) < 20 and val not in self._cur_select["options"]:
                    self._cur_select["options"].append(val[:60])

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "select":
            self._cur_select = None
        elif t == "form" and self._cur_form is not None:
            self.forms.append(self._cur_form)
            self._cur_form = None
            self._cur_select = None

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title) < 200:
            self.title += data


def extract_forms_and_links(base_url: str, html_text: str) -> dict[str, Any]:
    """Parse HTML to extract forms, inputs, hidden/CSRF fields, same-origin links, scripts, and title."""
    p = _FormAndLinkParser(base_url)
    try:
        p.feed(html_text or "")
        p.close()
    except Exception:
        pass
    return {
        "title": " ".join(p.title.split())[:160],
        "forms": p.forms,
        "links": p.links,
        "scripts": p.scripts,
        "meta_csrf": p.meta_csrf,
    }


def merge_forms(existing: list[dict[str, Any]], new_forms: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate forms by `(method, action_path, tuple(field names))` while preserving discovery order."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()
    for f in [*existing, *new_forms]:
        if not isinstance(f, dict):
            continue
        method = str(f.get("method") or "GET").upper()
        ap = str(f.get("action_path") or "/")
        fnames = tuple(sorted(str(x.get("name") or "") for x in (f.get("fields") or []) if isinstance(x, dict)))
        key = (method, ap, fnames)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def write_forms_artifact(shared_dir: Path, forms: list[dict[str, Any]]) -> Path:
    """Persist deduplicated forms into `<shared>/site-repo/api/forms.json`."""
    shared_dir.mkdir(parents=True, exist_ok=True)
    dest = shared_dir / "site-repo" / "api" / "forms.json"
    existing: list[dict[str, Any]] = []
    try:
        loaded = json.loads(safe_read_text(shared_dir, dest, encoding="utf-8", errors="replace"))
        if isinstance(loaded, dict) and isinstance(loaded.get("forms"), list):
            existing = loaded["forms"]
    except (FileNotFoundError, ValueError):
        existing = []
    except SafePathError:
        raise
    except OSError:
        existing = []
    merged = merge_forms(existing, forms)
    return safe_write_text(
        shared_dir,
        dest,
        json.dumps({"count": len(merged), "forms": merged}, indent=2, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )


def read_forms_artifact(shared_dir: Path) -> list[dict[str, Any]]:
    dest = shared_dir / "site-repo" / "api" / "forms.json"
    if not shared_dir.is_dir():
        return []
    try:
        loaded = json.loads(safe_read_text(shared_dir, dest, encoding="utf-8", errors="replace"))
        if isinstance(loaded, dict) and isinstance(loaded.get("forms"), list):
            return [x for x in loaded["forms"] if isinstance(x, dict)]
    except (OSError, ValueError):
        pass
    return []

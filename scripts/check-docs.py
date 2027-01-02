#!/usr/bin/env python3
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
"""Verify built Zensical documentation output, Diátaxis audience boundaries, and link hygiene.

Run after `python -m zensical build --clean --strict` locally or in CI to catch:
  1. Missing nav pages declared in `zensical.toml` from `site/`.
  2. Excluded internal/historical paths from `zensical.toml` leaking into `site/`.
  3. Markdown links escaping `docs/` (outside published site root).
  4. Diátaxis audience violations (Using pages linking into `development/`, or
     living pages missing from their reader's nav tab in `zensical.toml`).
  5. Broken relative or root-relative `.html` links and `#anchor` fragments in `site/`.
"""

import argparse
import html.parser
import os
import posixpath
import re
import sys
import tomllib
import urllib.parse
from pathlib import Path
from typing import Any

USING_PREFIXES = ("tutorials/", "how-to/", "reference/", "explanation/")
DEVELOPING_PREFIX = "development/"

INLINE_LINK_RE = re.compile(r"\]\(\s*<?([^)\s>]+)")
DEF_LINK_RE = re.compile(
    r"^ {0,3}\[[^\]\n]+\]:[ \t]*<?(\S+?)>?[ \t]*(?:[\"'(].*)?$", re.MULTILINE
)
FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
SPAN_OR_COMMENT_RE = re.compile(
    r"<!--.*?-->|(?<![`\\])(`+)(?!`)(?:(?!\n[ \t]*\n).)+?(?<!`)\1(?!`)",
    re.DOTALL,
)


def _without_code(text: str) -> str:
    """Blank out fenced code blocks, inline code spans, and HTML comments while preserving newlines."""
    lines: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        match = FENCE_RE.match(line)
        if fence is None:
            if match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
                fence = match.group(1)
                lines.append("")
            else:
                lines.append(line)
            continue
        closes = (
            match is not None
            and match.group(1)[0] == fence[0]
            and len(match.group(1)) >= len(fence)
            and not match.group(2).strip()
        )
        if closes:
            fence = None
        lines.append("")
    return SPAN_OR_COMMENT_RE.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group(0)), "\n".join(lines)
    )


class _PageIndex(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        element_id = attr_map.get("id")
        if element_id:
            self.ids.add(element_id)
        if tag == "a":
            href = attr_map.get("href")
            if href:
                self.hrefs.append(href)


def _extract_nav_md_paths(nav: Any) -> list[str]:
    paths: list[str] = []
    if isinstance(nav, str):
        if nav.endswith(".md"):
            paths.append(nav)
    elif isinstance(nav, list):
        for item in nav:
            paths.extend(_extract_nav_md_paths(item))
    elif isinstance(nav, dict):
        for value in nav.values():
            paths.extend(_extract_nav_md_paths(value))
    return paths


def _extract_nav_groups(nav: Any) -> tuple[set[str], set[str]]:
    """Return (using_pages, developing_pages) when two reader tabs exist."""
    using: set[str] = set()
    developing: set[str] = set()
    if not isinstance(nav, list):
        return using, developing
    for entry in nav:
        pages = set(_extract_nav_md_paths(entry))
        if "index.md" in pages:
            using |= pages
        elif "development/index.md" in pages:
            developing |= pages
    return using, developing


def _md_to_html_path(md_rel: str, use_directory_urls: bool) -> str:
    stem = md_rel[:-3] if md_rel.endswith(".md") else md_rel
    if not use_directory_urls or stem == "index" or stem.endswith("/index"):
        return f"{stem}.html"
    return f"{stem}/index.html"


def _parse_exclude_docs(raw: str) -> tuple[set[str], set[str]]:
    excluded_dirs: set[str] = set()
    excluded_files: set[str] = set()
    for line in raw.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry.endswith("/"):
            excluded_dirs.add(entry.rstrip("/"))
        else:
            excluded_files.add(entry)
    return excluded_dirs, excluded_files


def _load_config(
    config_path: Path,
) -> tuple[str, list[str], set[str], set[str], set[str], set[str]]:
    data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    project = data.get("project", {})

    site_url = project.get("site_url", "")
    base_path = urllib.parse.urlsplit(site_url).path if site_url else "/"
    if not base_path:
        base_path = "/"
    if not base_path.endswith("/"):
        base_path += "/"

    use_directory_urls = bool(project.get("use_directory_urls", True))
    nav = project.get("nav", [])
    nav_md = list(dict.fromkeys(_extract_nav_md_paths(nav)))
    expected_html = [_md_to_html_path(md_rel, use_directory_urls) for md_rel in nav_md]
    using_nav, dev_nav = _extract_nav_groups(nav)
    excluded_dirs, excluded_files = _parse_exclude_docs(
        project.get("exclude_docs", "")
    )
    return base_path, expected_html, excluded_dirs, excluded_files, using_nav, dev_nav


def _iter_published_markdown(
    docs_dir: Path, excluded_dirs: set[str], excluded_files: set[str]
) -> list[Path]:
    published: list[Path] = []
    for path in sorted(docs_dir.rglob("*.md")):
        rel_parts = path.relative_to(docs_dir).parts
        if any(part in excluded_dirs for part in rel_parts[:-1]):
            continue
        if path.name in excluded_files or "/".join(rel_parts) in excluded_files:
            continue
        published.append(path)
    return published


def _is_using_page(rel_posix: str) -> bool:
    return rel_posix == "index.md" or rel_posix.startswith(USING_PREFIXES)


def check_docs(docs_dir: Path, site_dir: Path, config_path: Path) -> list[str]:
    errors: list[str] = []

    if not config_path.is_file():
        return [f"config file not found: {config_path}"]
    if not docs_dir.is_dir():
        return [f"docs directory not found: {docs_dir}"]
    if not site_dir.is_dir():
        return [f"site directory not found: {site_dir} (run zensical build first)"]

    (
        site_base_path,
        expected_html,
        excluded_dirs,
        excluded_files,
        using_nav,
        dev_nav,
    ) = _load_config(config_path)

    for rel_html in expected_html:
        html_path = site_dir / rel_html
        if not html_path.is_file():
            errors.append(f"missing expected built page: {rel_html}")

    excluded_site_names = set(excluded_files)
    for name in excluded_files:
        if name.endswith(".md"):
            excluded_site_names.add(f"{name[:-3]}.html")

    for path in sorted(site_dir.rglob("*")):
        rel_parts = path.relative_to(site_dir).parts
        rel_posix = "/".join(rel_parts)
        if path.is_dir() and path.name in excluded_dirs:
            errors.append(f"excluded directory leaked into site output: {rel_posix}")
        elif path.is_file() and (
            path.name in excluded_site_names or rel_posix in excluded_site_names
        ):
            errors.append(f"excluded file leaked into site output: {rel_posix}")

    published_md = _iter_published_markdown(docs_dir, excluded_dirs, excluded_files)
    two_halves = bool(using_nav and dev_nav)

    for md_path in published_md:
        rel_posix = md_path.relative_to(docs_dir).as_posix()

        if two_halves:
            if _is_using_page(rel_posix) and rel_posix not in using_nav:
                errors.append(f"{rel_posix}: living using page is missing from nav")
            elif rel_posix.startswith(DEVELOPING_PREFIX) and rel_posix in using_nav:
                errors.append(
                    f"{rel_posix}: developing page is listed in the using nav group"
                )
            elif rel_posix.startswith(DEVELOPING_PREFIX) and rel_posix not in dev_nav:
                errors.append(
                    f"{rel_posix}: living developing page is missing from nav"
                )

        stripped = _without_code(md_path.read_text(encoding="utf-8"))
        targets = [(m.start(1), m.group(1)) for m in INLINE_LINK_RE.finditer(stripped)]
        targets += [(m.start(1), m.group(1)) for m in DEF_LINK_RE.finditer(stripped)]
        for offset, target in sorted(targets):
            if "://" in target or target.startswith(("#", "mailto:", "//")):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            line_no = stripped.count("\n", 0, offset) + 1
            if path_part.startswith("/"):
                resolved = posixpath.normpath(path_part.lstrip("/"))
            else:
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(rel_posix), path_part)
                )
            if resolved == ".." or resolved.startswith("../"):
                errors.append(
                    f"{rel_posix}:{line_no}: parent-escaping Markdown link {target}"
                )
            elif _is_using_page(rel_posix) and (
                resolved == DEVELOPING_PREFIX.rstrip("/")
                or resolved.startswith(DEVELOPING_PREFIX)
            ):
                errors.append(
                    f"{rel_posix}:{line_no}: using page links into development/: {target}"
                )

    pages: dict[str, _PageIndex] = {}
    for html_path in sorted(site_dir.rglob("*.html")):
        rel_key = html_path.relative_to(site_dir).as_posix()
        parser = _PageIndex()
        parser.feed(html_path.read_text(encoding="utf-8"))
        pages[rel_key] = parser

    for page_key, index in pages.items():
        page_dir = posixpath.dirname(page_key)
        for href in index.hrefs:
            parsed = urllib.parse.urlsplit(href)
            if parsed.scheme in {"http", "https", "mailto", "javascript", "data"}:
                continue
            if parsed.netloc:
                continue
            if parsed.path:
                if parsed.path.startswith("/"):
                    if site_base_path != "/" and not parsed.path.startswith(
                        site_base_path
                    ):
                        errors.append(
                            f"{page_key}: root-relative link outside {site_base_path}: {href}"
                        )
                        continue
                    rel_target = parsed.path[len(site_base_path) :]
                    resolved = posixpath.normpath(rel_target)
                else:
                    resolved = posixpath.normpath(
                        posixpath.join(page_dir, parsed.path)
                    )
                if not resolved.endswith(".html"):
                    continue
                target_key = resolved
            else:
                target_key = page_key
            if target_key not in pages:
                errors.append(f"{page_key}: broken internal link {href}")
            elif (
                parsed.fragment
                and urllib.parse.unquote(parsed.fragment) not in pages[target_key].ids
            ):
                errors.append(f"{page_key}: broken internal anchor {href}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Zensical site output, Diátaxis audience boundaries, and link hygiene."
    )
    parser.add_argument(
        "--docs-dir",
        type=Path,
        default=Path("docs"),
        help="Path to the Markdown docs directory (default: docs).",
    )
    parser.add_argument(
        "--site-dir",
        type=Path,
        default=Path("site"),
        help="Path to the built Zensical site directory (default: site).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("zensical.toml"),
        help="Path to zensical.toml (default: zensical.toml).",
    )
    args = parser.parse_args(argv)

    errors = check_docs(args.docs_dir, args.site_dir, args.config)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    _, expected_html, _, _, _, _ = _load_config(args.config)
    print(
        f"OK: verified {len(expected_html)} expected pages, exclusions, "
        f"audience boundaries, Markdown links, and internal HTML anchors in {args.site_dir}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

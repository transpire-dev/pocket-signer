#!/usr/bin/env python3
# Copyright 2027 Gavin Carothers
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/check-docs.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-docs.py"

DEFAULT_PAGES = (
    "index",
    "quickstart",
    "macos",
    "certificates",
    "push",
    "security",
    "simulator",
    "extensions",
    "ios",
    "releasing",
)


class CheckDocsTest(unittest.TestCase):
    def _make_valid_fixture(
        self,
        root: Path,
        pages: tuple[str, ...] = DEFAULT_PAGES,
        site_url: str = "https://pocket-signer.readthedocs.io/en/latest/",
        exclude_docs: str = "superpowers/\nrequirements.txt\ndesign.md\n",
    ) -> tuple[Path, Path, Path]:
        docs = root / "docs"
        site = root / "site"
        docs.mkdir()
        site.mkdir()
        nav_entries = ",\n".join(f'  "{p}.md"' for p in pages)
        config = root / "zensical.toml"
        config.write_text(
            f'[project]\n'
            f'site_url = "{site_url}"\n'
            f'use_directory_urls = false\n'
            f'exclude_docs = """\n{exclude_docs}"""\n'
            f'nav = [\n{nav_entries}\n]\n',
            encoding="utf-8",
        )
        for page in pages:
            (docs / f"{page}.md").write_text(
                f"# {page}\n\nSee [home](index.md).\n", encoding="utf-8"
            )
            (site / f"{page}.html").write_text(
                f'<html><body><h1 id="{page}">{page}</h1>'
                f'<a href="index.html#index">Home</a></body></html>',
                encoding="utf-8",
            )
        # Historical/excluded docs may exist in docs/ but must not exist in site/.
        (docs / "design.md").write_text("Old link [repo](../README.md)\n", encoding="utf-8")
        (docs / "superpowers").mkdir()
        (docs / "superpowers" / "spec.md").write_text("[x](../README.md)\n", encoding="utf-8")
        return docs, site, config

    def _run(
        self, docs: Path, site: Path, config: Path
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--docs-dir",
                str(docs),
                "--site-dir",
                str(site),
                "--config",
                str(config),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_passes_on_valid_docs_and_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            result = self._run(docs, site, config)
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertIn("OK:", result.stdout)

    def test_fails_when_expected_page_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (site / "push.html").unlink()
            result = self._run(docs, site, config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("push.html", result.stderr)

    def test_fails_when_excluded_path_leaks_into_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (site / "design.html").write_text("leaked", encoding="utf-8")
            result = self._run(docs, site, config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("design.html", result.stderr)

    def test_fails_on_parent_escaping_markdown_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (docs / "extensions.md").write_text(
                "Broken [source](../internal/inspect/ssh.go)\n", encoding="utf-8"
            )
            result = self._run(docs, site, config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("extensions.md", result.stderr)
            self.assertIn("../internal/inspect/ssh.go", result.stderr)

    def test_fails_on_broken_internal_anchor_in_site_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (site / "quickstart.html").write_text(
                '<html><body><a href="macos.html#does-not-exist">macOS</a></body></html>',
                encoding="utf-8",
            )
            result = self._run(docs, site, config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("macos.html#does-not-exist", result.stderr)

    def test_resolves_site_url_prefixed_links_on_404_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (site / "404.html").write_text(
                '<html><body><a href="/en/latest/index.html#index">Home</a></body></html>',
                encoding="utf-8",
            )
            ok = self._run(docs, site, config)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)

            (site / "404.html").write_text(
                '<html><body><a href="/en/latest/missing.html">Missing</a></body></html>',
                encoding="utf-8",
            )
            bad = self._run(docs, site, config)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("/en/latest/missing.html", bad.stderr)

    def test_fails_on_root_relative_link_outside_site_base_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            docs, site, config = self._make_valid_fixture(Path(tmp))
            (site / "404.html").write_text(
                '<html><body><a href="/index.html">Wrong prefix</a></body></html>',
                encoding="utf-8",
            )
            result = self._run(docs, site, config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("/index.html", result.stderr)

    def test_fails_when_config_file_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs, site, _ = self._make_valid_fixture(root)
            missing_config = root / "does-not-exist.toml"
            result = self._run(docs, site, missing_config)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("does-not-exist.toml", result.stderr)

    def test_derives_expected_pages_and_exclusions_from_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs, site, config = self._make_valid_fixture(
                root,
                pages=("index", "custom"),
                exclude_docs="drafts/\nnotes.md\n",
            )
            # Excluded markdown at nested depth should not trigger parent-link errors.
            (docs / "sub").mkdir()
            (docs / "sub" / "notes.md").write_text("[x](../README.md)\n", encoding="utf-8")
            (docs / "drafts").mkdir()
            (docs / "drafts" / "wip.md").write_text("[x](../README.md)\n", encoding="utf-8")
            # Remove unused default fixture files that are not in this custom config's exclusions.
            (docs / "design.md").unlink()
            (docs / "superpowers" / "spec.md").unlink()
            (docs / "superpowers").rmdir()

            ok = self._run(docs, site, config)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)

            # Missing custom nav page must fail.
            (site / "custom.html").unlink()
            missing_page = self._run(docs, site, config)
            self.assertNotEqual(missing_page.returncode, 0)
            self.assertIn("custom.html", missing_page.stderr)
            (site / "custom.html").write_text(
                '<html><body><h1 id="custom">custom</h1></body></html>',
                encoding="utf-8",
            )

            # Nested leaked excluded file must fail.
            (site / "sub").mkdir()
            (site / "sub" / "notes.html").write_text("leaked", encoding="utf-8")
            leaked = self._run(docs, site, config)
            self.assertNotEqual(leaked.returncode, 0)
            self.assertIn("sub/notes.html", leaked.stderr)

    def test_enforces_using_and_developing_audience_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs"
            site = root / "site"
            for d in [
                docs / "how-to",
                docs / "explanation",
                docs / "development" / "how-to",
                site / "how-to",
                site / "explanation",
                site / "development" / "how-to",
            ]:
                d.mkdir(parents=True, exist_ok=True)

            config = root / "zensical.toml"
            config.write_text(
                '[project]\n'
                'site_url = "https://pocket-signer.readthedocs.io/en/latest/"\n'
                'use_directory_urls = false\n'
                'exclude_docs = "superpowers/\\ndesign.md\\n"\n'
                'nav = [\n'
                '  {"Using Pocket Signer" = [\n'
                '    {"Home" = "index.md"},\n'
                '    {"How-to guides" = [{"Set up" = "how-to/setup.md"}]},\n'
                '    {"Explanation" = [{"Security" = "explanation/security.md"}]},\n'
                '  ]},\n'
                '  {"Developing Pocket Signer" = [\n'
                '    "development/index.md",\n'
                '    {"How-to guides" = [{"Build" = "development/how-to/build.md"}]},\n'
                '    {"Explanation" = [{"Security" = "explanation/security.md"}]},\n'
                '  ]},\n'
                ']\n',
                encoding="utf-8",
            )
            for rel in [
                "index",
                "how-to/setup",
                "explanation/security",
                "development/index",
                "development/how-to/build",
            ]:
                body = f"# {rel}\n"
                if rel == "how-to/setup":
                    body = "# setup\n\nSee [security](../explanation/security.md).\n"
                (docs / f"{rel}.md").write_text(body, encoding="utf-8")
                (site / f"{rel}.html").write_text(
                    f'<html><body><h1 id="top">{rel}</h1></body></html>',
                    encoding="utf-8",
                )

            ok = self._run(docs, site, config)
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)

            # A using page linking into development/ must fail.
            (docs / "how-to" / "setup.md").write_text(
                "See [build](../development/how-to/build.md)\n", encoding="utf-8"
            )
            bad_link = self._run(docs, site, config)
            self.assertNotEqual(bad_link.returncode, 0)
            self.assertIn("development/how-to/build.md", bad_link.stderr)
            (docs / "how-to" / "setup.md").write_text("# setup\n", encoding="utf-8")

            # A living page omitted from nav must fail.
            (docs / "how-to" / "unlisted.md").write_text("# unlisted\n", encoding="utf-8")
            unlisted = self._run(docs, site, config)
            self.assertNotEqual(unlisted.returncode, 0)
            self.assertIn("how-to/unlisted.md", unlisted.stderr)


if __name__ == "__main__":
    unittest.main()

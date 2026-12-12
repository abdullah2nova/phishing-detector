"""Release metadata: one version, the same everywhere, visible on a running instance (docs/RELEASE_CHECKLIST.md)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from test_observability import MetricsConfig, sample, scrape

from app import create_app
from app.version import VERSION_FILE, VERSION_PATTERN, __version__, read_version

PROJECT = Path(__file__).resolve().parent.parent


class TestReleaseVersion(unittest.TestCase):
    def test_the_version_file_holds_a_release_version(self) -> None:
        text = VERSION_FILE.read_text(encoding="utf-8")
        self.assertEqual(text, text.strip() + "\n", "one line, no stray whitespace")
        self.assertRegex(text.strip(), VERSION_PATTERN)
        self.assertEqual(__version__, text.strip())

    def test_backend_and_console_carry_the_same_version(self) -> None:
        package = json.loads((PROJECT / "frontend" / "package.json").read_text(encoding="utf-8"))
        lock = json.loads((PROJECT / "frontend" / "package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(package["version"], __version__)
        self.assertEqual(lock["version"], __version__)
        self.assertEqual(lock["packages"][""]["version"], __version__)

    def test_the_api_image_ships_the_version_file(self) -> None:
        self.assertIn("!VERSION", (PROJECT / ".dockerignore").read_text(encoding="utf-8").splitlines())
        self.assertRegex((PROJECT / "Dockerfile").read_text(encoding="utf-8"), r"(?m)^COPY .*\bVERSION\b.* \./$")

    def test_anything_but_a_plain_release_version_reads_as_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "VERSION"
            self.assertEqual(read_version(path), "unknown")  # missing
            for good in ("1.0.0", "1.0.0-rc.1", "2.13.4-beta.12", "0.1.0-alpha.1"):
                path.write_text(good + "\n", encoding="utf-8")
                self.assertEqual(read_version(path), good)
            for bad in ("", "1.0", "v1.0.0", "1.0.0-rc", "1.0.0-rc.0", "01.0.0", "1.0.0+build.5",
                        '1.0.0"} 1\nphishguard_x{a="', "1.0.0-snapshot.1", "1.0.0 rc.1"):
                path.write_text(bad, encoding="utf-8")
                self.assertEqual(read_version(path), "unknown", repr(bad))

    def test_a_running_instance_reports_its_release_on_metrics(self) -> None:
        text = scrape(create_app(MetricsConfig).test_client())
        self.assertEqual(sample(text, "phishguard_build_info", version=__version__), 1.0)


if __name__ == "__main__":
    unittest.main()

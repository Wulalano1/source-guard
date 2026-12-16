"""Only synthetic, temporary files. No scanner installation or network required."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if os.name == "nt":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    import trivy_input as staging


@unittest.skipUnless(os.name == "nt", "Windows filesystem isolation")
class StagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "project"
        self.dest = base / "input"
        self.root.mkdir()
        self.dest.mkdir()

    def put(self, name, content=b"{}"):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(content)
        return path

    def test_manifests_source_and_config(self):
        names = ["api/composer.lock", "api/composer.json", "web/package-lock.json",
                 "app/package.json", "web/yarn.lock", "mobile/pnpm-lock.yaml", "go.mod",
                 "requirements-dev.txt", "Pipfile.lock", "pyproject.toml", "Dockerfile",
                 "Dockerfile.prod", "infra/app.tf", "infra/deployment.yaml", "ui/首页.tsx",
                 "src/service.PHP", "pom.xml", "src/App.kt", "Cargo.lock", "Gemfile.lock"]
        sample = "// 测试\r\n".encode()
        for name in names:
            self.put(name, sample)
        self.assertEqual(staging.validate_root(self.root), self.root)
        self.assertEqual(staging.stage(self.root, self.dest), {n: n for n in names})
        for name in names:
            self.assertEqual((self.dest / name).read_bytes(), sample)
            self.assertEqual((self.root / name).read_bytes(), sample)

    def test_excluded_paths_binaries_and_private_configuration(self):
        for name in [".git/main.js", ".github/workflows/action.yml", "vendor/file.php",
                     "node_modules/a/package.json", "E2E/b.test.js", "Tests/f.ts",
                     "Reports/some.js", "test.generated.ts", "API.d.ts", "a.min.js",
                     "credentials/app.yaml", "config.token.ts", "private-key.yml",
                     "Trivy.yaml", "trivy.yml", "trivy-secret.yaml", ".trivyignore",
                     "trivy-config.yaml", "trivyignore.yml", "auth.yml", "private.key.yaml",
                     "Dockerfile.exe", "Containerfile.zip", "Dockerfile.pem",
                     "passwords.yaml", "keys.pem", "auth.json", "service-account.yaml",
                     "config.env", "main.zip", "index.exe", "bin/app.dll", "other.jar",
                     "archive.tgz", "notes.md", "config.ini"]:
            self.put(name)
        for name, data in [("a.js", b"a\0b"), ("b.php", b"PK\x03\x04"),
                           ("c.ts", b"\xff\xfe"), ("d.py", b"MZ")]:
            self.put(name, data)
        self.assertEqual(staging.stage(self.root, self.dest), {})
        self.assertFalse(any(self.dest.iterdir()))

    def test_hardlinked_source_is_not_copied(self):
        unrelated = self.root.parent / "unrelated"
        unrelated.write_bytes(b"other")
        os.link(unrelated, self.root / "linked.ts")
        self.assertEqual(staging.stage(self.root, self.dest), {})
        self.assertFalse(any(self.dest.iterdir()))

    def test_reject_nonlocal_paths_before_opening(self):
        with patch.object(staging, "_open", side_effect=AssertionError("unexpected open")):
            for root in (r"\\server\share\folder", r"\\?\C:\folder", r"\\.\C:\device",
                         "C:\\", "relative/path", "C:relative", "C:/abc/../folder",
                         "D:/foo:stream", "D:/aux.txt"):
                with self.subTest(root=root), self.assertRaises(ValueError):
                    staging.validate_root(Path(root))
            with patch.object(staging, "_drive_type", return_value=4), self.assertRaises(ValueError):
                staging.validate_root(self.root)

    def test_reparse_and_cloud_items_not_traversed(self):
        self.put("linked/a.ts")
        self.put("cloud/file.yaml")
        self.put("other.ts")
        real = staging._attrs

        def attributes(path):
            if path.name == "linked":
                return 0x410
            if path.name == "cloud":
                return 0x400010
            self.assertNotIn(path.name, ("a.ts", "file.yaml"))
            return real(path)

        with patch.object(staging, "_attrs", side_effect=attributes):
            with self.assertRaises(ValueError):
                staging.validate_root(self.root / "linked")
            self.assertEqual(staging.stage(self.root, self.dest), {"other.ts": "other.ts"})

    def test_overlapping_or_populated_destination(self):
        nested = self.root / "tmp"
        nested.mkdir()
        for target in (self.root, self.root.parent, nested):
            with self.assertRaises(ValueError):
                staging.stage(self.root, target)
        marker = self.dest / "keep"
        marker.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            staging.stage(self.root, self.dest)
        self.assertEqual(marker.read_bytes(), b"keep")

    def test_limits_and_read_errors_do_not_report_empty_success(self):
        self.put("sample.py", b"pass")
        for key in ("MAX_FILE", "MAX_TOTAL", "MAX_FILES", "MAX_ENTRIES"):
            with patch.object(staging, key, 0), self.assertRaisesRegex(ValueError, "TRIVY_INPUT_LIMIT"):
                staging.stage(self.root, self.dest)
        with patch.object(staging.os, "scandir", side_effect=OSError("PRIVATE_MARKER")):
            with self.assertRaisesRegex(ValueError, "^TRIVY_INPUT_UNAVAILABLE$"):
                staging.stage(self.root, self.dest)


if __name__ == "__main__":
    unittest.main()

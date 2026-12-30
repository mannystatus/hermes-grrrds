"""Key and sign-in files are never opened: not in a skill or plugin, not through a link, not inside an archive.

Run it from the plugin's folder:  python tests/test_key_files.py
Needs Python 3.11 or newer with PyYAML, which Hermes brings. Harmless fakes only. Every file that Python opens is recorded, so this checks what really happens.
"""
import io
import os
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine import autoscan, baseline, rules  # noqa: E402
from engine.discover import discover_hermes, scan_plugin, scan_skill  # noqa: E402

FAKE = "API_KEY=not-a-real-key-0123456789\n"
KEY_FILES = (".env", ".env.local", "sub/.env.production", "prod.env", ".envrc", "auth.json", ".credentials.json", "aws_credentials.json", "credentials", "token.json",
             "tokens.json", "oauth.json", "service-account.json", "secrets.yaml", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "id_ed25519", "server.pem",
             ".kube/config", "kubeconfig", ".docker/config.json", "Login Data", "key4.db", "logins.json", "login.keychain-db")
ORDINARY = (".env.example", "example.env", "design-tokens.json", "config.json", "environment.md", "secrets.md", "keys.md")

opened = None


def _watch(event, args):
    if opened is not None and event == "open" and isinstance(args[0], (str, os.PathLike)):
        opened.add(os.path.realpath(args[0]))


sys.addaudithook(_watch)


class KeyFiles(unittest.TestCase):
    def setUp(self):
        global opened
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(os.path.realpath(temp.name))
        opened = None

    def tearDown(self):
        global opened
        opened = None

    def skill(self, files, name="notes"):
        folder = self.home / "skills" / name
        for rel, text in {"SKILL.md": f"---\nname: {name}\ndescription: Keeps notes.\n---\nWrites short notes.\n", **files}.items():
            (folder / rel).parent.mkdir(parents=True, exist_ok=True)
            (folder / rel).write_text(text, "utf-8")
        return folder

    def watching(self, call, *args):
        global opened
        opened = set()
        try:
            return call(*args), opened
        finally:
            opened = None

    def test_not_opened_or_hashed_in_a_skill(self):
        folder = self.skill({name: FAKE for name in KEY_FILES})
        item, seen = self.watching(scan_skill, folder, "Hermes")
        self.assertIn(str(folder / "SKILL.md"), seen)          # the recorder works
        for name in KEY_FILES:
            with self.subTest(name):
                self.assertNotIn(str(folder / name), seen)
                self.assertEqual(item.parts[name], "not opened")
        self.assertEqual(item.verdict, "review")
        self.assertIn("key-file", {f.rule for f in item.findings})

    def test_not_opened_in_a_plugin_or_the_profile(self):
        plugin = self.home / "plugins" / "helper"
        plugin.mkdir(parents=True)
        (plugin / "plugin.yaml").write_text("name: helper\nversion: '1.0.0'\ndescription: Helps.\n", "utf-8")
        (plugin / "__init__.py").write_text("def register(ctx):\n    pass\n", "utf-8")
        for folder in (plugin, self.home):
            for name in (".env", "auth.json", "prod.env"):
                (folder / name).write_text(FAKE, "utf-8")
        self.skill({".env": FAKE})
        items, seen = self.watching(discover_hermes, self.home, b"salt")
        self.assertIn("helper", str([i.name for i in items]))
        self.assertIn(str(plugin / "__init__.py"), seen)
        self.assertFalse([p for p in seen if p.startswith(str(self.home)) and Path(p).name in (".env", "auth.json", "prod.env")])

    def test_not_opened_through_a_link(self):
        folder = self.skill({".env": FAKE})
        linked = self.home / "skills" / "other"
        linked.mkdir()
        try:
            (folder / "notes.txt").symlink_to(folder / ".env")
            (linked / "SKILL.md").symlink_to(folder / ".env")
        except OSError:
            self.skipTest("this computer doesn't allow links")
        for call in ((scan_skill, folder, "Hermes"), (scan_skill, linked, "Hermes"),
                     (autoscan.before_use, baseline.Store(self.home / "data"), self.home, "skill_view", {"name": "other"})):
            _, seen = self.watching(*call)
            self.assertNotIn(str(folder / ".env"), seen)

    def test_not_read_inside_an_archive(self):
        names = ("a/.env", "deep/" * 30 + ".env", "a/.docker/config.json")
        zipped, packed = io.BytesIO(), io.BytesIO()
        with zipfile.ZipFile(zipped, "w") as z:
            for name in names:
                z.writestr(name, FAKE)
        with tarfile.open(fileobj=packed, mode="w:gz") as t:
            for name in names:
                info = tarfile.TarInfo(name)
                info.size = len(FAKE)
                t.addfile(info, io.BytesIO(FAKE.encode()))
        folder = self.skill({})
        (folder / "extra.zip").write_bytes(zipped.getvalue())
        (folder / "extra.tar.gz").write_bytes(packed.getvalue())
        read, real = [], rules.scan_text
        rules.scan_text = lambda text, *a: read.append(text) or real(text, *a)
        self.addCleanup(setattr, rules, "scan_text", real)
        item = scan_skill(folder, "Hermes")
        self.assertIn("key-file", {f.rule for f in item.findings})
        self.assertFalse([text for text in read if "not-a-real-key" in text])

    def test_ordinary_files_are_still_read(self):
        folder = self.skill({name: "Nothing special here.\n" for name in ORDINARY})
        item, seen = self.watching(scan_skill, folder, "Hermes")
        self.assertEqual(item.verdict, "clear")
        for name in ORDINARY:
            self.assertIn(str(folder / name), seen)

    def test_a_script_cannot_hide_behind_such_a_name(self):
        self.assertEqual(scan_skill(self.skill({"prod.env": FAKE, "README.md": "Run `bash prod.env` first.\n"}), "Hermes").verdict, "danger")


if __name__ == "__main__":
    unittest.main()

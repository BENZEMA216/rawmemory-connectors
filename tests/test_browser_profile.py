"""Offline contracts for the optional browser profile, separate from daemon releases."""

import json
import re
import unittest
from pathlib import Path

FOLDER = Path(__file__).resolve().parents[1] / "browser-plugins" / "public-timeline"


class BrowserProfileTest(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((FOLDER / "observer.json").read_text(encoding="utf-8"))
        self.fixture = (FOLDER / "fixture.html").read_text(encoding="utf-8")

    def test_routes_have_an_explicit_private_boundary(self):
        p = self.profile
        self.assertEqual(p["schema"], 1)
        self.assertEqual(p["hosts"][0], "x.com")
        self.assertIn("/home", p["routes"])
        self.assertIn("/i/bookmarks", p["routes"])
        self.assertEqual(p["permalink"], "/:user/status/:id")
        for name in ("messages", "settings", "chat", "login", "account", "compose", "i"):
            self.assertIn(name, p["exclude"])
            self.assertNotIn("/" + name, p["routes"])
        for host in p["hosts"]:
            self.assertIn(host, {"x.com", "www.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"})

    def test_only_declarative_card_fields_and_known_controls(self):
        p = self.profile
        self.assertEqual(set(p), {
            "schema", "name", "hosts", "routes", "exclude", "root", "card", "text", "author",
            "permalink", "controls",
        })
        self.assertEqual(p["root"], "main")
        self.assertEqual(p["card"], "article[data-testid=tweet]")
        self.assertEqual(set(p["controls"]), {"like", "save", "repost"})
        for pair in p["controls"].values():
            self.assertEqual(len(set(pair)), 2)
        selectors = [p["text"], p["author"], *[sel for pair in p["controls"].values() for sel in pair]]
        for selector in selectors:
            match = re.fullmatch(r"\[data-testid=([A-Za-z0-9_-]+)\]", selector)
            self.assertIsNotNone(match)
            self.assertIn(match.group(1), self.fixture)
        self.assertNotIn("fetch(", self.fixture)
        self.assertNotIn("XMLHttpRequest", self.fixture)
        self.assertNotIn("https://x.com", self.fixture)
        self.assertNotIn("<script src", self.fixture)

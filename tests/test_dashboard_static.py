"""Static consistency checks between the dashboard assets and the Python backend."""
import os
import re
import shutil
import subprocess
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from trustlayer.fleet import FleetLab  # noqa: E402
from trustlayer.server import App  # noqa: E402
from trustlayer.sim import ATTACKS, LAYERS, PRESETS, World  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "dashboard"
APP_JS = (DASHBOARD / "app.js").read_text(encoding="utf-8")
INDEX_HTML = (DASHBOARD / "index.html").read_text(encoding="utf-8")
SERVER_PY = (ROOT / "trustlayer" / "server.py").read_text(encoding="utf-8")


def html_ids():
    return set(re.findall(r'\bid\s*=\s*["\']([^"\']+)["\']', INDEX_HTML))


def js_element_ids():
    ids = set()
    # $ / $$ helpers take a querySelector selector; also catch direct calls.
    selector_calls = re.findall(
        r'(?:\$\$?|querySelector(?:All)?)\(\s*(["\'])(.*?)\1', APP_JS)
    for _, selector in selector_calls:
        ids.update(re.findall(r'#([A-Za-z_][A-Za-z0-9_-]*)', selector))
    for _, ident in re.findall(r'\bgetElementById\(\s*(["\'])(.*?)\1', APP_JS):
        ids.add(ident)
    return ids


def data_attr(name):
    return set(re.findall(r'\bdata-' + re.escape(name) + r'\s*=\s*["\']([^"\']+)["\']',
                          INDEX_HTML))


def called_api_paths():
    paths = set()
    # Literal post()/fetch() paths, excluding concatenated prefixes such as "/api/fleet/" + ...
    for _, path in re.findall(r'\b(?:post|fetch)\(\s*(["\'])(.*?)\1(?!\s*\+)', APP_JS):
        if path.startswith("/"):
            paths.add(path)
    for _, path in re.findall(r'\bEventSource\(\s*(["\'])(.*?)\1', APP_JS):
        if path.startswith("/"):
            paths.add(path)
    # post("/api/fleet/" + b.dataset.fleet)
    if '"/api/fleet/" + b.dataset.fleet' in APP_JS:
        paths.update("/api/fleet/" + v for v in data_attr("fleet"))
    # fleet("round", ...) helper builds "/api/fleet/" + what
    for _, what in re.findall(r'\bfleet\(\s*(["\'])(.*?)\1', APP_JS):
        paths.add("/api/fleet/" + what)
    return paths


def server_handled_paths():
    return set(re.findall(r'["\'](/[A-Za-z0-9_./-]*)["\']', SERVER_PY))


def sent_attack_names():
    names = set(data_attr("attack"))
    for _, name in re.findall(r'\battack\(\s*(["\'])(.*?)\1', APP_JS):
        names.add(name)
    return names


def sent_presets():
    names = set(data_attr("preset"))
    for _, name in re.findall(r'\bpreset\(\s*(["\'])(.*?)\1', APP_JS):
        names.add(name)
    return names


def sent_layers():
    names = set(data_attr("layer"))
    block = re.search(r'const\s+LAYER_INFO\s*=\s*\{(.*?)\};', APP_JS, re.S)
    if block:
        names.update(re.findall(r'^\s*([A-Za-z0-9_-]+)\s*:', block.group(1), re.M))
    for _, name in re.findall(r'\blayer\(\s*(["\'])(.*?)\1', APP_JS):
        names.add(name)
    return names


def sent_fleet_attacks():
    names = set(data_attr("fleet-attack"))
    for _, name in re.findall(
            r'\bfleet\(\s*["\']attack["\']\s*,\s*\{\s*name\s*:\s*(["\'])(.*?)\1', APP_JS):
        names.add(name)
    return names


class TestDashboardStatic(unittest.TestCase):
    def test_js_element_ids_exist_in_html(self):
        used = js_element_ids()
        self.assertTrue(used, "failed to extract any element ids from app.js")
        self.assertEqual(sorted(used - html_ids()), [])

    def test_called_api_paths_are_handled_by_server(self):
        called = called_api_paths()
        self.assertTrue(called, "failed to extract any API paths from app.js")
        handled = server_handled_paths()
        self.assertEqual(sorted(called - handled), [])

    def test_attack_names_exist_in_simulator_or_director(self):
        names = sent_attack_names()
        self.assertTrue(names, "failed to extract any attack names")
        accepted = set(ATTACKS) | {"real-brake"}
        self.assertEqual(sorted(names - accepted), [])

    def test_presets_are_accepted_by_server(self):
        presets = sent_presets()
        self.assertTrue(presets, "failed to extract any presets")
        self.assertEqual(sorted(presets - set(PRESETS)), [])
        for preset in sorted(presets):
            world = World(seed=1, udp=False)
            ok, _ = App(world, None, None).post("/api/defenses", {"preset": preset})
            self.assertTrue(ok, preset)
            self.assertEqual(world.defenses, PRESETS[preset], preset)

    def test_layers_are_accepted_by_server(self):
        layers = sent_layers()
        self.assertTrue(layers, "failed to extract any layer names")
        self.assertEqual(sorted(layers - set(LAYERS)), [])
        for name in sorted(layers):
            world = World(seed=1, udp=False)
            world.defenses = {k: False for k in LAYERS}
            ok, _ = App(world, None, None).post(
                "/api/defenses", {"layer": name, "on": True})
            self.assertTrue(ok, name)
            self.assertTrue(world.defenses[name], name)

    def test_fleet_attacks_are_accepted_by_server(self):
        names = sent_fleet_attacks()
        self.assertTrue(names, "failed to extract any fleet attack names")

        class DummyFleet:
            def attack(self, name):
                return name

        app = App(None, None, DummyFleet())
        for name in sorted(names):
            ok, msg = app.post("/api/fleet/attack", {"name": name})
            self.assertTrue(ok, msg)
            self.assertEqual(msg, name)

    def test_index_loads_only_local_scripts_and_styles(self):
        class Assets(HTMLParser):
            def __init__(self):
                super().__init__()
                self.scripts = []
                self.styles = []

            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == "script":
                    self.scripts.append(attrs.get("src"))
                elif tag == "link":
                    rel = (attrs.get("rel") or "").lower().split()
                    if "stylesheet" in rel:
                        self.styles.append(attrs.get("href"))

        parser = Assets()
        parser.feed(INDEX_HTML)
        self.assertTrue(parser.scripts, "index.html has no scripts")
        self.assertTrue(parser.styles, "index.html has no stylesheets")
        for url in parser.scripts + parser.styles:
            self.assertIsNotNone(url)
            self.assertNotEqual(url.strip(), "")
            self.assertFalse(url.startswith("//"), url)
            parts = urlsplit(url)
            self.assertEqual(parts.scheme, "", url)
            self.assertFalse(parts.netloc, url)
            target = (DASHBOARD / parts.path).resolve()
            self.assertTrue(target.is_file(), url)
            self.assertTrue(target == DASHBOARD or DASHBOARD in target.parents, url)

    @unittest.skipUnless(shutil.which("node"), "node is not installed")
    def test_node_syntax_check_app_js(self):
        result = subprocess.run(
            [shutil.which("node"), "--check", str(DASHBOARD / "app.js")],
            cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()

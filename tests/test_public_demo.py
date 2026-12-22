import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app import demo_mode
from app.config import PROJECT_ROOT, workspace_dir

EXAMPLE = demo_mode.DEMO_EXAMPLES[0]


class DemoModeDetectionTests(unittest.TestCase):
    def test_off_by_default(self):
        self.assertFalse(demo_mode.is_public_demo({}))

    def test_vercel_turns_demo_on_automatically(self):
        self.assertTrue(demo_mode.is_public_demo({"VERCEL": "1"}))

    def test_explicit_flag_values(self):
        for value in ("1", "true", "YES", " on "):
            self.assertTrue(demo_mode.is_public_demo({"CODEBRIDGE_PUBLIC_DEMO": value}), value)
        for value in ("", "0", "false", "no"):
            self.assertFalse(demo_mode.is_public_demo({"CODEBRIDGE_PUBLIC_DEMO": value}), value)

    def test_deployment_info(self):
        self.assertEqual(demo_mode.deployment_info({}), {"demo_mode": False, "demo_examples": []})
        self.assertEqual(demo_mode.deployment_info({"VERCEL": "1"}), {"demo_mode": True, "demo_examples": [EXAMPLE]})


class DemoPathPolicyTests(unittest.TestCase):
    def test_relative_and_absolute_example_paths_are_accepted(self):
        expected = (PROJECT_ROOT / EXAMPLE).resolve()
        self.assertEqual(demo_mode.resolve_demo_path(EXAMPLE), expected)
        self.assertEqual(demo_mode.resolve_demo_path(str(PROJECT_ROOT / EXAMPLE)), expected)
        self.assertEqual(demo_mode.resolve_demo_path(f"  ./{EXAMPLE}/  "), expected)

    def test_everything_else_is_refused_with_one_generic_message(self):
        attempts = ["/", "/etc", "/etc/passwd", "..", "../..", f"{EXAMPLE}/../..", "examples", "examples/generated_blog_app",
                    "app", "~", "~/", "does/not/exist", "", "   ", "\x00", "a" * 600, "C:\\Windows"]
        messages = set()
        for raw in attempts:
            with self.assertRaises(ValueError, msg=repr(raw)) as ctx:
                demo_mode.resolve_demo_path(raw)
            messages.add(str(ctx.exception))
        self.assertEqual(len(messages), 1, "refusals must not reveal which paths exist")
        self.assertIn(EXAMPLE, messages.pop())

    def test_symlink_pointing_outside_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "examples").mkdir()
            (root / "examples" / "laravel_blog_fixture").mkdir()
            outside = root / "outside"
            outside.mkdir()
            link = root / "link"
            link.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                demo_mode.resolve_demo_path(str(link), project_root=root)

    def test_missing_example_directory_is_refused_not_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                demo_mode.resolve_demo_path(EXAMPLE, project_root=Path(tmp))
            with self.assertRaises(FileNotFoundError):
                demo_mode.default_example(project_root=Path(tmp))

    def test_demo_allows_exactly_one_example(self):
        self.assertEqual(len(demo_mode.DEMO_EXAMPLES), 1, "analysis state is process-wide; keep one example")
        self.assertTrue((PROJECT_ROOT / EXAMPLE).is_dir())


class BlockedRouteTests(unittest.TestCase):
    def test_dangerous_routes_are_blocked_with_a_reason(self):
        blocked = [("POST", "/api/generate"), ("POST", "/api/generate/"), ("POST", "/api/parity"),
                   ("POST", "/api/migration-units/unit-abc123/decision"), ("POST", "/api/agent-system/run"),
                   ("POST", "/api/agent-system/test-model"), ("POST", "/api/agent-system/reload-model-config"),
                   ("GET", "/api/agent-system/providers")]
        for method, path in blocked:
            reason = demo_mode.demo_block_reason(method, path)
            self.assertTrue(reason, f"{method} {path} must be blocked")
            self.assertLess(len(reason), 400)

    def test_read_only_analysis_routes_stay_available(self):
        allowed = [("GET", "/"), ("GET", "/api/health"), ("GET", "/api/state"), ("POST", "/api/scan"), ("POST", "/api/plan"),
                   ("POST", "/api/specification"), ("GET", "/api/migration-units"), ("GET", "/api/generate/status"),
                   ("POST", "/api/generate/preview"), ("POST", "/api/dependencies"), ("POST", "/api/impact"),
                   ("GET", "/api/migration-approvals/audit"), ("GET", "/api/agent-system/status")]
        for method, path in allowed:
            self.assertIsNone(demo_mode.demo_block_reason(method, path), f"{method} {path} must stay available")

    def test_generation_message_explains_both_switches(self):
        text = demo_mode.GENERATION_DEMO_MESSAGE
        for needle in ("generation_enabled", "config/models.json", "CODEBRIDGE_GENERATION_ENABLED=1", "human approval"):
            self.assertIn(needle, text)

    def test_security_headers_present(self):
        for header in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(header, demo_mode.SECURITY_HEADERS)


class WorkspaceLocationTests(unittest.TestCase):
    def test_default_is_project_workspace(self):
        self.assertEqual(workspace_dir({}, Path("/srv/app")), Path("/srv/app/workspace"))

    def test_vercel_uses_writable_temp_directory(self):
        path = workspace_dir({"VERCEL": "1"}, Path("/var/task"))
        self.assertEqual(path, Path(tempfile.gettempdir()) / "codebridge-workspace")
        self.assertNotIn("/var/task", str(path))

    def test_explicit_override_wins(self):
        self.assertEqual(workspace_dir({"CODEBRIDGE_WORKSPACE": "/data/cb", "VERCEL": "1"}), Path("/data/cb"))


class FrontendSafetyNoticeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = (PROJECT_ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
        cls.js = (PROJECT_ROOT / "frontend" / "app.js").read_text(encoding="utf-8")

    def test_generation_notice_is_static_and_names_both_switches(self):
        match = re.search(r'<div id="gen-lock-notice".*?</div>', self.html, re.S)
        self.assertIsNotNone(match, "the safety notice must be in the HTML so every visitor sees it, even without the API")
        notice = match.group(0)
        for needle in ("generation_enabled", "config/models.json", "CODEBRIDGE_GENERATION_ENABLED=1", "was not set",
                       "Why it is locked", "human reviewer", "501 stubs"):
            self.assertIn(needle, notice)

    def test_notice_defaults_to_not_set(self):
        self.assertEqual(len(re.findall(r'class="chip off">NOT SET', self.html)), 2)
        self.assertRegex(self.html, r'id="sw-demo" hidden')

    def test_demo_banner_is_hidden_until_the_server_reports_demo_mode(self):
        self.assertRegex(self.html, r'<div id="demo-banner"[^>]*\bhidden\b')
        self.assertIn("PUBLIC DEMO", self.html)

    def test_script_paints_switches_and_reads_demo_mode(self):
        for needle in ("paintGenSwitches", "config_flag", "environment_flag", "demo_mode", "loadDeploymentInfo"):
            self.assertIn(needle, self.js)

    def test_no_server_text_is_written_with_innerhtml_in_the_new_code(self):
        # The only innerHTML writes in the switch painter use fixed strings from the script itself.
        painter = self.js[self.js.index("function paintSwitch"):self.js.index("async function refreshGenStatus")]
        self.assertNotIn("st.instructions", painter)
        self.assertNotIn("info.", painter)

    def test_every_id_used_by_the_script_exists_in_the_page(self):
        ids = set(re.findall(r'id="([^"]+)"', self.html))
        dynamic = {"architecture-paths", "graph-impact"}   # created at runtime by existing code
        used = set(re.findall(r'\$\("([a-z0-9-]+)"\)', self.js)) - dynamic
        self.assertEqual(used - ids, set())


class VercelConfigTests(unittest.TestCase):
    def test_vercel_json_routes_everything_to_the_function(self):
        config = json.loads((PROJECT_ROOT / "vercel.json").read_text(encoding="utf-8"))
        self.assertIn({"source": "/(.*)", "destination": "/api/index?__path=/$1"}, config["rewrites"])
        self.assertIn("api/index.py", config["functions"])

    def test_entry_point_exports_the_fastapi_app(self):
        source = (PROJECT_ROOT / "api" / "index.py").read_text(encoding="utf-8")
        self.assertIn("from app.main import app", source)

    def test_requirements_are_at_the_repository_root(self):
        self.assertTrue((PROJECT_ROOT / "requirements.txt").is_file())

    def test_vercelignore_keeps_secrets_out_but_runtime_files_in(self):
        entries = [l.strip() for l in (PROJECT_ROOT / ".vercelignore").read_text(encoding="utf-8").splitlines()
                   if l.strip() and not l.startswith("#") and not l.startswith("!")]
        for secret in (".env", "config/models.local.json", ".venv", ".git"):
            self.assertIn(secret, entries)
        for needed in ("app", "frontend", "config", "api", EXAMPLE):
            for entry in entries:
                self.assertFalse(needed == entry.rstrip("/") or needed.startswith(entry.rstrip("/") + "/"),
                                 f"{needed} is needed at runtime but excluded by '{entry}'")


try:
    from fastapi.testclient import TestClient
    import app.main as app_main
    HAVE_FASTAPI = True
except ImportError:  # the pure-Python tests above still run
    HAVE_FASTAPI = False


@unittest.skipUnless(HAVE_FASTAPI, "FastAPI is not installed")
class PublicDemoApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patches = [mock.patch.object(app_main, "WORKSPACE", Path(self.tmp.name)),
                   mock.patch.object(app_main, "SESSION_FILE", Path(self.tmp.name) / "latest_session.json"),
                   mock.patch.dict(os.environ, {"CODEBRIDGE_PUBLIC_DEMO": "1"})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.saved = [getattr(app_main, n) for n in ("LATEST_SCAN", "LATEST_ANALYSIS", "LATEST_PLAN", "LATEST_SPECIFICATION")]
        app_main.LATEST_SCAN = app_main.LATEST_ANALYSIS = app_main.LATEST_PLAN = app_main.LATEST_SPECIFICATION = None
        self.addCleanup(self._restore)
        self.client = TestClient(app_main.app)

    def _restore(self):
        (app_main.LATEST_SCAN, app_main.LATEST_ANALYSIS, app_main.LATEST_PLAN, app_main.LATEST_SPECIFICATION) = self.saved
        self.tmp.cleanup()

    def test_health_reports_demo_mode(self):
        body = self.client.get("/api/health").json()
        self.assertTrue(body["demo_mode"])
        self.assertEqual(body["demo_examples"], [EXAMPLE])

    def test_security_headers_are_added(self):
        response = self.client.get("/api/health")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")

    def test_scanning_arbitrary_paths_is_refused(self):
        for path in ("/", "/etc", "../..", "examples/generated_blog_app"):
            response = self.client.post("/api/scan", json={"path": path})
            self.assertEqual(response.status_code, 400, path)
            self.assertIn(EXAMPLE, response.json()["detail"])

    def test_bundled_example_can_be_scanned(self):
        response = self.client.post("/api/scan", json={"path": EXAMPLE})
        self.assertEqual(response.status_code, 200)
        self.assertGreater(len(response.json()["files"]), 10)
        self.assertEqual(list(Path(self.tmp.name).glob("*_inventory.json")).__len__(), 1, "reports go to the temp workspace")

    def test_a_cold_instance_loads_the_example_by_itself(self):
        self.assertIsNone(app_main.LATEST_SCAN)
        self.assertEqual(self.client.get("/api/state").status_code, 200)
        self.assertIsNotNone(app_main.LATEST_SCAN)
        self.assertEqual(self.client.post("/api/generate/preview").status_code, 200)

    def test_generation_is_refused_even_if_both_switches_are_set(self):
        body = {"project_name": "demo", "approval": {"reviewer": "x", "reason": "y", "source_fingerprint": "0" * 64, "approve_all": True}}
        with mock.patch.dict(os.environ, {"CODEBRIDGE_GENERATION_ENABLED": "1"}):
            self.assertFalse(app_main._generation_enabled())
            response = self.client.post("/api/generate", json=body)
        self.assertEqual(response.status_code, 403)
        self.assertIn("Public demo", response.json()["detail"])

    def test_generation_status_tells_visitors_why(self):
        status = self.client.get("/api/generate/status").json()
        self.assertTrue(status["demo_mode"])
        self.assertFalse(status["enabled"])
        self.assertIn("config_flag", status)
        self.assertIn("environment_flag", status)
        self.assertIn("generation_enabled", status["instructions"])

    def test_write_and_network_routes_are_blocked(self):
        self.assertEqual(self.client.post("/api/migration-units/unit-x/decision", json={}).status_code, 403)
        self.assertEqual(self.client.post("/api/parity", json={"target_path": "examples/x"}).status_code, 403)
        self.assertEqual(self.client.post("/api/agent-system/run", json={}).status_code, 403)
        self.assertEqual(self.client.get("/api/agent-system/providers").status_code, 403)

    def test_model_discovery_never_contacts_a_visitor_supplied_url(self):
        with mock.patch.object(app_main, "list_models", side_effect=AssertionError("network call attempted")):
            body = self.client.get("/api/models", params={"ollama_url": "http://169.254.169.254/latest"}).json()
        self.assertFalse(body["connected"])

    def test_interactive_api_docs_are_not_offered(self):
        if app_main._PUBLIC_DEMO_AT_START:   # decided once, when the app object is built
            self.assertEqual(self.client.get("/docs").status_code, 404)

    def test_local_mode_is_unchanged(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("CODEBRIDGE_PUBLIC_DEMO", None)
            os.environ.pop("VERCEL", None)
            self.assertFalse(self.client.get("/api/health").json()["demo_mode"])
            self.assertNotIn("x-frame-options", {k.lower() for k in self.client.get("/api/health").headers})
            self.assertEqual(self.client.post("/api/scan", json={"path": EXAMPLE}).status_code, 200)


if __name__ == "__main__":
    unittest.main()

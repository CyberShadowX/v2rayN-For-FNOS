"""Install/settings wizard contract for the optional web password (1.0.7)."""
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from runtime import credentials as C
from runtime import init_state

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("fnos_build_packages_wizard", ROOT / "tools/build_packages.py")
tool = load("reset_password_cli_wizard", ROOT / "tools/reset_portal_password.py")


class WizardTests(unittest.TestCase):
    def fields(self, wizard):
        return [item for step in wizard for item in step["items"] if item["type"] != "tips"]

    def test_install_and_settings_wizards_offer_one_optional_password_field(self):
        for name, wizard in (("install", builder.INSTALL_WIZARD), ("config", builder.CONFIG_WIZARD)):
            builder.validate_wizard(wizard, name)
            fields = self.fields(wizard)
            self.assertEqual([field["field"] for field in fields], [init_state.WIZARD_PASSWORD])
            self.assertEqual(fields[0]["type"], "password")
            self.assertFalse(any(rule.get("required") for rule in fields[0]["rules"]))
        self.assertEqual(init_state.WIZARD_PASSWORD, tool.WIZARD_PASSWORD)

    def test_wizard_pattern_matches_server_rules(self):
        pattern = re.compile(builder.PASSWORD_FIELD["rules"][0]["pattern"])
        for value in ("", "1234", "家里的密码", "a" * 128):
            self.assertTrue(pattern.fullmatch(value), value)
            if value:
                C.validate_new_password(value)
        for value in ("abc", "a" * 129):
            self.assertFalse(pattern.fullmatch(value), value)
            with self.assertRaises(C.CredentialError):
                C.validate_new_password(value)

    def test_wizard_text_explains_open_access_and_settings(self):
        text = json.dumps(builder.INSTALL_WIZARD + builder.CONFIG_WIZARD, ensure_ascii=False)
        for phrase in ("留空即免密码", "Tailscale", "应用设置", "4–128"):
            self.assertIn(phrase, text)
        self.assertNotIn("管理员读取", text)

    def test_settings_hook_applies_the_form_without_restart(self):
        hook = (ROOT / "packaging/hooks/config_callback").read_text(encoding="utf-8")
        self.assertIn("tools/reset_portal_password.py", hook)
        self.assertIn("--from-wizard", hook)
        self.assertIn('--base "$TRIM_APPDEST"', hook)
        self.assertNotIn("wizard_portal_password", hook)  # the value stays in the environment only
        self.assertIn("config_callback", builder.HOOKS)

    def test_first_install_value_empty_means_open_and_invalid_is_refused(self):
        self.assertIsNone(init_state.wizard_password({}))
        self.assertIsNone(init_state.wizard_password({init_state.WIZARD_PASSWORD: ""}))
        self.assertEqual(init_state.wizard_password({init_state.WIZARD_PASSWORD: "1234"}), "1234")
        with self.assertRaises(C.CredentialError):
            init_state.wizard_password({init_state.WIZARD_PASSWORD: "abc"})

    def test_first_install_writes_open_or_password_credentials(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temporary:
            for value, expected_open in (("", True), ("1234", False)):
                ui = Path(temporary) / ("open" if expected_open else "password")
                ui.mkdir()
                with patch.dict(os.environ, {init_state.WIZARD_PASSWORD: value}), \
                        patch.object(init_state, "ensure_tls_certificate"), patch.object(Path, "symlink_to"), \
                        patch("builtins.print") as output:
                    init_state.initialize_user(ui, {"app": "v2rayn", "title": "v2rayN"})
                config = C.read_portal_config(ui / "portal.json", "v2rayn")
                self.assertEqual(C.is_open(config), expected_open)
                result = json.loads(output.call_args.args[0])
                self.assertTrue(result["created"])
                self.assertEqual(result["password"], None if expected_open else "1234")
                if not expected_open:
                    self.assertTrue(C.verify_password(config, "1234"))

    def test_report_reaches_the_app_center_dialog(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temporary:
            log = Path(temporary) / "dialog.log"
            with patch.dict(os.environ, {"TRIM_TEMP_LOGFILE": str(log)}), patch("sys.stderr"):
                tool.report("访问设置未完成：fixture")
                init_state.report("访问密码不符合要求：fixture")
            self.assertEqual(log.read_text(encoding="utf-8").splitlines(),
                             ["访问设置未完成：fixture", "访问密码不符合要求：fixture"])

    def test_tool_identifies_the_app_from_its_install_directory(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as temporary:
            base = Path(temporary)
            (base / "package.json").write_text(json.dumps({"app": "clash"}), encoding="utf-8")
            self.assertEqual(tool.app_from_base(base), "clash")
            (base / "package.json").write_text(json.dumps({"app": "other"}), encoding="utf-8")
            with self.assertRaises(C.CredentialError):
                tool.app_from_base(base)


@unittest.skipUnless(os.name == "posix", "root-domain credential files")
class SettingsToolTests(unittest.TestCase):
    def setUp(self):
        workspace = ROOT / "work/credential-tests"; workspace.mkdir(parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(dir=workspace); self.addCleanup(temporary.cleanup)
        self.var = Path(temporary.name); self.var.chmod(0o755)
        for name in ("ui", "private"):
            (self.var / name).mkdir(mode=0o700); (self.var / name).chmod(0o700)
        value = C.new_credentials({"app": "v2rayn", "title": "v2rayN", "vnc_password": "fixture8"}, "old-fixture")
        path = self.var / "ui/portal.json"; path.write_text(json.dumps(value), encoding="utf-8"); path.chmod(0o600)
        self.base = self.var / "base"; self.base.mkdir()
        (self.base / "package.json").write_text(json.dumps({"app": "v2rayn"}), encoding="utf-8")
        role = patch.object(C, "_ROOT_UID", os.geteuid()); role.start(); self.addCleanup(role.stop)

    def run_tool(self, value):
        argv = ["reset_portal_password.py", "--base", str(self.base), "--var", str(self.var), "--from-wizard"]
        with patch.object(tool.sys, "argv", argv), patch.dict(os.environ, {tool.WIZARD_PASSWORD: value}), \
                patch("builtins.print"):
            return tool.main()

    def test_settings_form_sets_open_access_then_a_password(self):
        self.assertEqual(self.run_tool(""), 0)
        self.assertTrue(C.is_open(C.read_portal_config(self.var / "ui/portal.json")))
        self.assertEqual(self.run_tool("1234"), 0)
        config = C.read_portal_config(self.var / "ui/portal.json")
        self.assertFalse(C.is_open(config)); self.assertTrue(C.verify_password(config, "1234"))
        self.assertEqual(self.run_tool("abc"), 1)
        self.assertTrue(C.verify_password(C.read_portal_config(self.var / "ui/portal.json"), "1234"))


if __name__ == "__main__":
    unittest.main()

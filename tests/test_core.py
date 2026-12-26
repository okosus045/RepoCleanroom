import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from repocleanroom.core import scan, line_categories, format_report, read_bounded

# All credential-like values are generated synthetic fixtures only.
FIXTURE_TOKEN = "ghp_" + "FAKEFIXTURE0123456789ABCDEF"
FIXTURE_SECRET = "TEST_ONLY_FIXTURE_VALUE_5511"
FIXTURE_EMAIL = "fixture.person@synthetic.test"


class RepoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def put(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        return path

    def test_secret_prefix_and_no_values(self):
        self.put("script.py", f"token = '{FIXTURE_TOKEN}'\n")
        report = scan(self.root)
        self.assertIn("GITHUB_TOKEN_LIKE", report.categories)
        for rendered in (json.dumps(report.as_dict()), format_report(report)):
            self.assertNotIn(FIXTURE_TOKEN, rendered)
            self.assertIn("script.py", rendered)

    def test_generic_config_assignment(self):
        self.put("settings.json", json.dumps({"clientSecret": FIXTURE_SECRET, "port": 80}))
        report = scan(self.root)
        self.assertIn("SECRET_LIKE_ASSIGNMENT", report.categories)
        self.assertTrue(all(f.line == 1 for f in report.findings))
        self.assertNotIn(FIXTURE_SECRET, json.dumps(report.as_dict()))

    def test_placeholder_assignment_not_flagged(self):
        self.put(".env.example", "API_TOKEN=PASTE_TOKEN_HERE\nPASSWORD=${ENV_PASSWORD}\n")
        self.assertNotIn("SECRET_LIKE_ASSIGNMENT", scan(self.root).categories)

    def test_private_key_header(self):
        self.put("notes.txt", "-----BEGIN PRIVATE KEY-----\nSYNTHETIC_FIXTURE_NO_KEY")
        report = scan(self.root)
        self.assertIn("PRIVATE_KEY_HEADER", report.categories)
        self.assertNotIn("SYNTHETIC_FIXTURE_NO_KEY", format_report(report))

    def test_personal_email_and_noreply(self):
        self.put("README.md", f"Contact: {FIXTURE_EMAIL}\n123+fixture@users.noreply.github.com\nhello@example.com")
        report = scan(self.root)
        found = [row for row in report.findings if row.category == "EMAIL_ADDRESS"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].line, 1)
        self.assertNotIn(FIXTURE_EMAIL, format_report(report))

    def test_path_markers(self):
        self.put("settings.txt", r"C:\Users\SyntheticFixture\Documents\project" + "\n" +
                 "/home/synthetic-fixture/project\n" + r"D:\Work\project" + "\n")
        report = scan(self.root)
        self.assertEqual(report.categories["USER_HOME_PATH"], 2)
        self.assertEqual(report.categories["ABSOLUTE_LOCAL_PATH"], 1)
        self.assertNotIn("SyntheticFixture", json.dumps(report.as_dict()))

    def test_escaped_json_path(self):
        self.put("settings.json", json.dumps({"directory": r"C:\Users\Synthetic\Documents"}))
        self.assertIn("USER_HOME_PATH", scan(self.root).categories)

    def test_url_credentials(self):
        url = "https://fixture:synthetic_password@example.invalid/"
        self.put("config.json", json.dumps({"endpoint": url}))
        report = scan(self.root)
        self.assertIn("CREDENTIAL_URL_LIKE", report.categories)
        self.assertNotIn(url, json.dumps(report.as_dict()))

    def test_secret_filename_metadata_only(self):
        self.put(".env", f"SECRET={FIXTURE_SECRET}")
        self.put("credentials.json", json.dumps({"secret": FIXTURE_SECRET}))
        self.put("private.key", "synthetic fixture")
        self.put("safe.txt", "hello")
        with patch("repocleanroom.core.read_bounded", wraps=read_bounded) as reader:
            report = scan(self.root)
            self.assertEqual([call.args[0].name for call in reader.call_args_list], ["safe.txt"])
        self.assertEqual(report.categories["SENSITIVE_FILENAME"], 3)
        self.assertEqual(report.skipped_sensitive, 3)
        self.assertTrue(all(row.line is None for row in report.findings))

    def test_history_and_sensitive_directory_excluded(self):
        self.put(".git/config", f"token={FIXTURE_TOKEN}")
        self.put(".ssh/id_rsa", "synthetic fixture")
        self.put("node_modules/pkg/data.js", f"const token='{FIXTURE_TOKEN}'")
        self.put("README.md", "safe readme")
        with patch("repocleanroom.core.read_bounded", wraps=read_bounded) as reader:
            report = scan(self.root)
            self.assertEqual([call.args[0].name for call in reader.call_args_list], ["README.md"])
        self.assertEqual(report.skipped_history, 1)
        self.assertEqual(report.skipped_dependencies, 1)
        self.assertIn("SENSITIVE_DIRECTORY_NAME", report.categories)

    def test_redacted_filename_not_opened(self):
        self.put(FIXTURE_TOKEN+".txt", FIXTURE_SECRET)
        report = scan(self.root)
        self.assertIn("SENSITIVE_NAME_REDACTED", report.categories)
        self.assertEqual(report.scanned_files, 0)
        self.assertNotIn(FIXTURE_TOKEN, json.dumps(report.as_dict()))
        self.assertNotIn(FIXTURE_SECRET, json.dumps(report.as_dict()))

    def test_redacted_email_directory_not_traversed(self):
        self.put(FIXTURE_EMAIL + "/config.txt", f"secret={FIXTURE_SECRET}")
        report = scan(self.root)
        self.assertEqual(report.scanned_files, 0)
        self.assertNotIn(FIXTURE_EMAIL, json.dumps(report.as_dict()))

    def test_utf16_lines(self):
        self.put("notes.txt", f"hello\r\n{FIXTURE_EMAIL}\r\n".encode("utf-16"))
        found = [f for f in scan(self.root).findings if f.category == "EMAIL_ADDRESS"]
        self.assertEqual(found[0].line, 2)

    def test_binary_and_archive_skipped(self):
        self.put("bundle.zip", b"ZIP fixture")
        self.put("binary.txt", b"\x00\x01\xff")
        report = scan(self.root)
        self.assertEqual(report.scanned_files, 0)
        self.assertEqual(report.skipped_unsupported, 2)

    def test_symlink_skipped_no_contents(self):
        target = self.put("safe.txt", "hello")
        try:
            (self.root / "link.txt").symlink_to(target)
        except OSError as error:
            self.skipTest(str(error))
        report = scan(self.root)
        self.assertEqual(report.scanned_files, 1)
        self.assertIn("LINK_EXCLUDED", report.categories)

    def test_per_file_size(self):
        self.put("long.txt", "x"*100)
        report = scan(self.root, max_file=10)
        self.assertEqual(report.skipped_large, 1)
        self.assertEqual(report.scanned_files, 0)

    def test_total_budget(self):
        self.put("long.txt", "x"*100)
        report = scan(self.root, max_total=10)
        self.assertTrue(report.truncated)
        self.assertEqual(report.scanned_files, 0)

    def test_findings_cap(self):
        self.put("test.txt", "\n".join([FIXTURE_EMAIL]*8))
        report = scan(self.root, max_findings=2)
        self.assertTrue(report.findings_truncated)
        self.assertEqual(report.total_findings, 8)
        self.assertEqual(len(report.findings), 2)

    def test_cancel_and_entry_cap(self):
        for i in range(10):
            self.put(f"{i}.txt", "fixture")
        self.assertTrue(scan(self.root, cancelled=lambda: True).cancelled)
        self.assertTrue(scan(self.root, max_entries=3).truncated)

    def test_no_absolute_root_or_values_in_report(self):
        file = self.put("main.py", f"api_key = '{FIXTURE_SECRET}'")
        report = scan(self.root)
        output = json.dumps(report.as_dict())
        self.assertNotIn(str(self.root), output)
        self.assertNotIn(FIXTURE_SECRET, output)
        self.assertEqual(file.read_text(), f"api_key = '{FIXTURE_SECRET}'")
        self.assertEqual(set(report.as_dict()["findings"][0]), {"file","line","category"})

    def test_cli_json_and_ci_exit(self):
        self.put("config.json", json.dumps({"token": FIXTURE_SECRET}))
        result = subprocess.run([sys.executable, "-m", "repocleanroom", str(self.root), "--json", "--fail-on-findings"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(FIXTURE_SECRET, result.stdout)
        self.assertEqual(json.loads(result.stdout)["total_findings"], 1)

    def test_cli_incomplete_exit(self):
        self.put("long.txt", "x"*100)
        result = subprocess.run([sys.executable, "-m", "repocleanroom", str(self.root), "--json", "--fail-on-findings", "--max-file-bytes", "10"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

    def test_redaction_categories_only(self):
        categories = line_categories("Authorization: Bearer SYNTHETIC_FIXTURE_TOKEN_12345")
        self.assertIn("AUTH_HEADER_LIKE", categories)
        self.assertNotIn(FIXTURE_SECRET, str(categories))


if __name__ == "__main__":
    unittest.main()

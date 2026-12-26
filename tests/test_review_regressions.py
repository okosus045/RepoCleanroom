import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from repocleanroom.core import scan,read_bounded

class ReviewRegression(unittest.TestCase):
    def test_generic_secret_like_filename_metadata_only(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/"password=FIXTURE_ONLY_123.txt").write_text("token = 'SYNTHETIC_TEST_VALUE'")
            (root/"token=FIXTURE_ONLY_456").mkdir()
            (root/"token=FIXTURE_ONLY_456"/"private.txt").write_text("fixture private data")
            with patch("repocleanroom.core.read_bounded",wraps=read_bounded) as reader:
                report=scan(root)
                self.assertEqual(reader.call_count,0)
        data=json.dumps(report.as_dict())
        for marker in ("FIXTURE_ONLY_123","FIXTURE_ONLY_456","SYNTHETIC_TEST_VALUE","fixture private data"):
            self.assertNotIn(marker,data)
        self.assertEqual(report.categories["SENSITIVE_NAME_REDACTED"],2)
        self.assertEqual(report.skipped_sensitive,2)

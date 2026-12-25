"""Exercise failure handling with in-memory mutations and temporary output only."""
from contextlib import redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

FOLDER = Path(__file__).resolve().parent
SPEC = spec_from_file_location("verify004", FOLDER / "verify-mod-004.py")
verify = module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


class EvidenceTests(unittest.TestCase):
    def run_check(self, output):
        with redirect_stdout(StringIO()):
            return verify.execute(FOLDER.parents[1], output)

    def test_bad_component_path_and_repeated_h_evidence(self):
        build = verify.build
        read = verify.rows

        def changed_index(run):
            data = build(run)
            for mode in ("single", "merged"):
                records = [r for r in data["findingsByPath"] if r["mode"] == mode]
                records[0]["component"] = "bad-component"
                records[1]["path"] = ["bad-path"]
            return data

        def repeated_edge(path):
            items = read(path)
            if path.name == "H-verified-edges.csv":
                return [items[0], items[0]]
            return items

        with TemporaryDirectory(dir=FOLDER) as temp:
            output = Path(temp)
            self.assertEqual(self.run_check(output), 0)
            with patch.object(verify, "build", changed_index), patch.object(verify, "rows", repeated_edge):
                self.assertEqual(self.run_check(output), 1)
            issues = read(output / "differences.csv")
            for mode in ("single", "merged"):
                self.assertTrue(any(mode in i["Reason"] and "bad-component" in i["Reason"] for i in issues))
                self.assertTrue(any(mode in i["Reason"] and i["Path"] == "bad-path" for i in issues))
            self.assertTrue(any("Missing H evidence edge" in i["Reason"] for i in issues))
            self.assertTrue(any("duplicate H evidence edge" in i["Reason"] for i in issues))
            for file in ("summary.txt", "subtrees.html", "subtrees.json", "module-summary.csv"):
                content = (output / file).read_text(encoding="utf-8-sig")
                self.assertIn("FAIL", content)
                self.assertNotIn("PASS", content)

    def test_blocked_input(self):
        with TemporaryDirectory(dir=FOLDER) as temp:
            output = Path(temp)
            with patch.object(verify, "validate_reports", side_effect=ValueError("invalid input")):
                self.assertEqual(self.run_check(output), 1)
            [issue] = verify.rows(output / "differences.csv")
            self.assertIn("invalid input", issue["Reason"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

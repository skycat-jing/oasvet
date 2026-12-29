import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from oasvet.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLES = os.path.join(os.path.dirname(HERE), "examples")


def call(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def test_list_rules(self):
        code, out, _ = call(["--list-rules"])
        self.assertEqual(code, 0)
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(len(lines), 14)
        self.assertTrue(any(line.startswith("oauth-implicit-flow") for line in lines))

    def test_vulnerable_yaml(self):
        code, out, _ = call([os.path.join(EXAMPLES, "vulnerable.yaml"), "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("oauth-implicit-flow", out)
        self.assertIn("api-key-in-query", out)
        self.assertIn("path-param-undefined", out)

    def test_clean_yaml(self):
        code, out, _ = call([os.path.join(EXAMPLES, "clean.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_legacy_swagger_json(self):
        code, out, _ = call([os.path.join(EXAMPLES, "legacy-swagger.json"), "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("swagger-2-spec", out)
        self.assertIn("http-basic-auth", out)
        self.assertIn("missing-security", out)

    def test_json_output(self):
        code, out, _ = call([os.path.join(EXAMPLES, "vulnerable.yaml"), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["operations_scanned"], 4)
        rules = {f["rule"] for f in data["findings"]}
        self.assertIn("empty-security", rules)
        self.assertIn("operation-id-duplicate", rules)

    def test_directory_scan(self):
        code, out, _ = call([EXAMPLES, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("3 file(s)", out)

    def test_missing_file(self):
        code, _, err = call(["/nonexistent/spec.yaml"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_non_openapi_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('{"name": "demo"}')
            code, _, err = call([path])
            self.assertEqual(code, 2)
            self.assertIn("not an OpenAPI", err)

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "broken.json")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("{not json")
            code, _, err = call([path])
            self.assertEqual(code, 2)
            self.assertIn("invalid JSON", err)

    def test_empty_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = call([tmp])
            self.assertEqual(code, 2)
            self.assertIn("no spec files", err)


if __name__ == "__main__":
    unittest.main()

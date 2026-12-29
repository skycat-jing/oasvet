import unittest

from oasvet.rules import analyse, is_openapi


def minimal(paths=None, **extra):
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "security": [{"bearer": []}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": paths if paths is not None else {},
    }
    spec.update(extra)
    return spec


def op(operation_id="op", responses=None, **extra):
    operation = {"operationId": operation_id, "responses": responses if responses is not None else {"200": {"description": "OK"}, "400": {"description": "Bad"}}}
    operation.update(extra)
    return operation


def rules_of(spec):
    findings, _ = analyse(spec)
    return [f.rule for f in findings]


class RulesTest(unittest.TestCase):
    def test_is_openapi(self):
        self.assertTrue(is_openapi({"openapi": "3.0.0"}))
        self.assertTrue(is_openapi({"swagger": "2.0"}))
        self.assertFalse(is_openapi({"title": "x"}))
        self.assertFalse(is_openapi([]))

    def test_clean_spec_has_no_findings(self):
        self.assertEqual(rules_of(minimal({"/a": {"get": op()}})), [])

    def test_missing_security(self):
        spec = minimal({"/a": {"get": op()}})
        del spec["security"]
        self.assertIn("missing-security", rules_of(spec))

    def test_operation_security_satisfies_missing_security(self):
        spec = minimal({"/a": {"get": op(security=[{"bearer": []}])}})
        del spec["security"]
        self.assertNotIn("missing-security", rules_of(spec))

    def test_root_empty_security(self):
        spec = minimal({"/a": {"get": op()}}, security=[])
        self.assertIn("empty-security", rules_of(spec))

    def test_operation_empty_security(self):
        spec = minimal({"/a": {"get": op(security=[])}})
        self.assertIn("empty-security", rules_of(spec))

    def test_http_server_url(self):
        spec = minimal({"/a": {"get": op()}}, servers=[{"url": "http://api.example.com"}])
        self.assertIn("http-server-url", rules_of(spec))

    def test_https_server_ok(self):
        spec = minimal({"/a": {"get": op()}}, servers=[{"url": "https://api.example.com"}])
        self.assertNotIn("http-server-url", rules_of(spec))

    def test_swagger_schemes_http(self):
        spec = minimal({"/a": {"get": op()}}, schemes=["http"])
        self.assertIn("http-server-url", rules_of(spec))

    def test_http_basic_v3(self):
        spec = minimal({"/a": {"get": op()}})
        spec["components"]["securitySchemes"]["basic"] = {"type": "http", "scheme": "basic"}
        self.assertIn("http-basic-auth", rules_of(spec))

    def test_http_basic_v2(self):
        spec = {"swagger": "2.0", "security": [{"b": []}], "securityDefinitions": {"b": {"type": "basic"}}, "paths": {"/a": {"get": op()}}}
        self.assertIn("http-basic-auth", rules_of(spec))

    def test_api_key_in_query(self):
        spec = minimal({"/a": {"get": op()}})
        spec["components"]["securitySchemes"]["k"] = {"type": "apiKey", "in": "query", "name": "key"}
        self.assertIn("api-key-in-query", rules_of(spec))

    def test_api_key_in_header_ok(self):
        spec = minimal({"/a": {"get": op()}})
        spec["components"]["securitySchemes"]["k"] = {"type": "apiKey", "in": "header", "name": "X-Key"}
        self.assertNotIn("api-key-in-query", rules_of(spec))

    def test_oauth_implicit_and_password(self):
        spec = minimal({"/a": {"get": op()}})
        spec["components"]["securitySchemes"]["o"] = {
            "type": "oauth2",
            "flows": {
                "implicit": {"authorizationUrl": "https://auth.example.com/a", "scopes": {}},
                "password": {"tokenUrl": "https://auth.example.com/t", "scopes": {}},
            },
        }
        rules = rules_of(spec)
        self.assertIn("oauth-implicit-flow", rules)
        self.assertIn("oauth-password-flow", rules)

    def test_oauth_http_urls(self):
        spec = minimal({"/a": {"get": op()}})
        spec["components"]["securitySchemes"]["o"] = {
            "type": "oauth2",
            "flows": {"clientCredentials": {"tokenUrl": "http://auth.example.com/t", "scopes": {}}},
        }
        self.assertIn("oauth-url-http", rules_of(spec))

    def test_oauth_v2_flow(self):
        spec = {"swagger": "2.0", "security": [{"o": []}], "securityDefinitions": {"o": {"type": "oauth2", "flow": "implicit", "authorizationUrl": "https://a"}}, "paths": {"/a": {"get": op()}}}
        self.assertIn("oauth-implicit-flow", rules_of(spec))

    def test_path_param_undefined(self):
        spec = minimal({"/items/{id}": {"get": op()}})
        self.assertIn("path-param-undefined", rules_of(spec))

    def test_path_param_not_required(self):
        spec = minimal({"/items/{id}": {"get": op(parameters=[{"name": "id", "in": "path", "required": False}])}})
        self.assertIn("path-param-not-required", rules_of(spec))

    def test_path_param_required_ok(self):
        spec = minimal({"/items/{id}": {"get": op(parameters=[{"name": "id", "in": "path", "required": True}])}})
        self.assertEqual(rules_of(spec), [])

    def test_path_level_param(self):
        spec = minimal({"/items/{id}": {"parameters": [{"name": "id", "in": "path", "required": True}], "get": op()}})
        self.assertEqual(rules_of(spec), [])

    def test_operation_id_missing(self):
        spec = minimal({"/a": {"get": {"responses": {"200": {"description": "OK"}}}}})
        self.assertIn("operation-id-missing", rules_of(spec))

    def test_operation_id_duplicate(self):
        spec = minimal({"/a": {"get": op("same")}, "/b": {"get": op("same")}})
        self.assertIn("operation-id-duplicate", rules_of(spec))

    def test_no_error_responses(self):
        spec = minimal({"/a": {"get": op(responses={"200": {"description": "OK"}})}})
        self.assertIn("no-error-responses", rules_of(spec))

    def test_default_response_counts(self):
        spec = minimal({"/a": {"get": op(responses={"200": {"description": "OK"}, "default": {"description": "err"}})}})
        self.assertNotIn("no-error-responses", rules_of(spec))

    def test_swagger_2_spec(self):
        spec = {"swagger": "2.0", "security": [{"b": []}], "securityDefinitions": {"b": {"type": "http", "scheme": "bearer"}}, "paths": {"/a": {"get": op()}}}
        self.assertIn("swagger-2-spec", rules_of(spec))

    def test_operation_count(self):
        _, count = analyse(minimal({"/a": {"get": op(), "post": op("p")}}))
        self.assertEqual(count, 2)


if __name__ == "__main__":
    unittest.main()

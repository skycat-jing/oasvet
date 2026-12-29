"""Rules for oasvet: security checks for OpenAPI 3.x and Swagger 2.0 documents."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "http-server-url": "medium",
    "missing-security": "medium",
    "empty-security": "medium",
    "http-basic-auth": "medium",
    "api-key-in-query": "medium",
    "oauth-implicit-flow": "high",
    "oauth-password-flow": "medium",
    "oauth-url-http": "medium",
    "path-param-undefined": "medium",
    "path-param-not-required": "medium",
    "operation-id-missing": "low",
    "operation-id-duplicate": "low",
    "swagger-2-spec": "low",
    "no-error-responses": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
PATH_VAR = re.compile(r"\{([^}]+)\}")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    subject: str = ""
    source: str = ""
    line: int = 0

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "source": self.source,
            "location": self.subject,
            "message": self.message,
        }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.subject, f.rule))


def _finding(rule: str, message: str, subject: str = "") -> Finding:
    return Finding(rule, RULE_SEVERITY[rule], message, subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def is_openapi(spec: Any) -> bool:
    if not isinstance(spec, dict):
        return False
    return "openapi" in spec or "swagger" in spec


def _check_servers(spec: Dict[str, Any], findings: List[Finding]) -> None:
    for server in _list(spec.get("servers")):
        url = _dict(server).get("url")
        if isinstance(url, str) and url.lower().startswith("http://"):
            findings.append(_finding("http-server-url", "server URL uses plain HTTP", url))
    schemes = _list(spec.get("schemes"))
    if any(isinstance(s, str) and s.lower() == "http" for s in schemes):
        findings.append(_finding("http-server-url", "Swagger schemes include plain HTTP", "schemes: http"))


def _check_security_schemes(spec: Dict[str, Any], findings: List[Finding]) -> None:
    components = _dict(spec.get("components"))
    schemes = _dict(components.get("securitySchemes"))
    legacy = _dict(spec.get("securityDefinitions"))
    for name, scheme in list(schemes.items()) + list(legacy.items()):
        scheme = _dict(scheme)
        kind = str(scheme.get("type", "")).lower()
        if (kind == "http" and str(scheme.get("scheme", "")).lower() == "basic") or kind == "basic":
            findings.append(_finding("http-basic-auth", "HTTP Basic sends reusable credentials on every request", str(name)))
        if kind == "apikey" and str(scheme.get("in", "")).lower() == "query":
            findings.append(
                _finding("api-key-in-query", "API key in the query string leaks into logs, proxies and browser history", str(name))
            )
        if kind == "oauth2":
            flows = _dict(scheme.get("flows"))
            if flows:
                for flow_name, flow in flows.items():
                    flow = _dict(flow)
                    if flow_name == "implicit":
                        findings.append(
                            _finding("oauth-implicit-flow", "OAuth implicit flow returns tokens in the URL fragment", str(name))
                        )
                    if flow_name == "password":
                        findings.append(
                            _finding("oauth-password-flow", "OAuth resource owner password flow exposes user credentials", str(name))
                        )
                    for field in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                        url = flow.get(field)
                        if isinstance(url, str) and url.lower().startswith("http://"):
                            findings.append(_finding("oauth-url-http", f"OAuth {field} uses plain HTTP", url))
            else:
                flow = str(scheme.get("flow", "")).lower()
                if flow == "implicit":
                    findings.append(
                        _finding("oauth-implicit-flow", "OAuth implicit flow returns tokens in the URL fragment", str(name))
                    )
                if flow == "password":
                    findings.append(
                        _finding("oauth-password-flow", "OAuth resource owner password flow exposes user credentials", str(name))
                    )
                for field in ("authorizationUrl", "tokenUrl"):
                    url = scheme.get(field)
                    if isinstance(url, str) and url.lower().startswith("http://"):
                        findings.append(_finding("oauth-url-http", f"OAuth {field} uses plain HTTP", url))


def _collect_params(container: Dict[str, Any]) -> List[Dict[str, Any]]:
    params = []
    for item in _list(container.get("parameters")):
        if isinstance(item, dict):
            params.append(item)
    return params


def _path_param_problems(path: str, path_item: Dict[str, Any], operation: Optional[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """Return (rule, detail) pairs for undeclared or optional path parameters."""
    wanted = PATH_VAR.findall(path)
    if not wanted:
        return []
    declared: Dict[str, Dict[str, Any]] = {}
    for param in _collect_params(path_item):
        if param.get("in") == "path" and isinstance(param.get("name"), str):
            declared[param["name"]] = param
    if operation is not None:
        for param in _collect_params(operation):
            if param.get("in") == "path" and isinstance(param.get("name"), str):
                declared[param["name"]] = param
    problems: List[Tuple[str, str]] = []
    for name in wanted:
        if name not in declared:
            problems.append(("path-param-undefined", name))
        elif declared[name].get("required") is False:
            problems.append(("path-param-not-required", name))
    return problems


def analyse(spec: Dict[str, Any]) -> Tuple[List[Finding], int]:
    findings: List[Finding] = []

    if "swagger" in spec and "openapi" not in spec:
        findings.append(_finding("swagger-2-spec", f"Swagger {spec.get('swagger')} specification is older; migrate to OpenAPI 3", "swagger"))

    _check_servers(spec, findings)
    _check_security_schemes(spec, findings)

    global_security = spec.get("security")
    if isinstance(global_security, list) and len(global_security) == 0:
        findings.append(_finding("empty-security", "top-level security is empty; every operation is public", "security"))

    paths = _dict(spec.get("paths"))
    operation_ids: Dict[str, str] = {}
    operation_count = 0
    any_operation_security = False

    for path, raw_item in paths.items():
        path_item = _dict(raw_item)
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            operation_count += 1
            where = f"{method.upper()} {path}"

            security = operation.get("security")
            if isinstance(security, list):
                any_operation_security = True
                if len(security) == 0 and not (isinstance(global_security, list) and len(global_security) == 0):
                    findings.append(_finding("empty-security", "operation disables security with an empty list", where))

            operation_id = operation.get("operationId")
            if not isinstance(operation_id, str) or not operation_id.strip():
                findings.append(_finding("operation-id-missing", "operation has no operationId", where))
            elif operation_id in operation_ids:
                findings.append(
                    _finding(
                        "operation-id-duplicate",
                        f"operationId '{operation_id}' is also used by {operation_ids[operation_id]}",
                        where,
                    )
                )
            else:
                operation_ids[operation_id] = where

            responses = _dict(operation.get("responses"))
            if not responses:
                findings.append(_finding("no-error-responses", "operation declares no responses", where))
            elif not any(str(code).startswith("4") or str(code) == "default" for code in responses):
                findings.append(_finding("no-error-responses", "operation declares no 4xx or default response", where))

            for rule, name in _path_param_problems(path, path_item, operation):
                if rule == "path-param-undefined":
                    message = f"path parameter '{{{name}}}' is not declared in parameters"
                else:
                    message = f"path parameter '{{{name}}}' is declared with required: false"
                findings.append(_finding(rule, message, where))

            for server in _list(operation.get("servers")):
                url = _dict(server).get("url")
                if isinstance(url, str) and url.lower().startswith("http://"):
                    findings.append(_finding("http-server-url", "operation server URL uses plain HTTP", url))

    if not (isinstance(global_security, list) and len(global_security) > 0) and not any_operation_security:
        findings.append(_finding("missing-security", "no security requirement is declared at the document or operation level", "security"))

    return findings, operation_count

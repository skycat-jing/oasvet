# oasvet

Security review of OpenAPI 3.x and Swagger 2.0 documents.

An API specification is the contract every client reads. `oasvet` checks the
contract itself: plain HTTP servers, endpoints with no security requirement,
auth schemes that leak credentials, OAuth flows that should not be used anymore,
and path parameters that do not match the declared parameters.

It is a single Python package with no dependencies beyond the standard library.
Both JSON and YAML specs are read.

## Install

```bash
pip install .
```

Or run it from the source tree:

```bash
PYTHONPATH=src python3 -m oasvet openapi.yaml
```

## Usage

```bash
oasvet examples/vulnerable.yaml
oasvet openapi.yaml --format json
oasvet ./specs --fail-on medium
oasvet --list-rules
```

```
HIGH vulnerable.yaml LegacyOAuth                  oauth-implicit-flow
       OAuth implicit flow returns tokens in the URL fragment
MED  vulnerable.yaml ApiKeyQuery                  api-key-in-query
       API key in the query string leaks into logs, proxies and browser history
MED  vulnerable.yaml GET /orders/{orderId}        path-param-undefined
       path parameter '{orderId}' is not declared in parameters
...
summary: 1 high, 9 medium, 5 low in 4 operation(s) from 1 file(s)
```

Options:

| Option | Description |
| --- | --- |
| `--format text\|json` | Output format (default `text`). |
| `--fail-on low\|medium\|high\|never` | Lowest severity that makes the exit code 1 (default `high`). |
| `--list-rules` | Print every rule id and severity, then exit. |

Directories are scanned for `.json`, `.yaml` and `.yml` files. Files that are
not OpenAPI or Swagger documents are reported on stderr and skipped.

Exit codes: `0` no finding at or above `--fail-on`, `1` findings, `2` no
OpenAPI documents found.

## Rules

| Rule | Severity | What it looks for |
| --- | --- | --- |
| `http-server-url` | medium | `servers[].url` (or Swagger `schemes`) uses plain `http://`. |
| `missing-security` | medium | No security requirement at the document or operation level. |
| `empty-security` | medium | `security: []` at the document or operation level, which disables authentication. |
| `http-basic-auth` | medium | Security scheme `http` + `basic` (OpenAPI 3) or `basic` (Swagger 2). |
| `api-key-in-query` | medium | API key sent in the query string. |
| `oauth-implicit-flow` | high | OAuth implicit flow. |
| `oauth-password-flow` | medium | OAuth resource owner password flow. |
| `oauth-url-http` | medium | OAuth `authorizationUrl`, `tokenUrl` or `refreshUrl` uses plain HTTP. |
| `path-param-undefined` | medium | `{name}` in a path template has no matching `in: path` parameter. |
| `path-param-not-required` | medium | A path parameter is declared with `required: false`. |
| `operation-id-missing` | low | Operation has no `operationId`. |
| `operation-id-duplicate` | low | Two operations share an `operationId`. |
| `swagger-2-spec` | low | Document is Swagger 2.0 rather than OpenAPI 3. |
| `no-error-responses` | low | Operation declares no `4xx` and no `default` response. |

## Limitations

`oasvet` reads the document statically. It does not resolve `$ref` into external
files, does not check whether the server is reachable, and does not call the
API. The bundled YAML reader handles the subset OpenAPI documents normally use;
anchors and aliases are kept as plain text rather than expanded.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT

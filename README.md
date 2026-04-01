# Quarkus Semgrep Rules

Custom Semgrep rules for detecting security vulnerabilities in Java/Quarkus applications. Designed for use with Semgrep Pro's cross-file (interfile) taint analysis.

## Rules (18 total)

### Auth (3 rules)

| Rule | Severity | Description |
|------|----------|-------------|
| `unannotated-rest-endpoint` | WARNING | JAX-RS endpoint missing `@RolesAllowed`, `@Authenticated`, `@PermitAll`, `@DenyAll`, or `@PermissionsAllowed` |
| `graphql-missing-auth` | WARNING | SmallRye GraphQL `@Query`/`@Mutation` without security annotation |
| `http-policy-only-auth` | WARNING | Auth configured only via HTTP policy without annotation-level enforcement |

### Injection (9 rules)

| Rule | Severity | CWE | Cross-file | Description |
|------|----------|-----|------------|-------------|
| `command-injection` | ERROR | CWE-78 | Yes | Untrusted input in `Runtime.exec()` / `ProcessBuilder` |
| `jpql-injection` | ERROR | CWE-89 | Yes | Untrusted input in JPQL `EntityManager.createQuery()` |
| `panache-hql-injection` | ERROR | CWE-89 | Yes | Untrusted input in Panache HQL `find()` / `list()` |
| `path-traversal` | ERROR | CWE-22 | Yes | Untrusted input in file path construction |
| `qute-xss-injection` | ERROR | CWE-79 | Yes | Untrusted input in Qute templates without HTML encoding |
| `ssrf-rest-client` | ERROR | CWE-918 | Yes | Untrusted input in Quarkus REST Client / `URI.create()` / `new URL()` |
| `ssrf-url-connection` | ERROR | CWE-918 | Yes | Untrusted input in `URL.openConnection()` / `openStream()` / `getContent()` |
| `xpath-injection` | ERROR | CWE-643 | Yes | Untrusted input in `XPath.evaluate()` / `XPath.compile()` |
| `open-redirect` | ERROR | CWE-601 | Yes | Untrusted input in `Response.seeOther()`, `RestResponse.seeOther()`, `sendRedirect()` |

### Misconfiguration (6 rules)

| Rule | Severity | Description |
|------|----------|-------------|
| `cors-wildcard` | WARNING | CORS configured with wildcard origin |
| `csrf-missing-filter` | WARNING | REST endpoint handling state changes without CSRF filter |
| `weak-tls-protocol` | ERROR | TLS version below 1.2 configured |
| `cache-result-context-leak` | WARNING | `@CacheResult` on method accessing request-scoped context |
| `insecure-temp-file` | WARNING | Temp file created with predictable name or insecure permissions |
| `scope-leak-field-injection` | WARNING | `@ApplicationScoped` bean with `@RequestScoped` field injection |

## Taint Sources

All injection rules track taint from these input sources:

| Source | Annotations |
|--------|-------------|
| **JAX-RS (javax + jakarta)** | `@QueryParam`, `@PathParam`, `@FormParam`, `@MatrixParam`, `@HeaderParam`*, `@CookieParam`, `@BeanParam` |
| **Quarkus REST** | `@RestQuery`, `@RestPath`, `@RestForm`, `@RestHeader`*, `@RestCookie`, `@BeanParam` |
| **Vert.x** | `RoutingContext.request().getParam()`, `.queryParam()`, `.getBodyAsString()` |
| **GraphQL** | `@Query`, `@Mutation` method parameters |
| **WebSocket** | `@OnMessage` method parameters |

*\*HeaderParam/RestHeader excluded from command-injection, path-traversal, and ssrf rules where header-sourced attacks are less realistic.*

Both `javax.ws.rs.*` and `jakarta.ws.rs.*` namespaces are supported (Quarkus 2.x and 3.x).

## Usage

### With Semgrep Pro (recommended — enables cross-file analysis)

```bash
semgrep scan --pro --config auto --config ./Quarkus_final/ <target-directory>
```

### With Semgrep OSS (single-file only)

```bash
semgrep scan --config ./Quarkus_final/ <target-directory>
```

### Run rule tests

```bash
cd Quarkus_final/java/quarkus/injection
for rule in *.yaml; do
  name="${rule%.yaml}"
  ext="java"; [ -f "${name}.properties" ] && ext="properties"
  semgrep --test --config "$rule" "${name}.${ext}"
done
```

## Test Coverage

Each rule includes:

- **Unit tests** (`injection/<rule>.java`) — `// ruleid:` and `// ok:` annotated test cases covering vulnerable patterns, safe patterns, multiple annotation types, and edge cases
- **Adversarial tests** (`tests/adversarial/`) — evasion attempts and tricky patterns
- **Cross-file tests** (`tests/interfile/`) — controller + service pairs using Jakarta EE imports, with both vulnerable and safe variants

## Directory Structure

```
Quarkus_final/
  java/quarkus/
    auth/                    # 3 auth rules + tests
    injection/               # 9 injection rules + tests
    misconfig/               # 6 misconfig rules + tests
    tests/
      adversarial/           # 6 adversarial test files
      interfile/             # 9 cross-file test categories
        cmd/                 #   vuln/ + safe/ pairs
        jpql/
        panache/
        path/
        redirect/
        ssrf/
        ssrf-url-connection/
        xpath/
        xss/
```

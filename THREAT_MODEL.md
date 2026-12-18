# Threat Model

Starlette is an ASGI framework and toolkit for building HTTP and WebSocket applications in Python. This page defines
what counts as a vulnerability in the library.

## Scope

**Covered:** code in the `starlette` package.

**Not covered:** ASGI servers (such as Uvicorn), reverse proxies and WAFs, optional dependencies (`python-multipart`,
`itsdangerous`, `jinja2`, `httpx2`, `pyyaml`, `opentelemetry-api`), deprecated `WSGIMiddleware`, frameworks built on
Starlette (such as FastAPI), and your application code.

## Trust boundaries

- **Untrusted:** incoming HTTP requests and WebSocket messages from clients, including the method, path, query string,
  headers (such as `Host`, `Origin`, `Cookie`, `Range`, `Content-Type`, `Content-Length`, and `X-Forwarded-*`), and
  request body.
- **Trusted:** the ASGI server and connection metadata it controls (`type`, `scheme`, `root_path`, `server`, `client`,
  `asgi`), your application code, route and middleware configuration, middleware ordering, secret keys, template files,
  and the contents of directories passed to `StaticFiles` or `FileResponse`.

## Security goals

- With `follow_symlink=False`, `StaticFiles` only serves regular files inside the configured `directory` and `packages`
  paths and does not follow symlinks outside them.
- `RequestBodyLimitMiddleware` enforces `max_body_size` on HTTP request bodies, including requests without
  `Content-Length` or with an understated `Content-Length`.
- `FormParser` and `MultiPartParser` enforce `max_fields`, `max_files`, and `max_part_size` (for non-file text fields).
- `FileResponse` bounds `Range` header parsing with `max_ranges` and rejects headers with no valid or satisfiable ranges
  (ignoring individual malformed components when another valid range remains).
- `SessionMiddleware` signs and verifies session cookies with your `secret_key` and enforces `max_age` and configured
  cookie flags.
- `TrustedHostMiddleware` rejects requests whose `Host` header does not match `allowed_hosts` when `"*"` is not
  allowed.
- `CORSMiddleware` grants cross-origin access only to configured origins, and enforces configured methods and headers on
  preflight requests.
- `AuthenticationMiddleware` exposes the credentials returned by your `AuthenticationBackend`, and `@requires` enforces
  its scopes before running a decorated endpoint.
- `Jinja2Templates` enables Jinja2's default autoescaping (`.html`, `.htm`, and `.xml` templates) when initialized with
  `directory`.
- Framework-generated redirects (trailing-slash redirects, `StaticFiles` directory redirects, `HTTPSRedirectMiddleware`,
  and `TrustedHostMiddleware` `www` redirects) do not redirect to attacker-controlled hosts via path manipulation.
- CPU and memory use stay proportional to the size of the input.
- Request, response, file, and session data are isolated per request.

## What counts as a vulnerability

- Memory, disk, or CPU use out of proportion to the input (such as ReDoS or amplification), or a bypass of a configured
  limit (`RequestBodyLimitMiddleware`, `max_fields`, `max_files`, `max_part_size` for non-file fields, or
  `FileResponse.max_ranges`).
- Serving a file outside the directories configured in `StaticFiles`, or following a symlink outside them when
  `follow_symlink` is `False`.
- Bypassing a security middleware (`TrustedHostMiddleware`, `CORSMiddleware`, `HTTPSRedirectMiddleware`,
  `AuthenticationMiddleware`, or `@requires`).
- Forging, tampering with, or bypassing expiration of a `SessionMiddleware` cookie without the `secret_key`.
- Open redirect, cross-site scripting (XSS), or header injection caused by Starlette itself rather than untrusted data
  passed by your application.
- Request, response, file, or session data exposed to a different request.

## What does not count

Report these as public issues if you think they are bugs.

| Report | Why it is not a vulnerability |
|---|---|
| Passing untrusted input to `FileResponse`, `RedirectResponse`, response headers, `HTMLResponse`, or template names | Starlette serves the path, redirects to the URL, sets the header, or renders the content you pass to it. Validating user input is your job |
| Reading the contents of a `SessionMiddleware` cookie | Session cookies are signed for integrity, not encrypted for confidentiality. Do not store secrets in the session |
| Reusing a valid session cookie after logout | `SessionMiddleware` is stateless and cookie-based, so a signed cookie stays valid until `max_age` expires or you rotate `secret_key` |
| Missing CSRF protection, rate limiting, or security headers (`CSP`, `HSTS`, `X-Frame-Options`) | Starlette is a minimal toolkit and does not bundle these by default. Add them in middleware or in your reverse proxy |
| `Host` header injection without `TrustedHostMiddleware` (or with the default `allowed_hosts=["*"]`) | The client controls the `Host` header. Configure `TrustedHostMiddleware` with explicit `allowed_hosts`, or validate the host in your proxy, when building absolute URLs |
| Memory or disk use from large bodies without a body limit, or file uploads exceeding `max_part_size` | `max_part_size` limits non-file text fields only, and Starlette does not set a global body limit by default. Use `RequestBodyLimitMiddleware` or set limits in your ASGI server or reverse proxy |
| Issues in `WSGIMiddleware` | `WSGIMiddleware` is deprecated in favor of `a2wsgi` |
| Stack traces or source code exposed when `debug=True` | `debug=True` is for local development only and intentionally returns detailed error responses |
| Permissive middleware configuration (such as `allow_origins=["*"]` with `allow_credentials=True`, overly broad `allow_origin_regex`, `StaticFiles(follow_symlink=True)`, or `SessionMiddleware(https_only=False)`) | Starlette enforces the configuration you pass to it |
| HTTP request smuggling, header framing, TLS, or slowloris and connection exhaustion | Wire-level HTTP parsing, TLS, timeouts, and connection limits belong to your ASGI server or reverse proxy |
| An unhandled exception on malformed input that only fails that request | It fails that one request, and it is fixed as a normal bug |
| Issues limited to `TestClient` or misuse of `TestClient` in production | `TestClient` is a testing helper built on `httpx2`, not a production server or client |
| Vulnerabilities in optional dependencies or ASGI servers, or older minimum version bounds | Report those to the upstream project unless Starlette misuses the dependency. Upgrade the dependency in your environment; Starlette only raises minimum versions when its constraints block a fixed release or a newer API is required |
| Filesystem races in directories writable by untrusted users or processes | `StaticFiles` and `FileResponse` assume the served directories are controlled by trusted users and processes; `follow_symlink=False` is not a sandbox against local writers |
| Compression side channels (such as BREACH) with `GZipMiddleware` | Avoid compressing responses that combine secrets with attacker-controlled reflected input when compression side channels are in scope |
| Unauthenticated or unbounded WebSocket connections | Authenticating WebSocket connections and limiting message size, rate, and idle timeouts belong to your application and ASGI server |

## Your responsibilities

- Leave `debug=False` in production.
- Set request body size limits with `RequestBodyLimitMiddleware` or in your ASGI server or reverse proxy.
- Configure `TrustedHostMiddleware` with explicit `allowed_hosts` (or enforce `Host` in your proxy) whenever you build
  absolute URLs, such as with `request.url_for()`.
- Use a strong, secret `secret_key` and `https_only=True` with `SessionMiddleware` in production, and do not store
  secrets in session cookies.
- Treat all client-supplied values (including `UploadFile.filename`, headers, query parameters, and path parameters) as
  untrusted before using them in file paths, redirects, response headers, or HTML.
- Keep `follow_symlink=False` in `StaticFiles` unless you control every symlink inside the served directory, and do not
  let untrusted users or processes write to served directories.
- Authenticate WebSocket connections before accepting them and enforce message size, rate, and connection limits in your
  application or ASGI server.
- Place security middleware (`TrustedHostMiddleware`, `HTTPSRedirectMiddleware`, `RequestBodyLimitMiddleware`,
  `CORSMiddleware`) in the right order and add CSRF protection, rate limiting, and security headers for your threat
  profile.

## Reporting

Report vulnerabilities privately through a
[GitHub security advisory](https://github.com/Kludex/starlette/security/advisories/new). Include a minimal proof of
concept, the affected Starlette version, and the security impact.

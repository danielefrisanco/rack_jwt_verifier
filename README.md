RackJwtVerifier
===============

A Rack middleware that authenticates requests with JSON Web Tokens (JWT): the resource-server half of OAuth 2 / OpenID Connect, for any issuer that publishes a JSON Web Key Set (JWKS).

It verifies the signature against the issuer's public keys — from a **JWKS endpoint**, a **key set in your own process**, a **PEM URL** or a **static key** — or, as an explicit opt-in for internal services, against a **shared HMAC secret**; validates the standard claims and the token type, caches key material, handles key rotation, and puts the verified token into the Rack environment for your application. Works with any Rack application, including Ruby on Rails.

Features
--------

*   **Key sources:** `jwks_url` (what Keycloak, Auth0, Okta, Entra ID, Cognito, Google… publish), `jwks` (a key set you already hold), `public_key_url` (a PEM public key or X.509 certificate), a static `public_key`, or — opt-in — a `shared_secret` for HMAC.
*   **Algorithms:** `RS256` by default; `RS*`, `PS*`, `ES*` via `algorithms:`; `HS256`/`HS384`/`HS512` only with `shared_secret`. HS and RS/ES can never be enabled together, and `none` is always refused — at boot.
*   **Claim validation:** `exp` (required), `nbf`, and `iss`/`aud` — which you must configure, or opt out of explicitly.
*   **Token type:** `require_typ: "at+jwt"` accepts access tokens only, so an id_token of the same issuer cannot be used as one.
*   **Scopes:** `require_scopes:` answers `403` with an RFC 6750 `insufficient_scope` challenge; `RackJwtVerifier.token(env)` and an opt-in Rails mixin cover per-route checks.
*   **MCP / RFC 9728:** `resource_metadata:` adds the metadata URL to every challenge.
*   **Replay protection:** optional `replay_cache:` remembers each `jti` until the token expires.
*   **Key rotation:** unknown `kid` or a signature mismatch triggers a rate-limited refetch, so rotated keys are picked up without waiting for the cache TTL.
*   **Caching:** in-process by default; plug in any `read`/`write` cache store (e.g. `ActiveSupport::Cache`) so all workers share one fetched key.
*   **Hardened fetch:** HTTPS enforced, redirects never followed, 5 s timeouts, 64 KB size cap, bad responses never cached.
*   **Rack 2 and 3**, `Rack::Lint`-clean responses, RFC 6750 `WWW-Authenticate` challenges, optional JSON error bodies, path skipping, custom error hook.

Installation
------------

```ruby
gem 'rack-jwt-verifier'
```

```bash
$ bundle install
```

Requires Ruby 3.1+, Rack 2.2 or 3.x, and ruby-jwt 2.8+ or 3.x. **ruby-jwt 3.3.1 or newer is recommended**: the 2.x line has a known hole without a fix ([GHSA-gp6v-qjfx-hrxc](https://github.com/advisories/GHSA-gp6v-qjfx-hrxc), an `nbf` that is not a number skips the not-before check). This gem closes it itself on every supported version, but your own calls to `JWT.decode` are only covered by the newer ruby-jwt.

Quick start
-----------

```ruby
# config/application.rb (Rails) or config.ru (plain Rack)
Rails.application.config.middleware.use RackJwtVerifier::Middleware,
  jwks_url: "https://sso.example.com/.well-known/jwks.json",
  require_typ: "at+jwt",              # access tokens only (RFC 9068)
  decode_options: {
    iss: "https://sso.example.com",   # who must have issued the token
    aud: "my-api"                     # who the token must be for
  }
```

`iss` and `aud` are required: the middleware refuses to boot without them (see [Claim validation](#claim-validation-decode_options)). `require_typ` is optional because not every issuer sets the header, but use it if yours does (see [Token type](#token-type-require_typ)).

Then, in your application:

```ruby
token = RackJwtVerifier.token(request.env)  # nil if no token was sent
token.subject                               # claims["sub"]
token.scopes                                # => ["read:invoices", ...]
token.claims                                # the whole payload
```

See [Reading the token in your app](#reading-the-token-in-your-app).

Key sources
-----------

Exactly one of these must be given.

| Option | What it serves | Notes |
| -- | -- | -- |
| `:jwks_url` | A JSON Web Key Set (`{"keys":[…]}`) | Tokens are matched by their `kid` header. Recommended — this is what nearly every provider publishes. |
| `:jwks` | The same key set, already in this process: a callable, a JWKS `Hash`, a `JWT::JWK::Set`, or an `Array` of public keys | No network access. See [In-process key set](#in-process-key-set). |
| `:public_key_url` | A single PEM public key **or** an X.509 certificate | Fine for providers that expose one key. |
| `:public_key` | A PEM string, certificate PEM, or `OpenSSL::PKey` | No network access at all. Handy for `ENV["SSO_PUBLIC_KEY"]`. |
| `:shared_secret` | An HMAC secret: a `String`, or `{ env: "VAR_NAME" }` | Enables `HS256`/`HS384`/`HS512`. For a small trusted set of internal services only — see below. |

URLs must be `https://`. Pass `allow_insecure_http: true` to permit `http://` **in development only** — over plaintext HTTP an attacker on the network path can swap the key and mint arbitrary tokens.

```ruby
# Static key from the environment
use RackJwtVerifier::Middleware,
  public_key: ENV.fetch("SSO_PUBLIC_KEY"),
  decode_options: { iss: "https://sso.example.com", aud: "my-api" }

# EC keys need the algorithm list widened
use RackJwtVerifier::Middleware,
  jwks_url: "https://sso.example.com/.well-known/jwks.json",
  algorithms: %w[RS256 ES256],
  decode_options: { iss: "https://sso.example.com", aud: "my-api" }
```

Tokens without a `kid` header are rejected when using `jwks_url`. If your provider does not set one, add `decode_options: { allow_nil_kid: true }` — the first key in the set is then used.

`EdDSA` is not in scope: ruby-jwt 2.x only provides it through the native `rbnacl` gem and 3.x through `jwt-eddsa`; neither is a dependency here.

### In-process key set

An authorization server that guards its own API verifies **its own tokens**. It should not fetch its JWKS over HTTP from itself, and while it rotates keys it has two of them, so a single `public_key` is not enough. Give it the key set directly:

```ruby
Rails.application.config.middleware.use RackJwtVerifier::Middleware,
  jwks: -> { SigningKey.jwks },       # e.g. { keys: [{ kty: "RSA", kid: "…", n: "…", e: "AQAB" }, …] }
  require_typ: "at+jwt",
  decode_options: { iss: "https://sso.example.com", aud: "https://sso.example.com/api" }
```

`jwks:` accepts:

*   **A callable** returning any of the forms below. It is called on every verification and the gem remembers nothing in between, so how fresh the keys are is up to you. If it takes an argument, it receives the options ruby-jwt passes to a JWKS loader: `{ kid: "…" }` first, then `{ kid: "…", kid_not_found: true, invalidate: true }` if the set has no such `kid`, and `{ invalidate: true }` if a signature did not verify. A callable that caches should drop its cache on `invalidate`. Anyone can send a token with a made-up `kid`, so limit how often that may reach your database.
*   **A JWKS `Hash`** (String or Symbol keys) or a **`JWT::JWK::Set`**: read once at boot, and copied, so later changes to your object have no effect.
*   **An `Array`** of PEM strings, certificates or `OpenSSL::PKey` objects. Each key gets its RFC 7638 thumbprint as `kid`, so this fits issuers that use the thumbprint as `kid`.

**Rotation.** Publish both keys in the set, sign with the new one, and drop the old one when its last token has expired. Tokens are matched by `kid`, nothing is fetched, and with a callable no restart is needed.

**Checked at boot**, with a `ConfigurationError`: an empty set, several keys of which one has no `kid`, a symmetric key, or a callable that raises. This means that the callable **runs once whenever the middleware is built**, with an empty options hash. A callable that fails *later* makes the request a `503`, like a JWKS endpoint that is down.

**Booting without keys.** Rails builds its middleware on every boot, including those that have no keys yet: the first `db:migrate`, or `assets:precompile` in a Docker build. Keep the middleware mounted there and give it a throwaway public key, whose private half nobody has:

```ruby
jwks: keys_available ? -> { SigningKey.jwks } : [OpenSSL::PKey::RSA.new(2048).public_key]
```

If `keys_available` is ever wrong in production, every token is refused with a `401`: the API is down, but not open. The condition is read once, at boot, so restart the application when the keys are there. Requests without a token are treated as always, so this does not replace `require_token: true`.

Leaving the middleware out of such boots works as well, but if that condition is ever wrong in production, the API runs **without any protection**, and nothing tells you.

### Shared secret (HMAC) — internal services only

Asymmetric keys are the default and the recommended path: the verifier only ever holds a *public* key, so a compromised API cannot mint tokens. A shared secret is different — **every service holding it can mint tokens for every audience**. Use `shared_secret` for a small, trusted set of internal services that you control on both ends, and keep the set of holders small. For anything else, use an OAuth 2 issuer and `jwks_url`.

```ruby
use RackJwtVerifier::Middleware,
  shared_secret: { env: "JWT_SERVICE_SECRET" },     # or the String itself: ENV.fetch("JWT_SERVICE_SECRET")
  algorithms: ["HS256"],                           # default with shared_secret; HS384/HS512 also allowed
  decode_options: { iss: "main_app_sso", aud: "billing_api" }
```

Guardrails, all enforced at boot with a `RackJwtVerifier::ConfigurationError`:

*   The secret must be at least **32 / 48 / 64 bytes** for HS256 / HS384 / HS512 (RFC 7518 §3.2). `openssl rand -hex 32` produces a 64-byte hex string that satisfies all three.
*   `shared_secret` cannot be combined with any other key source, and `HS*` cannot appear in `algorithms` without it, nor next to `RS*`/`ES*`/`PS*`. This closes the classic algorithm-confusion attack in which an attacker signs a token with `HS256` using the *public* key as the secret.
*   `none` is refused everywhere, in any spelling, including through `decode_options` (whose keys must be Symbols: ruby-jwt would let a String `"algorithm"` override the checked list).

Caching and key rotation
------------------------

Fetched key material is cached for `cache_ttl` seconds (default 300). The default store is a per-process `InProcessCache`; for multi-process or multi-host deployments pass any object with the standard cache-store interface — `read(key)` and `write(key, value, expires_in: seconds)` — so the provider is contacted once per TTL rather than once per worker:

```ruby
# config/initializers/rack_jwt_verifier.rb
Rails.application.config.middleware.use RackJwtVerifier::Middleware,
  jwks_url: ENV.fetch("SSO_JWKS_URL"),
  cache_store: Rails.cache,               # any ActiveSupport::Cache::Store works
  decode_options: { iss: ENV.fetch("SSO_ISSUER"), aud: "my-api" }
```

The object must be a cache **store**, not a raw client — a `redis-rb` connection does not respond to `read`/`write`; wrap it in `ActiveSupport::Cache::RedisCacheStore`. Cache keys are namespaced (`rack_jwt_verifier:jwks:<url digest>`) so several middlewares can share one store.

**Rotation.** When a token's `kid` is not in the cached set (JWKS), or its signature does not verify against the cached key (PEM), the middleware refetches once and retries. Refetches are rate-limited to one per `refetch_interval` seconds (default 60) so a flood of forged tokens cannot become a flood of requests to your provider.

Within one process only one thread performs a fetch on a cold cache; the others wait for it.

Options
-------

An option that is not listed here is refused at boot with a `ConfigurationError` that names it, so a typo in a security option cannot pass for a check.

### Middleware

| Option | Default | Purpose |
| -- | -- | -- |
| `:require_token` | `false` | `true`: a request with no `Bearer` token gets a `401`. `false`: it is passed through with no payload set, and your application decides. |
| `:skip` | `[]` | Paths that bypass the middleware entirely: exact strings (`"/health"`), regexps (`%r{\A/public/}`), or callables on the env (`->(env) { env["REQUEST_METHOD"] == "OPTIONS" }`). See [Skip rules](#skip-rules). |
| `:env_key` | `"rack_jwt_verifier.payload"` | Rack env key that receives the verified claims. `RackJwtVerifier.token(env)` works with any value. |
| `:json_errors` | `false` | Render `401`/`403`/`503` bodies as `{"error": "...", "error_description": "..."}` with `content-type: application/json`. |
| `:on_error` | — | `->(env, reason, exception) { … }` returning a Rack response to use instead of the default, or `nil` to keep the default. `reason` is `:missing_token`, `:invalid_token`, `:insufficient_scope`, `:key_unavailable` or `:replay_cache_unavailable`. |
| `:logger` | `env["rack.logger"]` | Rejected tokens log at `warn`, key-fetch failures at `error`. Falls back to the request's `rack.logger` (`Rails.logger` in Rails), then to silence. |
| `:require_scopes` | `[]` | Scopes every token must grant. A token lacking one gets `403` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"`. Implies `require_token: true`. See *Scopes*. |
| `:require_typ` | not checked | Accepted `typ` header(s), a String or an Array, e.g. `"at+jwt"`. **Recommended for every OAuth 2 resource server.** See [Token type](#token-type-require_typ). |
| `:resource_metadata` | — | `https://` URL of your RFC 9728 metadata document, added to every challenge. See [MCP](#mcp--protected-resource-metadata). |
| `:require_iss_aud` | `true` | Refuse to boot unless `decode_options` sets both `iss` and `aud`. `false` logs a warning instead. |
| `:replay_cache` | off | `true` to record each `jti` in `cache_store`, or a cache store to record it in. See *Replay protection*. |

### Key fetching

| Option | Default | Purpose |
| -- | -- | -- |
| `:algorithms` | `["RS256"]` (`["HS256"]` with `shared_secret`) | Accepted signing algorithms. `HS*` only with `shared_secret`; never mixed. |
| `:cache_store` | `InProcessCache.new` | See *Caching* above. |
| `:cache_ttl` | `300` | Seconds to cache fetched key material. |
| `:refetch_interval` | `60` | Minimum seconds between rotation-triggered refetches. |
| `:http_timeout` | `5` | Open and read timeout, in seconds, for the key fetch. |
| `:allow_insecure_http` | `false` | Permit a plain `http://` URL. Development only. |

Responses over 64 KB are refused — a PEM key is under 1 KB and a JWKS a few KB.

### Claim validation (`:decode_options`)

Everything here is handed to `JWT.decode`. Keys must be Symbols.

| Option | Default | Purpose |
| -- | -- | -- |
| `:iss` | — | **Required.** The issuer the token must carry (a String, or an Array of accepted issuers). |
| `:aud` | — | **Required.** The audience the token must carry. |
| `:sub` | — | The subject the token must carry. |
| `:leeway` | `60` | Clock-skew tolerance, in seconds, for `exp` and `nbf`. `0` for strict timing. |
| `:required_claims` | `["exp"]` | Claims that must be present. ruby-jwt only *checks* `exp` when it is there; requiring it means a token without an expiry is refused rather than valid forever. |
| `:verify_expiration` | `true` | Check `exp`. Leave on. |
| `:verify_not_before` | `true` | Check `nbf`. Leave on. |
| `:allow_nil_kid` | `false` | JWKS only: accept tokens without a `kid`. |

`exp`, `nbf` and `iat` must be JSON numbers when present; a token where one is not is refused, whatever the ruby-jwt version.

`decode_options[:jwks]` is deprecated in favour of the [`jwks:`](#in-process-key-set) key source, and will be refused in 0.5.0.

> The `jwt` gem only checks `iss`/`aud`/`sub` when the matching `verify_iss`/`verify_aud`/`verify_sub` flag is also `true`. This middleware switches the flag on automatically whenever you supply a value, so `iss: "…"` really is enforced. An explicit `verify_iss: false` next to `iss:` is respected.

**`iss` and `aud` are required.** A key proves who *signed* a token, not who it was *for* — and a shared secret proves even less. `Middleware.new` raises `ConfigurationError` when either is missing. If you genuinely cannot check them (a provider that sets no `aud`, say), pass `require_iss_aud: false`; the middleware then logs a warning at boot instead.

Token type (`require_typ`)
--------------------------

**Set `require_typ: "at+jwt"` on any OAuth 2 resource server whose issuer follows RFC 9068.** Without it, an id_token can pass for an access token:

1.  An OpenID Connect issuer signs its id_tokens and its access tokens with the same key, and both carry the same `iss`.
2.  An id_token's `aud` is the `client_id`. If the client did not ask for a particular resource, that is often the `aud` of its access tokens too.
3.  So a service configured with that `iss` and `aud: "<client_id>"` accepts the id_token as a bearer credential. An id_token is meant for the client alone, and is handed around and logged accordingly.

`require_scopes` happens to catch this, since an id_token has no scopes, but only on services that require one. What reliably tells the two apart is the `typ` header: `at+jwt` for access tokens (RFC 9068 §2.1), usually `JWT` for id_tokens.

```ruby
use RackJwtVerifier::Middleware,
  jwks_url: "https://sso.example.com/.well-known/jwks.json",
  require_typ: "at+jwt",
  decode_options: { iss: "https://sso.example.com", aud: "my-client-id" }
```

The comparison ignores case and an `application/` prefix (`AT+JWT` and `application/at+jwt` match, as RFC 9068 §4 asks). A token with another `typ`, or none, gets a `401 invalid_token` that names the expected type. Pass an Array to accept several.

It is off by default because many issuers send no `typ`, or `JWT` for everything. Look at a token of yours before switching it on: `JWT.decode(token, nil, false).last`.

Reading the token in your app
-----------------------------

`RackJwtVerifier.token(env)` returns the verified token, or `nil` if the request carried none (or its path was skipped):

```ruby
token = RackJwtVerifier.token(env)

token.claims       # the payload Hash
token.header       # the JOSE header Hash: alg, kid, typ
token.subject      # claims["sub"]
token.client_id    # claims["azp"] || claims["client_id"]
token.scopes       # => ["read:invoices"]
token.scope?("read:invoices", "write:invoices")   # all of them?
token.jti, token.audience, token.issuer
token.expires_at   # a Time
```

The raw Hashes are in `env["rack_jwt_verifier.payload"]` (or your `:env_key`) and `env["rack_jwt_verifier.header"]`.

### Rails

The mixin is opt-in; the gem does not load or depend on Rails.

```ruby
require "rack_jwt_verifier/rails"

class ApplicationController < ActionController::API
  include RackJwtVerifier::ControllerHelpers
end

class InvoicesController < ApplicationController
  before_action -> { require_scope!("read:invoices") }

  def index
    render json: Invoice.where(owner: current_token.subject)
  end
end
```

*   `current_token` is `RackJwtVerifier.token(request.env)`.
*   `require_scope!(*scopes)` lets the request go on only if the token grants every scope. Otherwise the client gets the response the middleware's `require_scopes` would have sent, `json_errors`, `resource_metadata` and `on_error` included: a `403 insufficient_scope`, or a `401` without a token.
*   It works by raising (`InsufficientScopeError`, `MissingTokenError`) and rendering in a `rescue_from`, so an action it is called from stops there. Rails tries the `rescue_from` declared last first, so if you have one for `StandardError`, put it *above* the `include`.

Scopes
------

Scopes are read from a `scopes` claim (an Array of Strings) or, failing that, an OAuth-style space-delimited `scope` String.

Require scopes globally on the middleware:

```ruby
use RackJwtVerifier::Middleware, jwks_url: "…", decode_options: { … },
  require_scopes: ["read:invoices"]
```

A token lacking any of them is refused with `403` and

```
WWW-Authenticate: Bearer error="insufficient_scope", error_description="Token lacks required scope(s): read:invoices", scope="read:invoices"
```

(`reason` is `:insufficient_scope` for `on_error` and JSON bodies; the hook receives a `RackJwtVerifier::InsufficientScopeError` with `#required` and `#missing`). `require_scopes` implies `require_token: true`.

For per-route checks, use `token.scope?` or `require_scope!` ([above](#reading-the-token-in-your-app)), or the helper they are built on, which takes any claims Hash:

```ruby
RackJwtVerifier::Scopes.from(claims)                            # => ["read:invoices"]
RackJwtVerifier::Scopes.include?(claims, "write:invoices")      # => false
RackJwtVerifier::Scopes.missing(claims, %w[read:x write:x])     # => ["write:x"]
```

MCP / protected resource metadata
---------------------------------

A client of a [Model Context Protocol](https://modelcontextprotocol.io) server finds the authorization server through the `401` it gets first: the challenge points to the resource's metadata document (RFC 9728 §5.1). Set the URL and the middleware adds it to every challenge:

```ruby
use RackJwtVerifier::Middleware, …,
  require_token: true,
  resource_metadata: "https://mcp.example.com/.well-known/oauth-protected-resource"
```

```
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"
WWW-Authenticate: Bearer error="invalid_token", error_description="…", resource_metadata="https://…"
WWW-Authenticate: Bearer error="insufficient_scope", error_description="…", scope="…", resource_metadata="https://…"
```

It must be an absolute `https://` URL. Serving the document is up to your application, and its path must be reachable without a token: add it to `skip:` if this middleware covers it. A response from your own `on_error` hook is sent as it is, without the parameter.

Skip rules
----------

Strings and regexps are matched against `SCRIPT_NAME + PATH_INFO` the way a router sees it: repeated slashes count as one and a trailing slash is dropped. Rails serves `//api/users/` as `/api/users`, so a rule must judge it as `/api/users` too, or a rule such as "everything except `/api`" could be walked around.

*   `"/health"` skips `/health`, `//health` and `/health/`, but not `/health/live`.
*   A regexp never sees a trailing slash: `%r{\A/public/}` matches `/public/logo.png` but not `/public/`. Use `%r{\A/public(/|\z)}` to cover both.
*   Percent-escapes are not decoded and dot segments (`/a/../b`) not resolved; Rails' router does not do so either.
*   A **callable gets the raw env**. If it looks at the path, it has to normalise it itself.

Replay protection
-----------------

Off by default. With `replay_cache:` each verified token's `jti` is remembered until the token's `exp` (plus leeway), and a second presentation is refused with `401 invalid_token`. Tokens without a `jti` are refused too.

```ruby
use RackJwtVerifier::Middleware, …,
  cache_store: Rails.cache,
  replay_cache: true              # record jtis in cache_store …
  # replay_cache: Rails.cache     # … or in a store of their own
```

*   The store is the same `read`/`write` abstraction as `cache_store`. `true` uses `cache_store` (or a fresh `InProcessCache` when none was given). An **in-process store only detects replays within one worker**; use a shared store (`Rails.cache` on Redis/Memcached) for real protection.
*   Use it only where every request carries a fresh token. OAuth 2 clients normally reuse an access token until it expires, and every request after the first would be refused.
*   The check runs only after every other check passed, so an expired or mis-signed token cannot "burn" a `jti`.
*   A replay store that raises makes the request fail **closed**: `503` with `Retry-After`, reason `:replay_cache_unavailable`. You asked for the guarantee; skipping it silently would be worse than a retryable error. (The key cache, by contrast, fails open — a fetch still verifies the signature.)
*   Keys are `rack_jwt_verifier:jti:<sha256 of jti>`, written with `unless_exist: true` so stores that support it (ActiveSupport's do) close the check-then-write window.

Request flow
------------

1.  If the path matches a `:skip` rule, the request goes straight through.
2.  The token is read from `Authorization: Bearer <token>` (scheme matched case-insensitively).
    *   No token: passed through with no payload — or `401` with `WWW-Authenticate: Bearer` if `require_token: true`.
3.  Key material is read from the cache, or fetched on a miss.
4.  Signature and claims are verified.
    *   Success: claims and header are stored in the Rack env (`rack_jwt_verifier.payload`, `rack_jwt_verifier.header`) and the request continues.
    *   Invalid token (expired, bad signature, wrong issuer/audience, wrong `typ`, unknown `kid`, replayed `jti`): `401` with `WWW-Authenticate: Bearer error="invalid_token", error_description="…"`.
    *   Valid token without a required scope: `403` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="…"`.
    *   Key material unavailable (endpoint down, timeout, not a key, a `jwks:` callable that raises), or the replay store down: `503` with `Retry-After: 5` — the failure is on our side, not the client's.

`JWT::DecodeError`s raised by *your* application are never intercepted; only the middleware's own verification step is guarded.

Errors
------

| Class | Raised when |
| -- | -- |
| `RackJwtVerifier::ConfigurationError` | An unusable option set, at boot (`Middleware.new` / `Verifier.new`): an unknown option, no or several key sources, an unusable `jwks:`, `HS*` mixed with `RS*`, a short secret, missing `iss`/`aud`, an `http://` URL, … |
| `RackJwtVerifier::KeyFetchError` | Key material could not be fetched or parsed. The middleware turns it into a `503`. |
| `RackJwtVerifier::ReplayCacheError` | The replay store could not be read or written. `503`. |
| `RackJwtVerifier::ReplayedTokenError` (`< JWT::InvalidJtiError`) | A `jti` was presented twice. `401`. |
| `RackJwtVerifier::InvalidTokenTypeError` (`< JWT::DecodeError`) | The `typ` header is not one `require_typ` accepts. `401`. |
| `RackJwtVerifier::InsufficientScopeError` | Handed to `on_error` for a `403`, raised by `require_scope!`; carries `#required` and `#missing`. |
| `RackJwtVerifier::MissingTokenError` | Raised by `require_scope!` when there is no token. `401`. |

All but `ReplayedTokenError` and `InvalidTokenTypeError` inherit from `RackJwtVerifier::Error`. Token verification failures are ruby-jwt's `JWT::DecodeError` family.

HMAC between internal services (jwt_auth_client)
------------------------------------------------

This is the secondary setup, for a few internal services that call each other and share a secret; with an OAuth 2 issuer, use `jwks_url` as in the [Quick start](#quick-start). [`jwt_auth_client`](https://github.com/danielefrisanco/jwt_auth_client) 0.2.x is an issuer for it: it mints `{ iss, sub, aud, scopes, iat, nbf, exp, jti, … }` tokens with `HS256`/`HS384`/`HS512` and sends them as `Bearer` tokens. It is HMAC-only, and no asymmetric version is planned.

Issuer (`config/initializers/jwt_auth_client.rb` in the *calling* service):

```ruby
JwtAuthClient.configure do |config|
  config.shared_secret = ENV.fetch("JWT_SERVICE_SECRET")   # >= 32 bytes; openssl rand -hex 32
  config.issuer = "main_app_sso"
  config.algorithm = "HS256"
  config.service_urls = { billing_api: "https://billing.internal" }
end

BILLING = JwtAuthClient::HttpClient.call(user_id: "etl", target_service: :billing_api, scopes: ["read:invoices"])
```

Verifier (in the *receiving* service, `billing_api`):

```ruby
Rails.application.config.middleware.use RackJwtVerifier::Middleware,
  shared_secret: { env: "JWT_SERVICE_SECRET" },   # the same secret
  algorithms: ["HS256"],                          # the same algorithm
  decode_options: {
    iss: "main_app_sso",                          # jwt_auth_client's config.issuer
    aud: "billing_api"                            # the target_service the caller names
  },
  require_scopes: ["read:invoices"],              # optional
  replay_cache: true, cache_store: Rails.cache    # optional; the issuer mints a fresh jti per request
```

The claims then arrive as `env["rack_jwt_verifier.payload"]`: `sub` is the caller's `user_id`, `scopes` its scopes, and any custom claims from `Issuable#jwt_claims` (`user_id`, `email`, …) come through unchanged. The [interop spec](spec/rack_jwt_verifier/interop_spec.rb) exercises exactly this round trip against the real gem.

Security considerations
-----------------------

*   **Set `require_typ: "at+jwt"`** if your issuer does, or its id_tokens are accepted as access tokens wherever the audience matches.
*   **`iss` and `aud` are mandatory** for a reason: without them any token signed by the provider — for any application — is accepted. Opt out only when you cannot check them, and know what that means.
*   **Use HTTPS for key URLs.** `allow_insecure_http` exists for local development only. Redirects are never followed.
*   **Prefer `jwks_url`.** It supports multiple keys and `kid`-based rotation; a single PEM URL cannot express an overlap period.
*   **Keep `leeway` small.** 60 s covers real clock skew; larger values extend the life of expired tokens.
*   **Prefer asymmetric algorithms.** With a public key the verifier cannot mint tokens; with a shared secret it can. `HS*` and `RS*`/`ES*` are never accepted together — the middleware refuses to boot if you try — so a public key can never be reinterpreted as an HMAC secret.
*   **Replay protection needs a shared store** to mean anything across workers or hosts.

Design notes
------------

A few choices that are not obvious from the code:

*   **The gem is `rack-jwt-verifier`, the require path `rack_jwt_verifier`.** The hyphenated name was published first and is what users already depend on, so it stays; `lib/rack-jwt-verifier.rb` is a one-line shim so Bundler's auto-require works.
*   **Options are a positional hash, not keyword arguments.** `middleware.use Klass, hash` hands the hash over positionally, so a keyword signature would break Rails users on Ruby 3.
*   **`iss`/`aud` switch their `verify_*` flag on automatically.** ruby-jwt ignores an expected claim value unless the flag is set; requiring users to pass both is how the 0.1.0 README ended up recommending a configuration that enforced nothing.
*   **Key-fetch failures answer 503, not 401.** The client did nothing wrong; a 401 would make it discard a valid token and re-authenticate.
*   **Rotation refetches are rate-limited** (`refetch_interval`) so a stream of forged tokens cannot be turned into a stream of requests to the provider.
*   **The HMAC key-length rule lives here, not in ruby-jwt.** ruby-jwt 2.x verifies with any non-empty String; the RFC 7518 minimum is enforced by this gem.
*   **The replay store fails closed, the key cache fails open.** A key-cache miss still ends in a verified signature; a skipped replay check silently drops a guarantee the operator asked for.
*   **`exp`, `nbf` and `iat` are looked at before the signature is verified.** ruby-jwt 2.x runs them through `to_i`, which accepts text and crashes on arrays, so checking its result would be too late. The early look can only refuse a token.
*   **`require_scope!` raises instead of rendering.** Rendering does not stop an action; a `require_scope!` in the middle of one would answer `403` and still do the work.
*   **The gem does not issue tokens.** `JwtHelper` was removed in 0.4.0. Use an OAuth 2 / OpenID Connect issuer for real tokens, and `JWT.encode` in tests (`spec/support/token_factory.rb` is a helper to copy).

Development
-----------

RSpec, WebMock (no real network in tests), Timecop and RuboCop. CI runs the suite on Ruby 3.1–4.0 against Rack 2, Rack 3 and ruby-jwt 2/3.

```bash
$ bundle install
$ bundle exec rake            # specs + rubocop
$ bundle exec rspec
$ BUNDLE_GEMFILE=gemfiles/rack_2.gemfile bundle exec rspec   # the Rack 2 leg
$ BUNDLE_GEMFILE=gemfiles/jwt_2.gemfile bundle exec rspec    # the ruby-jwt 2 leg
```

The main `Gemfile` runs on Rack 3 and ruby-jwt 3. The interop specs use the released `jwt_auth_client` gem and run on every leg.

License
-------

MIT — see [LICENSE.md](LICENSE.md).

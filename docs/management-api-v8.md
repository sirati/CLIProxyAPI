# v8 Management API

The built-in management API uses `/v8/management`. Configuration endpoints follow
[config.example.yaml](../config.example.yaml). Operational endpoints are grouped
by function. Only [plugin routes](#plugin-compatibility) remain under `/v0`.

## Access

Send `Authorization: Bearer <management-key>` or `X-Management-Key: <management-key>`.
OAuth callbacks validate a pending login state and do not require a management-key
header. Home mode disables local management endpoints, including plugin routes.

Authenticated management responses include `X-CPA-SERVER-ID` when an identity
is available, including on authenticated plugin routes. Cross-origin
clients can read the header. Authentication failures, CORS preflights, OAuth
callbacks without key authentication, and non-management routes do not expose it.

`GET /v8/management/server/server-id` returns the active server identity:

```json
{"server-id":"20fb88e4-73ab-44db-b5b5-4e7120ba3368"}
```

The endpoint and its header use the same authenticated request snapshot. The
identity is distinct from the Home node identifier: Home config updates do not
replace the local runtime identity.

## Configuration endpoints

All paths below are relative to `/v8/management`.

| Path | Methods | Description |
| --- | --- | --- |
| `/config` | GET, PUT, PATCH | Read, replace, or merge the complete configuration as JSON. |
| `/config.yaml` | GET, PUT | Read or replace the complete configuration as YAML. Pass `?raw=true` on GET to read the exact stored file bytes untouched. |
| `/config/<section>/<field>` | GET, PUT, PATCH, DELETE | Read or modify a section or field using its path in the v8 tree. |

GET renders the persisted configuration in the v8 layout without migrating the
file or adding omitted runtime defaults. Pass `raw=true` (or `raw=1`) to
`GET /config.yaml` to return the exact stored configuration file bytes without
v8 projection, migration, comment rewriting, or YAML re-encoding. Successful v8
configuration writes save the latest layout; reads and rejected writes leave the
file unchanged. Historical v8 paths and request bodies remain accepted as
aliases.

`server.server-id` is a nonzero, hyphenated UUID. Successful v8 writes trim and
lowercase an explicit UUID. If the resulting identity is missing, null, blank,
or invalid, the write saves a fresh UUIDv4. For example, deleting
`/config/server/server-id` rotates the identity, while an unrelated PATCH keeps
an existing valid ID. Include the current ID when using a full replacement if
clients should continue to see the same deployment. Successful writes return
`status`, `config-version`, and the saved `server-id`; the response header matches
the saved value. A read-only configuration without an explicit ID can show its
process-local ID in the read view without persisting it. Set an explicit UUID
if a read-only deployment needs the same ID across restarts.

Only the first YAML document supplies runtime settings. JSON and path writes
preserve the remaining documents byte-for-byte; YAML PUT replaces the complete
stream and preserves the trailing documents supplied in that request. Invalid
YAML in any document rejects the write without modifying the file.

Configuration GET responses and successful writes return a strong `ETag` for
the exact stored bytes. Use it as `If-Match` to guard against lost updates. A
stale conditional write returns `412 Precondition Failed`; an unconditional
write whose file snapshot changes during processing returns `409 Conflict`.
Re-read the configuration before retrying either response.

JSON writes accept the value directly, without a `{ "value": ... }` envelope.
PUT replaces its target. PATCH merges objects and replaces lists and scalars.
Scalar field updates retain existing comments; complete replacements use the submitted document.
DELETE removes a field. Paths identify mapping keys, not array indexes; replace
an entire list to change its entries. Optional per-key `null` overrides inherit
the corresponding group value. Legacy field names are rejected by v8 writes.

| Example path | Value or purpose |
| --- | --- |
| `/config/access/api-keys` | Client authentication keys, for example `["client-key"]`. |
| `/config/api-keys` | All upstream provider groups. |
| `/config/api-keys/codex` | Codex upstream groups. |
| `/config/client/codex/optimize-multi-agent-v2` | Boolean, default `false`; applies to Codex clients across OAuth and API-key routes. |
| `/config/observability/logs/debug` | A boolean, for example `true`. |
| `/config/routing/retry/request-retry` | A number, for example `0`. |
| `/config/plugins/configs/<id>` | A plugin configuration object. |

For example, `PATCH /v8/management/config` with this body disables additional
request retries while preserving other settings:

```json
{
  "routing": {
    "retry": {
      "request-retry": 0
    }
  }
}
```

JSON reads omit TURN usernames and credentials under
`oauth.providers.codex.live-media-relay.ice-servers`; YAML reads include them.
The Home-owned revision fields
`credentials.concurrency.lifecycle-config-revision`,
`credentials.concurrency.observation-barrier-revision`, and `plugins.auth-revision`
cannot be changed through these endpoints.

### Weighted routing with session affinity

Set `routing.strategy` to `weighted-round-robin` to use per-credential integer
`weight` values (default `1`, maximum `1000000`; non-positive values are excluded).
With `routing.session-affinity` enabled, sticky requests, parent inheritance,
Guardian selections, and LCP matches also consume weighted credits without moving
existing bindings. New or reselected sessions favor under-served credentials
within the same eligible credential set. For example, with weights `3:1`, four
sticky requests to the second credential can be compensated by twelve new
requests to the first when both remain eligible.

Different priority tiers, transport preferences, and retry/cooldown candidate
sets keep separate credits; returning to a set resumes its retained credits.
Pinned requests account against the eligible pool before pinning, within the
pinned credential's priority tier and transport class, even when session affinity
is disabled. Pinned and ordinary requests share the same weighted credits. A
lower-priority binding never shifts the request ratio among higher-priority credentials.

Settled credits are capped at ±32 times the eligible pool total, so request
ratios are approximate rather than guaranteed. While reservations are in flight,
committed balances can temporarily exceed the cap; their pending offsets remain
intact until the pool settles, including when the last reservation rolls back. Sticky requests still use their binding at
the cap, but stop adding compensation when their full credit delta cannot fit.
New sessions continue repaying debt and earning credit, so excessive sticky
traffic does not starve smaller-weight peers.

Credits are local to the CPA process and reset on restart, selector replacement,
or bounded pool-cache eviction. Concurrent selections see pending credit; local
selection/binding success confirms it, while failure releases it. In Home mode,
scheduling and credit accounting remain owned by Home. With matching CPA and Home
versions, retained WebSocket responses (including Codex duplex successors) report
`home_selection.reused` through usage so Home can charge later turns without
redispatching or acquiring another concurrency slot. The scheduling model is
carried separately from the upstream model. First-turn primary usage does not
charge again. Split additional-model billing records (such as image usage) carry
`home_selection.additional` and never add scheduling charges, even when they have
independent execution IDs. Each reused execution is charged once through primary
usage; redelivery of that execution ID is deduplicated.
Compensation arrives after completion and uses Home's current eligible
pool and API-key permissions, so it remains approximate. Old peers ignore the
optional metadata; missing usage cannot compensate a reused turn.

### Codex multi-agent configuration migration

`client.codex.optimize-multi-agent-v2` is the sole runtime setting. Loading older
YAML accepts `providers.codex.optimize-multi-agent-v2`,
`oauth.providers.codex.optimize-multi-agent-v2`, and the flat
`codex.optimize-multi-agent-v2` path. The client path always wins conflicts,
including explicit `false` or `null`. If it is absent, the historical OAuth path
wins over `providers`, which wins over the flat path.

These aliases now have client-wide semantics, not OAuth-only scope. Loading does
not rewrite legacy-only settings; normalization removes aliases conflicting with
the client path. A successful v8 write migrates the aliases while preserving their
comments. Historical API paths remain usable. Home configuration publishers
need matching client schema support before emitting the new path; older YAML
payloads remain readable.

## Operational endpoints

All paths below are relative to `/v8/management`. Request and response bodies
retain the corresponding business operation's fields.

| Path | Methods | Description |
| --- | --- | --- |
| `/config/upstream/<provider>` | GET, PUT, PATCH, DELETE | Manage shared provider settings. |
| `/server/server-id` | GET | Get the active deployment UUID. |
| `/server/latest-version` | GET | Get latest release information. |
| `/requests/api-call` | POST | Make an authenticated upstream call. |
| `/routing/cooldown/reset` | POST | Clear credential cooldown and outage backoff. |
| `/routing/session-affinity` | GET, DELETE | Look up (`GET`, `session_id`, optional `provider`) or release (`DELETE`, `session_id` or `auth_index` / `name`) session-affinity bindings. |
| `/routing/availability` | GET | Evaluate local route availability and next `retry_at` ETA for `(provider, model)` with optional `session_id`, `preferred_account`, and `?watch=true` SSE push. |
| `/routing/providers/<provider>/models` | GET | Return the aggregated union of models across all enabled credentials of one provider, with tier breakdown, free-tier support, and live availability. |
| `/routing/recovery/<id>` | GET | Poll or subscribe (`?watch=true`) to recovery of an opaque recovery ticket ID. |
| `/routing/outage-backoff` | GET, DELETE | List (`GET`) or clear (`DELETE`, optional `auth_index` and/or `model` query or JSON filters) active outage backoffs: `{observed_at, backoffs: [{auth_index, model, interval_ms, next_retry_in_ms, waiting, probing}]}`. |
| `/routing/network-quarantine` | GET, DELETE | List (`GET`) or clear (`DELETE`, optional `network_hash` query or JSON filter; omitting clears all) active Antigravity risk-guard network quarantines: `{observed_at, quarantines: [{network_hash, until, remaining_ms, reason, trigger_credential_hash}]}`. |
| `/routing/model-definitions/<channel>` | GET | Get model definitions. |
| `/antigravity/quota/refresh` | POST | Run the official AGY usage command for eligible relay accounts. |
| `/antigravity/quota` | GET | Quota of each Antigravity credential, read from answers the Antigravity relay passed on; see [Antigravity relay](#antigravity-relay). |
| `/antigravity/relay/sessions` | GET | Which Antigravity account each relayed agy instance is bound to; see [Antigravity relay](#antigravity-relay). |
| `/observability/logs` | GET, DELETE | Read or clear application logs. |
| `/observability/logs/errors` | GET | List error-log files. |
| `/observability/logs/errors/<name>` | GET | Download an error-log file. |
| `/observability/logs/requests/<id>` | GET | Get a request log. |
| `/observability/usage/api-keys` | GET | Get API-key usage. |
| `/observability/usage/queue` | GET | Get queued usage events. |
| `/credentials` | GET, POST, DELETE | List, upload, or delete credential files. |
| `/credentials/models` | GET | Get credential models. |
| `/credentials/download` | GET | Download a credential file. |
| `/credentials/status` | PATCH | Change credential status. |
| `/credentials/fields` | PATCH | Change credential fields. |
| `/credentials/refresh` | POST | Refresh credentials. |
| `/credentials/verify` | POST | Run an operator-triggered, account-pinned inference verification using an isolated session and minimal 1-token prompt. |
| `/oauth/import?provider=vertex` | POST | Import a Vertex service account using a multipart `file` upload. |
| `/oauth/auth-url?provider=<provider>` | GET, POST | Start built-in or plugin OAuth (supports `name`/`auth_index` for targeted credential recovery and optional `verify` opt-in). |
| `/oauth/siwc/bind` | POST | Start SIWC binding to an existing file-backed Codex OAuth credential. |
| `/oauth/siwc/status` | GET | Read local SIWC credential status (`off`, `valid`, or `invalid`). |
| `/oauth/status?state=<state>` | GET | Get login status. |
| `/oauth/session?state=<state>` | DELETE | Cancel a login session. |
| `/oauth/callback` | GET, POST | Submit an OAuth callback. |
| `/plugins` | GET | List installed plugins (registered entries include runtime `priority`, `fused`, `artifact_sha256`, `runtime_generation`, and active `management_routes`; disabled or fused plugins advertise empty `management_routes`). |
| `/plugins/<id>` | DELETE | Delete a plugin. |
| `/plugin-routes/<id>/<subpath>` | GET, POST, PUT, PATCH, DELETE, HEAD | Atomically invoke a plugin-owned management route (`/v0/management/<subpath>`) using a dedicated prefix isolated from core `/v8/management/*`, `/v0/management/*`, and `<provider>-auth-url`; requires `X-CPA-Plugin-Generation` (per-process monotonic positive integer with random startup offset) and accepts optional `X-CPA-Plugin-SHA256` (64-char hex digest, recommended to verify binary identity across restarts). (`OPTIONS` is handled by global CORS preflight.) |
| `/plugins/store` | GET | List the plugin store (supports optional `?refresh=true` to bypass cached release checks). |
| `/plugins/store/<id>/install` | POST | Install or update a plugin. |
| `/plugins/<id>/quota` | GET, POST, DELETE | Read, fetch, or reset plugin quota. |

## Credential model aliases

`POST /credentials` and `PATCH /credentials/fields` accept `model_aliases` as an
array of objects or `null`. The canonical field takes precedence over the legacy
`model-aliases` spelling. For example, `[{"name":"upstream","alias":"public","force-mapping":true}]`
routes `public` to `upstream`. Use JSON booleans for `fork`, `force-mapping` and
`openapi`. Invalid types and nested alias patches are rejected before saving
the credential. Patching the field with `[]` or `null` clears the override.
Aliases in `models`, plugin defaults and global rules can still apply.

### Antigravity relay

The Antigravity relay (`oauth.providers.antigravity.relay`, documented in
`config.example.yaml`) lets the official Antigravity CLI (agy) run in
Google-account mode against the proxy. Each relayed call runs through the
normal credential pipeline. Pooling several credentials needs
`routing.session-affinity: true`: each agy instance (`/agy/<instance>/...`,
`/agy/<instance>/model/<model>/...`, `/agy/<instance>/account/<account>/...`,
`/agy/<instance>/account/<account>/model/<model>/...`, or
`/agy/<instance>/model/<model>/account/<account>/...`) is then one session bound
to one account.
When `/account/<account>` is present (matched by auth ID, file name, auth index,
case-insensitive email, or `account_id`), the relay applies **soft account
affinity**: when that credential is healthy and has quota, it routes the
instance to that account (preserving prompt-cache locality for forked sessions);
when that account is cooling down, out of quota, disabled, or unknown, routing
falls back normally and switches over to another healthy credential.
When `/model/<model>` is present, model-less startup control-plane calls
(`userinfo`, `loadCodeAssist`, `fetchConfig`, `fetchAvailableModels`) select an
account that can serve `<model>` immediately instead of waiting for the first
generation request. Every relayed response sets `X-CLIProxy-Auth-ID` to the
actual serving credential's auth ID, and `GET /agy/<instance>/status`
(authenticated with the relay token, with optional `?cascade_id=<id>`) reports
the bound account without making any upstream call. Non-AGY proxy routes
(`/v1/*`, `/backend-api/codex/*`, `/v1beta/*`) also emit `X-CLIProxy-Auth-ID`
and accept `X-CLIProxy-Preferred-Account: <account>` (or alias
`X-CLIProxy-Pin-Account: <account>`) or `X-CLIProxy-Parent-Session-ID: <parent_session_id>`
for soft account affinity. `GET /v8/management/routing/session-affinity?session_id=<id>`
(optional `&provider=<claude|codex|antigravity>`) looks up the live bound
credential for a Claude session UUID, Codex thread/session ID, or Antigravity
instance/cascade ID without making any upstream call. While the relay is enabled,
`/requests/api-call` refuses Antigravity credentials with 403, since only the
official CLI may call Google with them.

#### Antigravity quota

`POST /v8/management/antigravity/quota/refresh` accepts an empty object. With the relay enabled, it runs `agy usage --json` for eligible OAuth accounts, honoring any configured credential pin. At most four checks run at once. The response gives counts such as `{"refreshed":2,"failed":1}`. Read the quota endpoint below for the resulting samples and their timestamps. Failed checks leave previous readings available. A concurrent refresh returns 409 and a disabled relay returns 404.

`GET /v8/management/antigravity/quota` lists the quota of every Antigravity
credential as the relay read it from Cloud Code answers on their way to agy.
The proxy never asks Cloud Code for quota itself: `models` comes from
`fetchAvailableModels`, `summary` from `retrieveUserQuotaSummary`, and
`credits` from `loadCodeAssist`. A section no answer has filled yet has
`queried_at: null` and empty lists. Each section keeps its last values,
persisted in the KV store (`server.kv-store`) when it is enabled and in memory
otherwise.

```json
{
  "credentials": [
    {
      "auth_index": "3",
      "auth_name": "antigravity-user@example.com.json",
      "email": "user@example.com",
      "models": {
        "queried_at": "2026-11-28T10:00:00Z",
        "items": [
          {"model": "gemini-3-pro-high", "display_name": "Gemini 3 Pro (High)", "remaining_fraction": 0.8, "reset_time": "2026-11-28T15:00:00Z"}
        ]
      },
      "summary": {
        "queried_at": "2026-11-28T09:58:00Z",
        "groups": [
          {
            "display_name": "Gemini",
            "description": "Gemini models",
            "buckets": [
              {"bucket_id": "gemini-weekly", "display_name": "Weekly", "window": "WEEKLY", "remaining_fraction": 0.5, "remaining_amount": "120", "reset_time": "2026-12-01T00:00:00Z", "disabled": false}
            ]
          }
        ]
      },
      "credits": {
        "queried_at": "2026-11-28T09:58:00Z",
        "tier": "g1-pro-tier",
        "available_credits": [{"creditType": "GOOGLE_ONE_AI", "creditAmount": "500"}]
      }
    }
  ]
}
```

Field types: `queried_at` and `reset_time` are RFC 3339 strings or null;
`display_name` of a model, `remaining_fraction` and `tier` may be null;
`remaining_amount` and `available_credits` are the upstream JSON values (or
null). Top-level `buckets` of `retrieveUserQuotaSummary` that no group lists
form one more group with an empty `display_name`. Credentials are sorted by
`auth_name`.

#### Antigravity relay sessions

`GET /v8/management/antigravity/relay/sessions` lists the live relay sessions
from the session-affinity state, sorted by `instance`. It never shows tokens.
`last_used_at` is when the binding was last used and `expires_at` when it
lapses (`routing.session-affinity-ttl` later). A session whose account Google
suspended (TOS_VIOLATION or VALIDATION_REQUIRED) stays listed on that account:
its calls are refused locally until the credential is re-enabled or the
session lapses. The list is empty while session affinity is off.

```json
{
  "sessions": [
    {
      "instance": "work",
      "auth_id": "antigravity-user@example.com.json",
      "auth_index": "3",
      "auth_name": "antigravity-user@example.com.json",
      "email": "user@example.com",
      "last_used_at": "2026-11-29T17:40:00Z",
      "expires_at": "2026-11-29T18:40:00Z"
    }
  ]
}
```

`instance` is `""` for the routes without `/agy/<instance>`. Two relay tokens
that use the same instance name are two sessions and appear twice.

## OAuth

The login URL is shared by all providers. Set the required `provider` query
parameter to `claude`, `codex`, `antigravity`, `kimi`, `kimi-ai`, `xai`, `devin`,
`copilot`, `meta`, or a registered plugin provider ID. For example:

```http
GET /v8/management/oauth/auth-url?provider=codex
Authorization: Bearer <management-key>
```

Keep any provider-specific login parameters in the query string. To target recovery
at a specific existing credential, pass `name` (or `auth_index`) via query parameter
or POST JSON body; authenticating a different account will be rejected rather than
overwriting or clearing the target credential's recovery state. By default, post-login
inference verification is not executed automatically to avoid unexpected token
consumption; operators may explicitly opt in by passing `verify: true` (and optional
`verify_model`) when starting the targeted login, or trigger verification explicitly
after adoption via `POST /v8/management/credentials/verify` (`{"name":"<file>","model":"<optional-model>"}`).
The login response includes the authorization URL and a session `state` (plus `target_auth_id`
when targeted). Use that state for status queries and cancellation.

Callbacks accept `provider`, `state`, `code`, and `error` as GET query parameters
or POST JSON fields. POST also accepts `redirect_url` containing the complete
callback URL. If `provider` is omitted, it is inferred from the pending state;
an explicit provider must match that state. Poll until the status is `ok` or
`error`; `wait` means the login is still pending. Callback acceptance alone does
not mean credential exchange and persistence have completed. For `codex`, `claude`,
`antigravity`, and `devin` logins (as well as targeted re-logins), a completed
`/oauth/status` response also reports the persisted credential `auth_id` along
with `saved`, `adopted`, and recovery status fields.

Go hosts can use [`sdk/auth.PrepareOAuthReauthorization`](../sdk/auth/oauth_reauthorization.go)
to capture a target when starting a session. Keep the target on the server and
call `target.Apply` with the completed login before saving it. The default
`OAuthRequireSameAccount` policy requires a verifiable account and a complete
grant. Standalone CPA explicitly selects `OAuthFileCompatibility` to preserve
legacy filenames, plugin portals and same-domain Kimi recovery when no stable
account ID is available. The host owns session authorization, storage and
runtime adoption. See the [Go example](../sdk/auth/oauth_reauthorization_test.go).

Import uses `POST /v8/management/oauth/import?provider=vertex`. The `provider`
query parameter is required; Vertex is currently the supported import provider.

### Sign in with ChatGPT (SIWC) binding

SIWC is a second credential partition of an existing Codex credential, not a new
provider. This flow is available only in standalone CPA with local file-backed
Codex OAuth credentials. Home mode and non-file storage backends are not supported.

Start a binding with management authentication:

```http
POST /v8/management/oauth/siwc/bind
Authorization: Bearer <management-key>
Content-Type: application/json

{"name":"codex-example.json"}
```

`name` identifies an existing managed credential by its ID or file name; it is not
an arbitrary filesystem path. The credential must contain nonempty outer Codex
access and refresh tokens. A successful start returns:

```json
{
  "status": "ok",
  "url": "https://auth.openai.com/api/accounts/authorize?...",
  "state": "<random-state>",
  "flow": "siwc_bind",
  "expires_in": 300
}
```

Opening the returned URL starts authorization. Its redirect URI is fixed to
`http://127.0.0.1:1455/auth/callback`. This endpoint does not start a listener on
port 1455: for remote deployments, paste the complete URL from the browser address
bar, even if the loopback page cannot be reached, and submit it to the server:

```http
POST /v8/management/oauth/callback
Content-Type: application/json

{"provider":"codex","redirect_url":"http://127.0.0.1:1455/auth/callback?state=<state>&code=<code>&client_id=<issued-client-id>"}
```

The v8 callback also accepts `state`, `code`, and `client_id` directly as POST JSON
fields or GET query parameters. Initial SIWC binding requires the **issued**
`client_id` from the callback; the authorization URL's `dynamic_agent_client` is
not a substitute. When rebinding a credential that already stores an issued
`siwc.client_id`, the server reuses that registration on the authorization URL
(without `agent_name_hint`), accepts callbacks that omit `client_id` or return the
same `client_id`, and rejects callbacks with a different `client_id` without
exchanging tokens. Error callbacks can supply `error` instead of `code` and
`client_id`. Conflicting parameters are rejected. The target, PKCE verifier, device
ID, saved client ID, and redirect URI are retained on the server and cannot be
changed by a callback. Callback values are handed directly to the SIWC session
rather than written to legacy callback files. Neither callbacks nor status responses
return tokens.

Poll `GET /oauth/status?state=<state>` until `ok` or `error`. `wait` means binding
has not completed, including while tokens are being exchanged. Success means the
new `siwc` partition and `use_siwc=true` have been saved and published to the auth
manager. Other credential fields are retained. Rebinding explicitly replaces the
SIWC partition while reusing a valid existing device ID and issued client ID.

`DELETE /oauth/session?state=<state>` cancels a pending binding. Cancellation that
wins the commit gate prevents saving a late token response; cancellation after
commit returns `cancelled:false`. Duplicate callbacks and a second pending binding
for the same credential return `409`. Missing targets return `404`; ineligible
targets and incomplete callbacks return `400`. Deleting or replacing the target
through the v8 credential API invalidates its pending binding. An old server
returns `404` for the start endpoint; clients must not fall back to ordinary Codex
login. Sessions are process-local, expire after five minutes, and do not survive
restart; deployments with multiple independent instances require session affinity.

Query local SIWC status for a Codex credential with `GET /v8/management/oauth/siwc/status?name=<name>` (or `?auth_index=<auth_index>`). The endpoint reads local credentials and runtime rejection state without triggering refresh or upstream verification requests, and returns `{"status": "off" | "valid" | "invalid"}`.

For Codex entries, `GET /credentials` includes these non-secret summary fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `siwc_bind_supported` | boolean | This credential is eligible for the binding flow. Missing means unsupported. |
| `use_siwc` | boolean | Requests are configured to use the nested SIWC credential. |
| `siwc_status` | string | Local SIWC status: `off`, `valid`, or `invalid`. |
| `siwc_bound` | boolean | SIWC access token, refresh token, and issued client ID are present; not a live validity check. |
| `siwc_expires_at` | optional RFC3339 string | Stored SIWC expiration, when available. |
| `access_token_expires_at` | optional RFC3339 string | Active access token expiration deadline, when available. |
| `next_refresh_after` | optional RFC3339 string | Next scheduled automatic refresh check, when in the future. |
| `requires_sign_in` | boolean | Automatic renewal failed with a terminal grant rejection and independent sign-in is required. |
| `renewal_state` | string | Renewal lifecycle state: `sign_in_required`, `expired_sign_in_required`, `retry_scheduled`, `awaiting_first_renewal`, or `renewal_verified`. |
| `recovery_stage` | string | Post-login runtime adoption and verification stage: `sign_in_required`, `quota_blocked`, `loaded`, `inference_verified`, or `renewal_verified`. |
| `adopted` | boolean | Whether the current credential version is loaded in the running auth manager. |
| `inference_verified` | boolean | Whether the current credential version has completed an inference response. |
| `renewal_verified` | boolean | Whether the current credential version has completed an automatic refresh cycle. |
| `refresh_error` | optional object | Sanitized last refresh failure (`code`, `message`, `http_status`) with no tokens, codes, or URLs. |
| `next_action` | optional string | Required operator recovery action (`sign_in` when `requires_sign_in` is true). |
| `recovery_hint` | optional string | Operator guidance explaining instance-scoped OAuth recovery when `requires_sign_in` is true. |
| `renewal_event` | optional object | Deduplicated structured event (`renewal_sign_in_required`) for terminal renewal failures. |

SIWC activation, unbinding, and standalone SIWC credential creation are not
separate management operations in this release.

## Session affinity release

Release session-affinity bindings without restarting the server or interrupting
in-flight requests:

- Release one session:
  ```http
  DELETE /v8/management/routing/session-affinity?session_id=<session_id>
  Authorization: Bearer <management-key>
  ```
- Release every binding held by one credential (by `auth_index` or `name`):
  ```http
  DELETE /v8/management/routing/session-affinity?auth_index=<auth_index>
  Authorization: Bearer <management-key>
  ```
  ```http
  DELETE /v8/management/routing/session-affinity?name=<credential_name>
  Authorization: Bearer <management-key>
  ```

Parameter rules and response semantics:

- `session_id` and credential selectors (`auth_index` / `name`) are mutually
  exclusive. Passing neither or both returns `400 Bad Request`.
- In credential mode, an unknown credential returns `404 Not Found`.
- Releasing a session (or credential) with no active bindings is idempotent and
  returns `200 OK` with `"removed": 0`.
- When `routing.session-affinity` is disabled, the endpoint returns `200 OK`
  with `"active": false` and `"removed": 0` (credential lookup still validates
  that the target exists).
- Requests already in flight are unaffected and cannot restore a released
  binding; subsequent requests for released sessions re-select under current
  priorities.

## Migrating built-in operations

Retired built-in `/v0/management` endpoints return `404`. Update the path and
request body together. A field update takes the JSON value directly. For
example, send `true` to `PUT /v8/management/config/observability/logs/debug`.

| Operation | Path under `/v8/management` |
| --- | --- |
| Manage client API keys | `/config/access/api-keys` |
| Manage provider keys | `/config/api-keys/<provider>` |
| Set the retry count | `/config/routing/retry/request-retry` |
| List or upload credentials | `/credentials` |
| Start a Codex login | `/oauth/auth-url?provider=codex` |
| Submit a callback, check status, or cancel a login | `/oauth/callback`, `/oauth/status`, `/oauth/session` |
| Read logs or pop usage records | `/observability/logs`, `/observability/usage/queue` |

The generic v0 quota routes `/quota/providers`, `/quota/fetch`, and
`/quota/reset` have been removed. For plugin quota operations, use
`/v8/management/plugins/<id>/quota` or the existing plugin paths below.

Existing legacy configuration files are still readable. A successful v8
configuration write migrates the stored document to the current layout.

## Plugin compatibility

The following plugin paths retain their original contracts.

- `/v0/management/plugins` and its plugin-specific configuration, enablement,
  deletion, and quota operations
- `/v0/management/plugin-store` and `/v0/management/plugin-store/:id/install`
- Plugin-defined management routes under `/v0/management/` and browser resources
  under `/v0/resource/plugins/<pluginID>/`

Plugin login can still start at `/v0/management/<provider>-auth-url` for a
plugin-provided identifier. The server supplies `/v8/management/oauth/callback`
as the callback path. Poll `/v8/management/oauth/status` for completion or send
`DELETE /v8/management/oauth/session` to cancel. Retired built-in method and
path combinations remain reserved during plugin registration.

## Credential routing stops and recovery notifications

See [Provider recovery notifications](recovery-notifications.md) for opt-in CLI error IDs, `GET /v8/management/routing/recovery/:id`, direct route availability (`GET /v8/management/routing/availability`), and aggregated per-provider model catalogs (`GET /v8/management/routing/providers/:provider/models`).

Use Once keeps a credential enabled for refresh and usage observation after it stops request routing. The v8 credential listing exposes `use_once`, `min_remaining`, `use_once_target`, and `routing_stopped`. The persistent `use_once_retired` metadata marker blocks model selection across process restarts; resetting quota or reaching a new quota window does not remove it.

`POST /v8/management/credentials/use-once` accepts `name`, optional `auth_index`, and optional numeric `target` from 0 to 100. It starts another run, clears the previous stop and baseline, and enables the credential. Omitting `target` uses the saved `min_remaining`; an explicit `target: 0` drains the window without changing that saved minimum. Upstream cooldowns remain in effect. This operation supports Claude and Codex auth-file credentials.

```json
{"name":"claude.json","auth_index":"optional-index","target":0}
```

The response is `{"status":"ok","disabled":false}`. A bad target or unsupported provider returns 400; an unknown credential returns 404. Existing credentials disabled by older Use Once versions can be restarted with this operation. Manually disabling a credential still disables its normal credential lifecycle.

### Claude banked resets and Codex reset credits

Use the Quota card to authorize individual uses on one Claude or Codex OAuth account. The
proxy stores the queue in its local KV store. It starts off and works with the
panel closed. Each entry permits one use. The panel suggests the soonest expiry
first and defaults to 12 hours. An empty queue revokes permission.

Read `GET /v8/management/credentials/banked-reset?name=claude.json&auth_index=INDEX`.
Send a `PUT` to the same URL with the revision from the read, ordered grant IDs
(up to 64), and optionally an absolute RFC 3339 expiry. Without an expiry the
queue lasts until consumed or cancelled. A conflict requires a fresh read.

```json
{"revision":"","grants":["first","second"],"until":"2027-01-03T12:00:00Z"}
```

For Codex, repeat `"codex_rate_limits"` once per authorized use in `grants`.
Codex chooses the credit. The proxy requires a confirmed account limit and
100% usage on an explicit seven-day window in the base rate limit. Five-hour,
monthly and model-specific windows cannot trigger redemption on their own.

Arming, shared limit signals and exhausted usage checks trigger a fresh usage
check. Claude must confirm a usable grant covering every exhausted shared window.
While weekly budget remains, only a grant clearing the five-hour window alone
can be spent. Only the first eligible queued
entry is submitted. A request rejected before output waits for a confirmed reset and retries
once on the same credential. Concurrent requests share the claim. A declined
or uncertain reset follows normal error handling. Streams that already sent
output cannot be replayed safely.
Following success, remaining entries wait for a healthy usage observation.
An uncertain or declined claim pauses automation. Verify the provider's balance
before authorizing another use. Revocation cannot recall a submitted claim.

### Automatic usage recovery

Each ordinary Claude and Codex check is scheduled independently 8–22 minutes
after the last check, with millisecond jitter. Credentials with `use_once` or
a positive `min_remaining` are checked immediately at startup and then every
4–6 minutes. Lapsed subscriptions keep their separate schedule. A replenishment seen in a Codex usage response or normal response headers triggers an immediate usage check of its other enabled OAuth credentials, even if their next check is not due. A sweep checks each credential at most once.

Fresh successful usage responses can release upstream quota cooldowns before their stored deadlines. Both base usage windows must show quota remaining. Incomplete responses, rate-limit responses, newer failures, permanent authentication failures, independent model cooldowns, and Use Once routing stops do not get cleared by these checks.

Claude's `oauth_not_allowed_for_organization` error stops automatic usage polling and persists `usage_polling_blocked: "oauth_not_allowed_for_organization"` in the auth file. Generic 429s do not set this stop. After renewing the subscription, replace or reauthenticate the credential and remove this field using the credential fields API. Any still-recorded organization-access rejection must also be cleared before automatic polling resumes. Manual status requests remain available.

### Weekly starter conversations

Under `routing`, set `agy-usage-polling: true` to run `agy usage --json` on
the ordinary randomized schedule for each eligible Antigravity relay account.
Set `codex-weekly-starter: gpt-6.3-astra`,
`gemini-weekly-starter: gemini-4-neon-high`, or
`agy-3p-weekly-starter: claude-sonnet-5-5-low` (for Antigravity's `3p-weekly`
Claude/GPT channel) to start that channel's week.
Either Antigravity starter option also enables AGY checks. Omit the model to
disable prompts.

A fresh weekly reading going from used to entirely unused triggers two
billable turns, "Hi" and then "How are you doing?" in the same conversation.
For Codex, the first reading only establishes a baseline; for Antigravity
channels (`gemini-weekly` and `3p-weekly`), an explicitly unstarted full bucket
(100% remaining with no active reset timestamp) also starts automatically on
eligible accounts whose catalog supports the configured starter model. The local
KV store records the claim before launch so restarts cannot repeat it. A
confirmed Codex credit used for a waiting request suppresses the extra
conversation. Five-hour, monthly and model-specific readings do not start a
week.

The server requires Codex on PATH and, for AGY, the NixOS
`/run/wrappers/bin/agy-namespace` launcher and an enabled relay. Each CLI gets
a temporary home and private loopback endpoint pinned to the selected account.
No provider credentials are copied into the temporary home.

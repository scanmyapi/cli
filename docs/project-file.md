# scanmyapi.yml — the project file

Commit this at the root of the repository, and `scanmyapi` alone (or
`scanmyapi --authorized` in CI) does the right thing:

```yaml
target: https://staging.example.com
spec: openapi.yaml            # relative to this file
# scan: 3f0c…                 # pin a scan instead of matching by target
# source: .                   # read this code for file:line evidence
rps: 5
level: standard               # quick | standard | deep
passes: [writes, ai]          # any run pass, without the dashes
checks: [bola, bfla]
fail_on: high
verified_only: true
new_only: true
require_complete: true        # exit 5 unless the run did everything it was asked
min_exercised: 80             # exit 5 unless 80% of endpoints answered a 2xx
resource_ids_file: .scanmyapi-ids.json   # known ids for item routes; git-ignore it
env_file: .env.scanmyapi    # secrets for the *_env names below; git-ignore it, chmod 600
docker_networks: [app_net]    # networks the runner joins, like --docker-network
identities:
  - { name: alice, role: user,  secret_env: ALICE_TOKEN }
  - { name: admin, role: admin, auth: header, header: X-Api-Key, secret_env: ADMIN_TOKEN }
# schema:                     # database schema context, read by local runs only
#   host: db.example.com
#   port: 5432                # default
#   database: appdb
#   username: scanner
#   password_env: DB_PASSWORD # the password stays on this machine
#   sslmode: verify-full      # or disable
#   sslrootcert: ca.pem       # required for verify-full, relative to this file
#   tables: [public.users, audit.*]
```

## Every key

`api_tests` configures Premium API correctness testing, used only by `scanmyapi tests`:

```yaml
api_tests:
  suite_file: tests/contracts.yml
  max_requests: 250
  timeout: 5m
  min_exercised: 80
```

Use `suite_id` plus an optional `revision` instead of `suite_file` for a shared
suite. These alternatives are mutually exclusive. Limits are `max_requests`
(1–750), `timeout` (1s–15m), and `min_exercised` (0–100). Paths resolve relative
to the project file. Pentest passes, AI settings and severity gates do not configure
API tests. Consent and writes are fresh `--authorized` / `--writes` flags and cannot
be saved in this block. No model is called when a saved suite executes.

| key | means |
| --- | --- |
| `target` | the API's base URL |
| `spec` | the OpenAPI / Swagger file (also HAR or Postman), relative to this file |
| `scan` | pin a scan by ID instead of matching one by `target` |
| `source` | read the code in this directory; makes the run local |
| `rps` | requests per second, 1–100; the server's ceiling still applies |
| `owned_objects` | objects one identity owns, for a verified read-only BOLA (see [Declared owned objects](#declared-owned-objects)) |
| `llm_endpoints` | chat-shaped endpoints the `--llm` checks may prompt, overriding spec inference (see [Declared LLM endpoints](#declared-llm-endpoints)) |
| `attribution` | `{header, value}`: an identifying header every scan request carries (`X-Scan-Attribution: acme-pentest-42`), beside a `scanmyapi/<version>` User-Agent, so the target's team can find and allowlist the traffic. It identifies, it does not authorize; not a secret, never a credential's header. ZAP, Kali, testssl and the confirm tools do not send it |
| `level` | `quick`, `standard` or `deep` (see [levels and passes](levels-and-passes.md)) |
| `passes` | extra passes, without the dashes: `writes`, `ai`, `zap`, … |
| `checks` | only run these engine checks |
| `fail_on` | the CI gate: `info`, `low`, `medium`, `high` or `critical` |
| `verified_only` | the gate counts only verified findings (needs `fail_on`) |
| `new_only` | the gate counts only findings new since the previous run (needs `fail_on`) |
| `require_complete` | the gate exits 5 when the run did not do what it was asked (see [CI gate](ci-gate.md)) |
| `min_exercised` | the gate exits 5 when fewer than this percent (1–100) of in-scope endpoints answered a 2xx |
| `resource_ids` | known resource ids for path parameters, `{merchant: m_123}` (see below) |
| `resource_ids_file` | the same map in a local JSON or YAML file, relative to this file — keep it out of git |
| `auth` | `public`: the API takes no identity |
| `token_env` | one API key, read from this environment variable |
| `token_auth` | how that key is sent (default `bearer`) |
| `token_header` | the header, query parameter or cookie name for that key |
| `identities` | one entry per account the scan acts as |
| `schema` | database schema context, read by local runs only (keys below) |
| `env_file` | one or more git-ignored `KEY=VALUE` files that hold the secrets `secret_env`, `token_env` and `password_env` name (see below) |
| `docker_networks` | the Docker networks the runner container joins, as `--docker-network` would; the flag wins |

An identity takes:

| key | means |
| --- | --- |
| `name` | unique; identities match the scan's by name |
| `role` | `user`, `admin`, `viewer`, … |
| `rank` | explicit privilege, 0 (guest) … 3 (admin); without it the server infers it from `role` |
| `tenant` | the workspace (organisation, account) the identity belongs to; with tenants set, BOLA compares identities of different tenants and BFLA compares identities within one |
| `auth` | `bearer` (default), `header`, `api_key`, `basic`, `query`, `cookie` or `none` |
| `header` | the header, query parameter or cookie name, never the value (required for `query` and `cookie`) |
| `secret_env` | the environment variable that holds the secret (required unless `auth: none`) |
| `grant` | mint a fresh token at scan start instead of sending a static one |

A grant takes:

| key | means |
| --- | --- |
| `type` | `client_credentials`, `password` or `cookie` |
| `token_url` | the target's own token or login endpoint (http or https) |
| `client_id` | for `client_credentials` |
| `username` | for `password` and `cookie` |
| `scope` | requested scopes, space separated |
| `cookie_name` | the session cookie a `cookie` grant reads |
| `username_field` | the login body's username field name |
| `password_field` | the login body's password field name |
| `format` | the login body's encoding, `json` or `form` |
| `access_token_field` | the token's field in the token response (default `access_token`) |

With a grant, `secret_env` holds the grant's sensitive half (the client secret or the
password), and the scan mints its own token. A grant that fails to mint leaves that
identity unauthenticated rather than failing the scan.

A `schema` block takes `host`, `port`, `database`, `username`, `password_env`,
`sslmode`, `sslrootcert` and `tables`. Only a local run reads it, on the CLI machine.

## Secrets and networks without a wrapper

`secret_env`, `token_env` and `password_env` name environment variables; the file never
holds a secret. Instead of exporting them before every run, list a local file that holds
them:

```yaml
env_file: [.env.scanmyapi, .env.local]    # later files override earlier ones
docker_networks: [app_internal, app_egress]
```

An env file is `KEY=VALUE` lines (`#` comments and an `export ` prefix are fine; one pair
of quotes around a value is removed; nothing is expanded or run). The rules:

- **Only the names this file asks for are read.** An env file fills the variables named by
  `secret_env`, `token_env` and `password_env`, and nothing else: it cannot change the
  server, your API key or any other setting.
- **The environment wins.** A variable already set in your shell or CI is used as is.
- **It stays private and local.** Each file must be inside the project directory and mode
  `0600` (`chmod 600 .env.scanmyapi`); git-ignore it. A listed file that does not exist
  is a warning, so CI that exports the variables needs none. The CLI prints which names
  came from a file, never a value; an empty `NAME=` line supplies nothing and reads as
  unset, which is what `scanmyapi init --env-file` writes for you to fill in.

`docker_networks` is for a target that is only reachable on a Docker network, such as a
local Compose stack (`http://api:8080`): the runner container joins those networks. A
`--docker-network` flag replaces the list for one run.

## Known resource ids

Item routes such as `GET /merchants/{merchantId}` need an id that exists, or every
request answers 404 and the endpoint is never really tested. Without `--writes` the
scanner cannot create one, so give it ids your test environment already has:

```yaml
resource_ids:
  merchant: m_123             # fills {merchantId}, {merchant_id}, /merchants/{id}
  project: p_9                # nested routes too: /projects/{projectId}/items/{itemId}
  item: it_77
```

A name is matched to a path parameter the way the engine matches it: `merchantId`,
`merchant_id` and `merchants` are all `merchant`, and a bare `{id}` takes the name of
the segment before it (`/merchants/{id}`). Environment-specific ids usually belong out
of the repository: put the same mapping in a JSON or YAML file, name it with
`resource_ids_file:`, and git-ignore it; `--resource-ids FILE` does the same for one
run. Keys from the file win over inline ones, and the flag wins over both.

The map goes to the runner on stdin and each id to the target in a request path; the
map itself is never sent to the server and the CLI never prints an id. (A finding that
records the URL it probed can still contain one, as it would any request path.) Before the run, the CLI asks the server which
routes each name binds (names only, no ids) and prints that, so a name that binds
nothing, or two names that bind the same parameter, are visible before the budget is
spent. A supplied id is never created or deleted, and it does not enable writes: every
state-changing check still needs `--writes`.

## Declared owned objects

Without `--writes`, the BOLA check can only see that two identities got the same
response, which is a lead. Tell it which object belongs to whom, and what that object's
response contains, and a different identity reading it becomes proof — still with no
write:

```yaml
owned_objects:
  - resource: order                 # the same names as resource_ids
    id: ord_123
    owner: alice                    # one of the identities
    marker_env: ALICE_ORDER_MARKER  # optional: text the owner's response contains
```

The run reads the object as `owner` (it must answer, with the marker when one is
named), then anonymously (a public object is not a finding), then as each other
identity — across tenants only, when identities declare `tenant`. Another identity
getting the marker back is a **verified** BOLA; without a marker, an identical body is a
lead, as today. If the owner cannot read the object, the run says so
(`fixture_invalid`) and records a gap, so an older finding is reported not re-tested
rather than fixed.

Like `resource_ids`, the fixtures go to the runner on stdin and never to the server. The
marker (at least 8 characters, read from the variable `marker_env` names, which
`env_file:` can fill) is masked in the request trace and never appears in a finding or
an event; findings name the resource, the route and the identities, not the id.

## Declared LLM endpoints

`--llm` sends prompts to chat-shaped operations. The engine infers them from the spec
(an OpenAI-style `messages` array, `/v1/messages`, or a `prompt` field beside a
completion-shaped response), and `llm_endpoints:` overrides that when the spec is thin
or wrong:

```yaml
llm_endpoints:
  - { route: /v1/chat/completions, method: POST, input: messages,
      output: choices/0/message/content }
  - { route: /assistant/ask, method: POST, input: prompt, output: data/reply }
```

`input` is the JSON body field that carries the prompt (`messages` for a role/content
array, or a scalar such as `prompt`, `input`, `question` or `query`). Set `output` to a
JSON pointer with `/`- or `.`-separated segments, or to `sse` for a `text/event-stream`
response. If you omit `output`, the engine reads the reply format from the spec. For a
custom route whose only chat signal is the streaming response, declare the route under
`llm_endpoints`. `method` defaults to POST. The declarations stay on this machine in
the runner config, like resource ids and owned objects. The server only records that
the file owns them.

Each prompt is billed to the target owner's model account, so `--llm` is its own switch:
no level and no `--ai` turns it on, and a run sends at most `LLM_REQUEST_BUDGET` prompts
(20 by default). A chat operation whose spec response declares `201` or a
conversation/thread/session id is treated as a write, so it needs `--writes` too.

## Describing how the API authenticates

`scanmyapi init [URL] [--spec FILE]` writes a starting file. It finds a spec on this
machine the way a run does (`openapi.*`, `swagger.*` or `*.openapi.*` up to three
directories down, vendored trees skipped; on a terminal it asks which when there are
several, otherwise it takes the shallowest and says so; `--spec` wins), never from the
target. It asks the server what the spec's `securitySchemes` say — without a saved login
it says it could not, and that `scanmyapi login` then `scanmyapi init --force` will — and
asks one question — public, one key, or several roles — with the spec's answer as the
default (`--yes` takes it). It writes environment variable names only. With `--env-file`
(or a yes on a terminal) it also writes `.env.scanmyapi`, mode `0600`, with an empty
`NAME=` line per variable, adds it to `.gitignore` in a git repository, and sets
`env_file: .env.scanmyapi`; an existing `.env.scanmyapi` is never overwritten. Otherwise it
prints the variables to export. It ends by pointing at `scanmyapi doctor`, which checks the
file it wrote.

Pick the shape that matches the API:

```yaml
# A public API — deliberately no identities, and no warning about it.
auth: public
```

```yaml
# One API key: shorthand for a single identity named "default" (role user).
token_env: API_TOKEN
token_auth: query             # optional: bearer (default), header, api_key, basic, query, cookie
token_header: api_key         # the header / query parameter / cookie name
```

```yaml
# Several roles. rank is the explicit privilege, 0 (guest) … 3 (admin); without it the
# server infers it from the role name (viewer 0, user 1, editor/manager 2, admin 3).
identities:
  - { name: vic,   role: viewer, rank: 0, secret_env: VIEWER_TOKEN }
  - { name: eddie, role: editor, rank: 2, secret_env: EDITOR_TOKEN }
  - name: ops
    role: admin
    rank: 3
    secret_env: OPS_CLIENT_SECRET   # the grant's client_secret / password
    grant:                          # mint a fresh token at scan start
      type: client_credentials      # or password, cookie
      token_url: https://auth.example.com/oauth/token
      client_id: scanner
      scope: admin
```

Two accounts are enough for the authorization checks: two tenants (cross-account BOLA) or
a user and an admin (BFLA). When the keys span workspaces, say which is which with
`tenant:`. Without it the checks pair identities by rank alone, so two keys of one
workspace reading the same object reads as BOLA:

```yaml
identities:
  - { name: a-read,  role: viewer, rank: 1, tenant: a, secret_env: A_READ_KEY }   # BFLA: a-read vs a-write
  - { name: a-write, role: editor, rank: 2, tenant: a, secret_env: A_WRITE_KEY }  # BOLA: a-write vs b-write
  - { name: b-write, role: editor, rank: 2, tenant: b, secret_env: B_WRITE_KEY }
```

`scanmyapi init --tenants` writes this shape for you (`a-admin`, `a-user`, `b-user`), and
`scanmyapi identities check --authorized` confirms each key is accepted before a full scan.

Identities with no `tenant` sit out the cross-tenant pairing once any identity sets one. With more tiers, BFLA also tries each middle tier when the
lowest is refused; a middle-tier hit is reported as a lead, not a verified finding.
`auth: public`, `token_env:` and `identities:` are alternatives — a file uses one.

## Precedence and ownership

**Precedence is per setting:** CLI flags > `scanmyapi.yml` > the web's saved settings >
defaults. A key the file leaves out stays the web's. Each run tells the server which
settings the file owns (target, spec, identities, request rate, run options). The web then
shows those controls read-only, marked "set by scanmyapi.yml", until someone clicks
**Hand back to the web**. Each run also records the file's digest and commit, so a diff
between runs whose settings came from different places says so (`config_changed`).

**Identities match by name.** One the file lists is created or updated. One that exists
only in the web is left alone. A secret never leaves this machine: an identity the CLI has
to create is created **local-only** — the server stores its name, role and auth shape, and
nothing else — and each run reads the secret from its `secret_env` here.
`scanmyapi identities add ID --name N --role R --local-only` does the same by hand; add
`--privilege N` for an explicit rank, and `--update` to change an identity that already
exists instead of failing on the name.

## What the file can never hold

- **Secrets.** A key such as `token:`, `password:` or `secret:` is refused, with a pointer to
  `secret_env`.
- **Consent.** There is no `authorized:` key, and unknown keys are refused. A committed file
  travels into forks and branches, and the person running the command must answer the
  authorization gate.
- **More than the server allows.** The request budget, the rate ceiling, the target guard
  and premium entitlement are the server's. The file can ask for less, never more.

Triage stays with people: a finding dismissed in the web stays dismissed.

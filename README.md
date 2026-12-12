# scanmyapi CLI

A single static binary that drives a scanmyapi server from the terminal — create a
scan, run it, and gate a pipeline on what it found. Every run it starts sends its traffic
from **this machine**, in a locked-down container; the service keeps the record (findings,
the full request log), runs the AI analysis and renders the reports.

## Quick start

You need the CLI, a running Docker daemon, a scanmyapi workspace API key, and the
base URL of the API you want to test. Docker is required for **every scan**,
including scans without source code.

The **server** is the scanmyapi service that stores results. The **target** is your
API. `login --server` chooses the service; the URL in a scan command chooses the target.

### 1. Install and connect

Install a [release binary](docs/install.md) (on macOS and Linux the one-liner below
checks it against the release's `SHA256SUMS`), then log in with an API key from
**Workspace → API tokens**:

```bash
curl -fsSL https://github.com/scanmyapi/cli/releases/latest/download/install.sh | sh
scanmyapi login                # defaults to https://scanmyapi.com; hidden key prompt
scanmyapi doctor               # check login, Docker, the runner image and your project
```

Once installed, use [`scanmyapi update --check` or `scanmyapi update`](docs/install.md#update-the-cli).

A release offers to pull its matching runner image on the first scan, or pull it
now with `scanmyapi doctor --pull`. `doctor` checks setup without contacting the
target. Run it again inside your project after step 2: it then also checks that
project's spec, each identity's secret variable and the target's ownership proof.

For a local development server, use this login **instead**:

```bash
scanmyapi login --server http://127.0.0.1:18000 --no-key  # only if server auth is off
```

Building it yourself instead? See [Building from source](#building-from-source).

### 2. Set up your project

From the project's directory:

```bash
scanmyapi init https://api.example.com --spec openapi.yaml
```

This writes `scanmyapi.yml`, suggests authentication from the spec, and names
the environment variables for your target credentials. `init` finds a spec up to
three directories down on its own; `--spec` picks one. Add `--env-file` (or answer
yes on a terminal) to get a git-ignored `.env.scanmyapi` with one empty line per
variable: fill it in and no exports are needed. Then run `scanmyapi doctor` to
check the file. The workspace API key authenticates the CLI to scanmyapi;
the target credentials authenticate test users to **your API**.

Use two identities to test authorization boundaries. For an API with separate
workspaces or organisations, add `--tenants` to generate identities in two
tenants. Review the generated roles and tenant names before use.

For a public target, prove ownership once with `scanmyapi domains add HOST`,
publish the DNS and HTTP tokens it prints, then run `scanmyapi domains verify HOST`.
See `scanmyapi help domains`. Local and private targets do not need this proof.

### 3. Scan and inspect the results

```bash
scanmyapi                     # reads scanmyapi.yml; prompts for authorization
scanmyapi findings            # review findings from the project's scan
scanmyapi coverage            # see which endpoints actually answered successfully
scanmyapi report --format html -o report.html
```

The default is Quick, with writes and AI off. A successful scan can contain
findings: use `--fail-on high` when findings should fail a command or CI job.
Zero findings alone does not mean every endpoint was tested; check coverage.

How the engine scores against real, intentionally vulnerable APIs — recall by
category and level, verified vs heuristic evidence, and the weaknesses it missed
— is published at [the benchmark page](https://scanmyapi.com/benchmark).

For a single scan, you can skip `init`:

```bash
scanmyapi https://api.example.com --spec openapi.yaml
```

### Choose what to run

| I want to… | Command or flag |
| --- | --- |
| scan with source context and file:line citations | `scanmyapi https://api.example.com . --spec openapi.yaml` |
| add fuzzing and eligible premium checks | `--level standard` |
| add external tools such as ZAP and Kali | `--level deep` (see [the heavy tools](docs/local-runs.md#the-heavy-tools-zap-kali)) |
| allow tests that change target data in staging or a disposable environment | `--writes` |
| add AI analysis that spends tokens | `--ai` |
| fail CI on verified high or critical findings | `--authorized --fail-on high --verified-only` |

A level never enables writes or AI. **Changes can persist after a scan.** Some
checks attempt cleanup, but body injection tests leave changes in place.
See [safety](docs/safety.md) before enabling writes.

AI passes need `DEEPSEEK_API_KEY` configured
on the server; unavailable passes are skipped and recorded as gaps. See
[levels and passes](docs/levels-and-passes.md).

Need a flag? `scanmyapi help target` covers the URL/project form;
`scanmyapi help run` covers running an existing scan by ID;
`scanmyapi help scans list` covers one subcommand.

## The everyday form

```bash
scanmyapi login                                        # once; the server defaults to https://scanmyapi.com

scanmyapi https://api.example.com                      # scan this API
scanmyapi https://api.example.com ./my-project         # ...and read the code in ./my-project
scanmyapi                                              # inside a project: run what scanmyapi.yml says
```

`scanmyapi URL` does what the subcommands below do, in one step:

1. **Asks for consent** naming the target (or takes `--authorized`), before any request goes
   to it.
2. **Finds the scan.** It reuses the scan whose target matches (case, trailing slash and
   default ports don't matter; the one with the latest run wins). That keeps identities,
   triage and the diff. `--new` forces a fresh scan; `scan: <id>` in `scanmyapi.yml` pins one.
3. **Finds a spec**, first match wins: `--spec FILE`, `spec:` in `scanmyapi.yml`, an
   `openapi.*` / `swagger.*` / `*.openapi.*` file in the project (three levels deep,
   vendored trees skipped), the scan's saved spec, then the target's own `/openapi.json`,
   `/swagger.json`, `/v3/api-docs` and similar. An unchanged spec is not re-uploaded, so the
   operation selection made in the web survives.
4. **Checks identities.** A scan with none prompts for them in a terminal. Without a
   terminal it warns that the authorization checks will be skipped.
5. **Runs it, waits, prints the findings.** `--fail-on`, `--verified-only` and `--new-only`
   gate exactly as with `run`.

**A directory adds your code**, as with `run --source DIR`: the project is mounted
read-only into the runner and findings carry file:line citations.

Directory scans also check declared **PHP, Python, Kotlin, Java, Node.js and Go
versions** against live NVD CVEs and report upgrade guidance. Supported inputs
include `.php-version`, `.python-version`, `.node-version`, `.nvmrc`,
`.go-version`, `.java-version`, `.kotlin-version`, `.tool-versions`, `.sdkmanrc`,
Dockerfile base-image pins, Kotlin build versions and Go `toolchain` pins.
Only exact versions are queried; ranges and missing versions are reported as gaps.
These are source leads: vendor backports, deployment and exploitability need
confirmation. Dependency packages are not scanned. Only runtime identifiers and
versions leave this machine, to your server, which asks NVD with its own key and keeps
each answer for a day; project code stays local. Offline lookups are reported as gaps.

They also list the **routes your code registers** that the spec does not declare
(API9 shadow endpoints, with file:line), and probe the GET ones read-only.

Every run option of `run` works here too: `--level quick|standard|deep`, `--writes` and
`--ai`, plus the advanced pass flags (`--agent`, `--zap`, …). Levels enable
extra passes; writes and AI each require an explicit switch.

## scanmyapi.yml — the project file

Commit this at the root of the repository, and `scanmyapi` alone (or
`scanmyapi --authorized` in CI) does the right thing:

```yaml
target: https://staging.example.com
spec: openapi.yaml            # relative to this file
level: standard               # quick | standard | deep
fail_on: high
identities:
  - { name: alice, role: user,  secret_env: ALICE_TOKEN }
  - { name: admin, role: admin, auth: header, header: X-Api-Key, secret_env: ADMIN_TOKEN }
```

`scanmyapi init [URL]` writes a starting file from the spec's `securitySchemes`. The file
names environment variables, never secrets, and never holds consent. Every key, the three
ways to describe authentication (`auth: public`, `token_env:`, `identities:`), token-minting
grants and how the file and the web share settings are in
[docs/project-file.md](docs/project-file.md).

## Set it up with your coding agent

`scanmyapi mcp` is a Model Context Protocol server for Claude Code, Cursor or any other
MCP client. Started in a project, it gives the agent the guides in [docs/](docs/) and tools
to find the spec, draft and validate `scanmyapi.yml` with this CLI's own loader, and list
the commands for you to run:

```bash
claude mcp add --scope project scanmyapi -- scanmyapi mcp   # writes .mcp.json; commit it for the team
```

Other clients take the same command (`scanmyapi`, args `["mcp"]`). Then ask the agent to
"set up scanmyapi for this project". The agent follows
[docs/setup.md](docs/setup.md), which is also the server's `setup_scanmyapi` prompt.

After a scan, the same server lets the agent read the findings (`list_findings`,
`get_finding`) and fix them, following [docs/fixing-findings.md](docs/fixing-findings.md),
which is also its `fix_findings` prompt.

The server **cannot start a scan or a retest**: the person running it must still confirm
they are authorized to test the target. It never takes or returns a secret value, only environment
variable names, and reads only inside the directory it was started in. The one thing it
sends anywhere is the spec's text, to your scanmyapi server, for the same auth hints
`init` uses.

## Review findings with Codex

Install Codex CLI v0.170.0 or later and run `scanmyapi ai login` once using your
ChatGPT account. Codex stores that sign-in in ScanMyAPI's dedicated review
profile. This is the default provider and needs no model API key. `scanmyapi doctor`
lists installed provider CLIs and checks the selected review provider's setup.
Export a report once, then review the saved file from your terminal.

```bash
scanmyapi ai login
scanmyapi report --format json -o scan.json
scanmyapi ai review scan.json --preview
scanmyapi ai review scan.json -o review.md
```

For trusted automation, you can select the OpenAI API provider with
`scanmyapi ai review scan.json --provider openai-api-key -o review.md`. Supply
`CODEX_API_KEY` to that step. The CLI passes it only to the isolated Codex review
process. `scanmyapi doctor --ai-provider openai-api-key` checks the local setup
without making an inference request. These providers apply to saved-findings
review. The scan's `--ai` passes use the server's AI configuration.

`ai review` also accepts a findings export, including `-` for piped JSON. The
review works with a saved file without a ScanMyAPI login or Docker. Codex sends
the prompt and selected finding metadata directly to OpenAI under your sign-in.
`--preview` shows the instructions and finding data ScanMyAPI supplies. The
metadata includes finding IDs,
check names, severity, confidence, triage status, and HTTP method and OWASP
category when available. For header and data exposure findings, it also includes
known header names or the scanner's exposure category. Raw evidence and
credentials stay out of the review input. By default the CLI selects up to 20
findings, excluding dismissed ones.

The Markdown review shows finding IDs, suggested fixes, regression tests and
expected results. It labels partial reviews and lists findings without
recommendations.
The review prompt, schema and provider integration live in this Go module and
ship with its source. Build from a standalone checkout with `go build ./cmd/scanmyapi`.

## Commands

Premium API Testing adds `scanmyapi tests`: generate contract suites, request and
review explicit AI suggestions, save shared revisions, run locally, and export
JUnit/JSON/HTML. See [CI usage](docs/ci-gate.md) and the `api_tests` block in
[project settings](docs/project-file.md). Saved tests execute without model calls.

| command | does |
| --- | --- |
| `login [--server URL]` / `logout` / `status` | save a server (default https://scanmyapi.com) and its key, forget them, and check the connection |
| `doctor [--pull] [--ai-provider PROVIDER] [--json]` | check scan readiness and the optional saved-findings review provider. `--pull` fetches missing images |
| `update [--check]` | check for the latest stable release and install it on macOS or Linux |
| `init [URL] [--spec FILE] [--env-file] [--yes] [--force]` | write a `scanmyapi.yml` shaped by the spec's auth (public, one key, or roles); `--env-file` adds a git-ignored `.env.scanmyapi` for the secrets |
| `domains list` · `add HOST` · `verify HOST [--wait D]` · `check [ID]` · `rm HOST --yes` | prove this workspace controls a public target (DNS TXT + HTTP token) |
| `scans list [--target URL] [--full-ids]` · `show [ID]` · `rm ID --yes` | manage scans |
| `scans create --target URL --spec FILE` | create a scan and ingest a spec (OpenAPI, Swagger, HAR, Postman) |
| `identities list [ID]` · `add ID … [--privilege N] [--update]` · `rm ID NAME\|ID --yes` | manage identities (the secret is write-only on the server) |
| `identities check [ID] [--authorized] [--json]` | check each identity's credential is accepted, with a few GETs and no scan |
| `run ID [--level L] [--writes] [--ai] [pass flags]` | run a scan from this machine and wait for it, AI analysis included |
| `wait [ID] [--fail-on SEV]` | attach to a run still going (or its result), then gate |
| `cancel [ID]` | stop a running scan at the next check boundary |
| `retest [ID] FINDING [--authorized]` | run the check behind one finding again and say whether it is gone |
| `findings [ID] [--check KEY]` · `findings show [ID] FINDING` · `findings dismiss\|confirm\|reopen [SCAN] FINDING…` | list results, show one in full (ID or fingerprint prefix), or triage findings |
| `cost [ID] [--json]` | AI spend: total, per model and per phase |
| `coverage [ID] [--run N] [--json] [--untested \| --inconclusive]` | what a run did to each endpoint; `--untested` lists the never-probed, `--inconclusive` the reached but never 2xx |
| `diff [ID]` | compare the two latest runs |
| `runs [ID] [--limit N]` | run history: status, duration, requests, passes, gaps |
| `runs trace [ID] [RUN] [--check KEY] [--identity N] [--status S] [--seq N]` | one run's redacted request/response log |
| `report [ID] --format pdf\|html\|pentest\|sarif\|json [-o FILE]` | download a report (default `scanmyapi-<id8>.<ext>`) |
| `ai login [--device-auth]` · `ai review FILE\|- [--provider PROVIDER] [--preview] [--limit N] [-o FILE]` | set up the isolated Codex profile and review saved findings |
| `completion bash\|zsh\|fish` | print a shell completion script (generated from this build) |
| `cred add\|list\|rm` · `auth check` · `scan create` | earlier names, kept as aliases of `identities add\|list\|rm`, `identities check` and `scans create` |
| `mcp` | serve the setup guides and tools to a coding agent over stdio ([above](#set-it-up-with-your-coding-agent)) |
| `version` | print the CLI version (also `--version` / `-v`) |
| `tests init\|suggest\|push\|run\|…` | Premium API contract tests (see above) |

A scan ID may be the full UUID or its first 4+ hex characters. Where `[ID]` is
optional, `scan:` in `scanmyapi.yml` (or else the latest scan for its `target:`)
picks the scan.

`scanmyapi help <command> [subcommand]` prints the command's flags and
examples — `scanmyapi run -h` does the same.

The everyday choices are three words: `--level quick|standard|deep` (how hard to look),
`--writes` (allow tests that change target data; a level never implies it) and `--ai` (the
AI passes that fit the level; spends tokens). The advanced pass flags mirror the server's
`RunRequest`. Levels enable their listed passes; individual flags enable others. What each one does and costs
is in [docs/levels-and-passes.md](docs/levels-and-passes.md).

## Use it as a CI gate

```bash
scanmyapi run "$SCAN_ID" --authorized \
    --fail-on high --verified-only --new-only
```

Exit codes: `0` succeeded, `1` findings reached `--fail-on`, `2` usage/auth,
`3` failed, `4` timeout, `5` an opted-in quality policy failed. Without
`--fail-on`, findings do not fail the command. Use `--output github|junit|json`
for CI-native reports, `report --format sarif` for code scanning.
Details in [docs/ci-gate.md](docs/ci-gate.md).

## Recurring scans

The CLI has no schedules: every run sends its traffic from the machine that starts it, so a
recurring scan is a CI job (or cron entry) that runs `scanmyapi --authorized` on that
interval. The web's schedules are server runs and stay in the web.

## How a run works

Every run sends the scan from **your machine** in a locked-down throwaway container, so it
can reach internal hosts and read your code; the results, the request log and the AI
analysis live on the service. Secrets stay on this machine and reach
the container on stdin only. Setup, secret lookup order and limits are in
[docs/local-runs.md](docs/local-runs.md).

## Safety

The authorization gate stays (no file key or default skips it), public targets need
verified ownership, writes are opt-in, secrets are never flags or file values, and the
request budget stays. The full list is in [docs/safety.md](docs/safety.md).

## Configuration

`login` saves one server and its API key in your user config directory. Logging in
again replaces them; `logout` forgets them.

```bash
scanmyapi login                                                # https://scanmyapi.com
scanmyapi login --server http://api.scanmyapi.localhost:18000 # a local dev stack
scanmyapi status                                               # server, key set/none, reachable
scanmyapi logout
```

To use another server for a while, set it in the environment instead of logging in
again. The environment wins over the file, so CI needs no file at all:

- `SCANMYAPI_SERVER` and `SCANMYAPI_API_KEY` override the saved server and key. A
  saved key is never sent to a different server: point `SCANMYAPI_SERVER` elsewhere
  and you supply `SCANMYAPI_API_KEY` too.
- `SCANMYAPI_CONFIG` points at a different config file.

The file is written `0600` in a `0700` directory and refused on read if anyone else
can open it.

Earlier versions saved named profiles. Such a file still loads, as the profile that was
current (else `default`, else the only one), and the next `login` replaces it. With
several profiles and none current the CLI asks you to log in again rather than guess.
`SCANMYAPI_PROFILE` is refused with a pointer to `SCANMYAPI_SERVER`: ignoring it
would quietly send a CI scan to whatever server is saved.

## Common problems

| What happened | What to do next |
| --- | --- |
| Docker or the runner image is missing | Run `scanmyapi doctor` and follow its fix commands; `scanmyapi doctor --pull` fetches a release's images. Source builds need [an image named explicitly](#building-from-source). |
| Every run answers 404 "local runner is not enabled" | The server has local runs off. Set `LOCAL_RUNNER_ENABLED=true` on the API; `scanmyapi doctor` reports it. |
| Login is rejected | Run `scanmyapi login` with a workspace API key. Target tokens belong in the variables printed by `init`. |
| No spec is found | Pass `--spec path/to/openapi.yaml`. Swagger, HAR and Postman files work too. |
| A public target is refused | Run `scanmyapi help domains` to set up the DNS and HTTP ownership proofs. |
| An identity is rejected or authorization checks are skipped | Check the configured token, role and tenant, then use `scanmyapi identities check --authorized` to test the saved scan's identities. |
| There are no findings, but endpoints were not exercised | Run `scanmyapi coverage --inconclusive` and `scanmyapi runs trace` to inspect authentication, paths and responses. |
| A CI job asks for authorization | Add `--authorized` to the scan command in the job. Consent cannot be saved in the project file. |
| I need a scan ID | Run `scanmyapi scans list`. Most read commands can use the project's target automatically. |

## Building from source

The module needs Go 1.23 or later and nothing else:

```bash
CGO_ENABLED=0 go build -trimpath -o bin/scanmyapi ./cmd/scanmyapi
gofmt -l . && go vet ./... && go test ./...
```

Without Go on the machine, run the same commands in Docker:

```bash
docker run --rm -v "$PWD":/src -w /src golang:1.23 go test ./...
```

A release binary has the digest of its runner image compiled in. A binary you build
does not, so name the image of the release whose source you built. It is `image` in
that release's `runner.json` (and `kali_image` for `--kali`):

```bash
export SCANMYAPI_RUNNER_IMAGE="$(jq -r .image runner.json)"
export SCANMYAPI_KALI_IMAGE="$(jq -r .kali_image runner.json)"
```

## How it stays in sync with the server

The client is hand-written, because FastAPI emits OpenAPI 3.1 and the Go generators only
partly support it. `testdata/openapi.json` is the server's contract, and two tests read it:
`internal/api/contract_test.go` fails if a route the client calls is not in it, and
`internal/commands/contract_test.go` fails if a run option the server accepts can't be
sent (or a flag names a field the server dropped). The published source carries only the
part of the contract those tests read.

This module is developed in the scanmyapi service's repository and published here with
each release, so a release is one commit.

## License

[Apache License 2.0](LICENSE), copyright 2026 scanmyapi. The license covers the source in
this module. It does not cover the runner and Kali container images or the scanmyapi
service, and it grants no right to the scanmyapi name or logo.

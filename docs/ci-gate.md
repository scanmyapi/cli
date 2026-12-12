# Use it as a CI gate

Premium API correctness tests have a separate gate and history:

```bash
scanmyapi tests init --spec openapi.yaml -o tests/contracts.yml
scanmyapi tests run --suite tests/contracts.yml --authorized --junit artifacts/api-tests.xml
```

The project target and identity environment references are reused. Docker sends
target traffic from this machine. Correctness tests require complete execution by
default: assertion failures exit 1; selected blocked/skipped/error cases or a missed
`--min-exercised` floor exit 5. Infrastructure failure/cancellation exits 3, deadlines
4, and preflight refusal (including Premium access) 2. Progress goes to stderr;
`--output json|junit` keeps stdout machine-readable. `--junit FILE` writes a report
alongside another output format. JUnit includes a quality failure for incomplete runs.

AI suggestion generation is an explicit paid action:

```bash
scanmyapi tests suggest --suite tests/contracts.yml --max-cost-usd 0.50 \
  --yes -o tests/suggestions.json
scanmyapi tests suggestions show tests/suggestions.json
scanmyapi tests accept --suite tests/contracts.yml --suggestions tests/suggestions.json \
  --id PROPOSAL_ID --accept-assumption
```

Review and commit accepted assertions before CI. Execution calls no model. Run
the existing pentest command in a separate CI step so both reports remain available.
`scanmyapi tests -h` lists suite sharing, history, results and report commands.

```bash
scanmyapi run "$SCAN_ID" --authorized \
    --fail-on high --verified-only --new-only
```

Inside a repository with an `scanmyapi.yml` that sets `fail_on:`, the step is just:

```bash
scanmyapi --authorized
```

`--authorized` is required with no terminal: the CI job is the one place the person who
set it up answers the authorization gate for every run. It is a flag, never a file key.

`--output` chooses how the gate reports: `table` (the default), `json`,
`github` (one workflow command per finding, so GitHub annotates the job), or
`junit` (an XML report CI systems parse). `--json` is the older spelling of
`--output json`; giving both is fine only when they agree. The JSON document
carries the gated findings and `chains` — the attack paths derived from that
run's findings (an empty list when none combine), each with its optional
AI-written `narrative`, `break_at` and `why` when the run used
`security_review`. A reader sees how the findings relate, not only the rows.

```bash
# Annotate the GitHub Actions run with each finding
scanmyapi run "$SCAN_ID" --authorized --fail-on high --output github

# Publish the gate as a JUnit test report
scanmyapi wait "$SCAN_ID" --fail-on high --output junit > scanmyapi.xml
```

The scan runs on the CI machine itself, so the job needs Docker and the runner image, and
the target must be reachable from it. Run `scanmyapi doctor --pull` as the step before the
scan: it pulls the images the project needs and fails the job, with the fix, on anything
that would stop the run. To gate again later without re-running, use
`wait ID --fail-on high`.

## A complete GitHub Actions workflow

Copy this into `.github/workflows/scanmyapi.yml` in a repository with a `scanmyapi.yml`.
It installs a pinned CLI release, verifies the archive against the release's `SHA256SUMS`,
pulls the images the project needs, then scans and gates:

```yaml
name: scanmyapi
on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest           # needs Docker, which GitHub's Linux runners have
    timeout-minutes: 30
    env:
      SCANMYAPI_VERSION: v0.0.0      # the release to install: pin it, bump it on purpose
      SCANMYAPI_SERVER: ${{ secrets.SCANMYAPI_SERVER }}
      SCANMYAPI_API_KEY: ${{ secrets.SCANMYAPI_API_KEY }}
      # One line per identity's secret_env in scanmyapi.yml, for example:
      USER_TOKEN: ${{ secrets.USER_TOKEN }}
      ADMIN_TOKEN: ${{ secrets.ADMIN_TOKEN }}
    steps:
      - uses: actions/checkout@v4

      - name: Install the scanmyapi CLI
        run: |
          set -euo pipefail
          base="https://github.com/scanmyapi/cli/releases/download/${SCANMYAPI_VERSION}"
          case "$(uname -m)" in
            x86_64) arch=amd64 ;;
            aarch64 | arm64) arch=arm64 ;;
            *) echo "unsupported runner architecture: $(uname -m)" >&2; exit 1 ;;
          esac
          archive="scanmyapi-${SCANMYAPI_VERSION}-linux-${arch}.tar.gz"
          curl -fsSLO "${base}/${archive}"
          curl -fsSLO "${base}/SHA256SUMS"
          sha256sum --check --ignore-missing SHA256SUMS   # fails the job on a mismatch
          mkdir -p "$HOME/.local/bin"
          tar -xzf "${archive}" -C "$HOME/.local/bin" scanmyapi
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"

      - name: Check this machine can scan, and pull the images
        run: scanmyapi doctor --pull

      - name: Scan and gate
        run: scanmyapi --authorized --fail-on high --output github
```

- `--authorized` in the workflow file is the repository owner answering the authorization
  gate for every run of this job. Only add it for a target you own or may test.
- Store `SCANMYAPI_SERVER`, `SCANMYAPI_API_KEY` (a workspace API token) and each identity's
  `secret_env` variable as repository or environment secrets; the CLI never prints them.
  A pull request from a fork gets no secrets, so run this job on `push` and
  `workflow_dispatch`, not `pull_request_target`.
- A public target needs its domain verified for this workspace before the first run
  (`scanmyapi domains add HOST`, then `verify`); `doctor` says so when it is missing.
- `--output github` annotates the job with each finding. Add `--verified-only`,
  `--new-only`, `--require-complete` or `--min-exercised N` as the gate needs (below), or
  set `fail_on:` and friends in `scanmyapi.yml` and keep the step as `scanmyapi --authorized`.
- To also upload SARIF to code scanning, add a step after the scan with `if: always()`:
  `scanmyapi report --format sarif -o scanmyapi.sarif`, then
  `github/codeql-action/upload-sarif` with `sarif_file: scanmyapi.sarif` (that step needs
  `security-events: write` in `permissions`).

| exit | meaning |
| --- | --- |
| `0` | ran, and nothing at or above `--fail-on` |
| `1` | findings reached `--fail-on` |
| `2` | usage, config or auth error, or the server refused the request |
| `3` | the scan failed or was cancelled, or the server was unreachable |
| `4` | waiting timed out (the AI analysis, or a `wait`, keeps going on the server) |
| `5` | no finding reached `--fail-on`, but an opted-in quality policy failed (below) |

Findings win: a run that is both incomplete and has a finding at `--fail-on` exits `1`,
because a finding the run did make stands whatever it missed.

## Did the scan actually test the API?

An empty findings list is only good news if the run reached the API. A run whose every
request answered 401 (a rejected key), 404 (wrong paths or ids) or nothing at all finds
nothing too — and a gate on findings alone passes it. Two opt-in policies catch that:

```bash
scanmyapi --authorized --fail-on high --require-complete --min-exercised 80
```

- `--require-complete` (`require_complete:`) fails the run when it did not do what it was
  asked: a check that did not finish, a requested tool that did not run, a spent request
  budget, an identity left out, a run that did not complete, or no in-scope endpoint
  answering with a 2xx. A check that had nothing to test in this API (no URL parameter
  for SSRF, say) is a note, not a failure.
- `--min-exercised N` (`min_exercised:`) fails the run when fewer than N percent of the
  enabled endpoints were **exercised** — answered at least one request with a 2xx. The
  share is printed with its parts (`8/10 (80%)`, plus how many were excluded). No
  in-scope endpoint, or a run recorded before the server kept response outcomes, is
  *unknown*, and a policy never counts unknown as covered.

Exercised measures reachability, not safety: it does not mean every check ran against
that endpoint, or that it has no weakness. Each endpoint's state is in
`scanmyapi coverage ID` (`--inconclusive` lists only the ones that were not exercised).

The quality verdict is in every machine format: `quality` in `--output json` (with
`status`, the `exercised` share, `incomplete` reasons and `failures`), one `::error` per
failure with `--output github`, and an `execution quality` test case with `--output junit`.
After an everyday scan or `wait`, the same summary is printed to stderr for information,
without changing the exit code unless a policy asked for it.

## Comparing against a fixed baseline

`--new-only` compares the run with the one just before it. When other runs happen in
between (a narrow local run, a teammate's scan), "the previous run" stops meaning "main
as it was accepted". Name the run to compare with instead:

```bash
scanmyapi --authorized --fail-on high --baseline-run 42
```

`--baseline-run N` implies `--new-only` and compares run N with the run this command
just made — never whichever run is newest by the time it asks. The baseline is printed
(and is `baseline_run` in JSON). When the two runs used different options, executors or
project files, the gate says the comparison is partial. A finding the newer run could not
have reproduced — its pass was off, its check failed or was skipped, its identity was
missing, or its endpoint was not exercised — is **not retested**, never fixed.
`scanmyapi diff ID --from 42 --to 57` shows the same comparison for any two runs.

To reproduce a run's payload choice, reuse its seed: `scanmyapi runs ID --json` shows
`manifest.seed`, and `--seed N` on `run` or the URL form sends the same one. The target's
own state, AI output and external tools can still differ between runs.

## Retesting one finding after a fix

```bash
scanmyapi retest SCAN 9e41 --authorized          # 9e41: a finding ID or fingerprint prefix
```

`retest` runs the check behind that finding again, with the original run's seed and its
shaping passes (`fuzz`, `premium`), then compares with that run. It exits `0` when the check
ran, the finding's endpoint answered with a 2xx, and the finding did not come back; `1`
when it is still there; `5` when the retest could not have found it — which is not a fix.

It is honest about its reach: the engine scopes by check, not by endpoint, so retesting one
BOLA finding re-runs BOLA on every in-scope endpoint, within the normal request budget. It
is a real run — consent, the ownership gate and the budget apply — and it becomes the
scan's newest run, so gate a later CI run with `--baseline-run`, not "the previous run".
Writes and AI are never repeated implicitly: if the original run had writes on, pass
`--writes` (or `--read-only` to accept that write findings come back not retested), and
`--ai` to repeat its AI passes. ZAP, Kali and the other tools are left out. A finding only
the confirmation pass can prove (a template expression evaluated under `--confirm`) needs
`--confirm` again: without it the retest refuses to start, since it could only answer "not
retested".

## How the gate counts

- `--verified-only` counts only findings whose evidence demonstrates the weakness, not leads.
- `--new-only` judges only what is new since the previous run, so a pipeline fails on
  regressions rather than known debt. A first run has nothing to compare with, so
  everything counts (and the gate says so). `--baseline-run N` compares with run N instead.
- A finding a person already **dismissed** never fails the gate — that is what triage is for.
  Dismiss a false positive with `scanmyapi findings dismiss SCAN ID`; it stays dismissed on
  later runs and never fails the gate.
- Progress goes to **stderr**; stdout stays clean for `--json`, `--output github`
  and `--output junit`.
- Ctrl-C while waiting asks the server to cancel the run instead of leaving it going.

CI needs no saved login: set `SCANMYAPI_SERVER` and `SCANMYAPI_API_KEY` (a workspace API
token) as secrets, and each identity's `secret_env` variable.

Upload SARIF to GitHub code scanning with `report --format sarif` — only verified
evidence maps to the `error` level.

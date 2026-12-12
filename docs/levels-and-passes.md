# Levels and passes

The everyday choices are three words:

- `--level quick|standard|deep` — how hard to look. The server expands it: quick is the
  engine only, standard adds fuzzing (and premium checks when entitled), deep adds ZAP,
  Kali, lead confirmation and the testssl.sh TLS audit.
- `--writes` — allow tests that change target data. Writes are off by default.
  Changes can persist, so enable them only in staging or a disposable environment.
- `--ai` — the AI passes that fit the level (risk plan, verdicts, security review); it
  spends tokens. The AI passes need `DEEPSEEK_API_KEY` set on the server; without it they
  are skipped (the scan still runs).

In `scanmyapi.yml` the same choices are `level:` and `passes:` (pass names without the
dashes):

```yaml
level: standard
passes: [ai]
```

| Level | What it runs | Extra setup for CLI runs |
| --- | --- | --- |
| `quick` (default) | Engine checks | Docker and the runner image |
| `standard` | Quick plus schema fuzzing and eligible premium checks | Same as Quick |
| `deep` | Standard plus ZAP, Kali, lead confirmation and the TLS audit | ZAP/Kali images (the CLI creates a Docker network for the run) |

Both the web and CLI offer these levels. CLI traffic leaves your machine.
See [local runs](local-runs.md#the-heavy-tools-zap-kali) for Deep's network setup.
Writes and AI still need their own explicit switches at every level.

## The individual passes

The individual pass flags are advanced and mirror the server's `RunRequest`:

| flag | does |
| --- | --- |
| `--writes` | Enable write authorization, mass assignment, race, seeded BOLA and body injection tests. Some checks attempt cleanup. Changes from POST, PUT or PATCH body injection tests can persist. See [safety](safety.md). |
| `--llm` | prompt chat-shaped endpoints the target fronts — each prompt is billed to the target owner's model account, under a separate small cap (`LLM_REQUEST_BUDGET`) |
| `--fuzz` | schema fuzzing of request inputs |
| `--premium` | premium checks (needs entitlement) |
| `--zap` | OWASP ZAP active scan — slow, far more traffic than the request budget |
| `--kali` | Kali tools (ffuf, katana, arjun, nuclei) plus a discovery re-probe — slow |
| `--confirm` | confirm injection leads with sqlmap/dalfox/commix/tplmap — slow |
| `--testssl` | testssl.sh deep TLS audit of an HTTPS target — slow (up to 5 minutes) |
| `--plan` | AI: rank endpoints by risk before the engine runs |
| `--adjudicate` | AI: review BOLA/BFLA/SSRF findings and set a verdict |
| `--security-review` | AI: security review of the scan |
| `--genai-payloads` | AI: generate extra payloads |
| `--adaptive` | AI: adaptive follow-up probing |
| `--resource-refine` | AI: refine resource id discovery |
| `--agent` | bounded whitebox agent over the `source` code (local runs only); its tools (nuclei, ffuf, sqlmap) need a Docker sandbox (`AGENT_SANDBOX_ENABLED`), so where there is none it runs nothing — `source:` alone already adds file:line |
| `--ai` | the AI passes that fit the level |

Every AI pass spends tokens. `--llm` is different: it spends the *target owner's*
model tokens, so it is its own switch — no level, and no `--ai`, turns it on.
`--checks a,b` scopes the engine to some checks and
`--rps N` slows the request rate. **Levels enable the passes in the table above;
individual flags enable additional passes.**
`--writes` changes target data, `--zap/--kali/--confirm` fire far more traffic
than the budget allows, and `--testssl` can take five minutes.

`scanmyapi status` lists which passes this server can run and why the others cannot. A
pass the server cannot run is recorded on the run as not run, never as a clean result.

package commands

import (
	"context"
	"flag"
	"strings"
	"time"

	"scanmyapi/cli/internal/config"
)

// commandDoc is one command's help: the invocation, a one-line synopsis, a
// short description and a few example lines. The flags are deliberately not
// here — the command builds its own flag set and help.go prints that, so a
// flag added to a command shows up in its help without a second list.
type commandDoc struct {
	Invocation  string   // the command line, without the leading "scanmyapi"
	Synopsis    string   // one line, under the invocation
	Description string   // one to three sentences
	Examples    []string // complete command lines
}

var commandDocs = map[string]commandDoc{
	"ai": {
		Invocation:  "ai login [--device-auth] | ai review FILE|- [--provider PROVIDER] [--preview] [--limit N] [-o FILE]",
		Synopsis:    "review saved findings with your Codex subscription",
		Description: "Use `ai login` once to sign in to the isolated Codex review profile. `ai review` turns a saved JSON report or findings list into a Markdown remediation review. Select --provider openai-api-key to use CODEX_API_KEY for this invocation. --preview shows the full review input prepared by ScanMyAPI. The review works without a ScanMyAPI login or Docker.",
		Examples:    []string{"scanmyapi ai login", "scanmyapi ai review scan.json -o review.md", "scanmyapi ai review scan.json --preview"},
	},
	"tests": {
		Invocation:  "tests <init|validate|suggest|accept|push|pull|list|show|run|wait|runs|results|coverage|report|cancel> [flags]",
		Synopsis:    "Premium API correctness suites and CI gates",
		Description: "Generate and review saved assertions from an OpenAPI document. AI suggestions are an explicit paid action; execution never calls a model. Target traffic runs in the local container. Run requires --authorized; writes additionally require --writes. Exit 1 means assertion failure, 5 incomplete, 2 refused, 3 failed, 4 timeout.",
		Examples:    []string{"scanmyapi tests init --spec openapi.yaml -o tests/contracts.yml", "scanmyapi tests run --suite tests/contracts.yml --authorized --junit artifacts/api-tests.xml"},
	},
	"init": {
		Invocation: "init [URL] [--spec FILE] [--tenants] [--env-file] [--force] [--yes]",
		Synopsis:   "write a scanmyapi.yml that fits the API",
		Description: "Find a spec on this machine the way a run does (--spec, else openapi.* / " +
			"swagger.* up to three directories down; on a terminal you pick when there are " +
			"several), ask the server what it says about authentication, and write one of three " +
			"shorthands: auth: public, token_env: SCANMYAPI_TOKEN, or one identity per role. " +
			"--tenants (or a yes on a terminal) writes a tenant-a admin, a tenant-a user and a " +
			"tenant-b user, so BOLA is tested across tenants and BFLA within one; init then says " +
			"which pair tests which. --env-file (or a yes on a terminal) also writes " +
			initEnvFile + " (mode 0600, git-ignored) with an empty line per secret variable and " +
			"points env_file: at it. It never calls the target and never writes a secret value.",
		Examples: []string{
			"scanmyapi init https://api.example.com",
			"scanmyapi init --tenants --yes",
			"scanmyapi init --spec docs/openapi.yaml --env-file --yes",
			"scanmyapi init --force",
		},
	},
	"login": {
		Invocation: "login [flags]",
		Synopsis:   "log in to a server and save it",
		Description: "Check that the server answers and the key works, then save both, " +
			"replacing any earlier login. Without --server it logs in to " +
			config.DefaultServer + ". To use another server for a while without logging in " +
			"again, set SCANMYAPI_SERVER and SCANMYAPI_API_KEY. " +
			"For login, the key comes from a hidden prompt or --key-stdin. In CI, set " +
			"SCANMYAPI_API_KEY to authenticate commands without saving a login.",
		Examples: []string{
			"scanmyapi login",
			"scanmyapi login --server https://scan.internal.example",
			`echo "$KEY" | scanmyapi login --key-stdin`,
		},
	},
	"logout": {
		Invocation: "logout",
		Synopsis:   "forget the saved server and key",
		Description: "Delete the saved login — its server and key. Environment variables are " +
			"untouched.",
		Examples: []string{"scanmyapi logout"},
	},
	"status": {
		Invocation: "status",
		Synopsis:   "show the server, whether a key is set and whether it is reachable",
		Description: "Print the CLI version, the configured server, whether a key is saved " +
			"(never the key) and whether the server answers. A SCANMYAPI_SERVER override " +
			"is marked as such.",
		Examples: []string{
			"scanmyapi status",
			"SCANMYAPI_SERVER=https://staging.example scanmyapi status",
		},
	},
	"update": {
		Invocation:  "update [--check]",
		Synopsis:    "check for a new CLI release and install it",
		Description: "Check GitHub for the latest stable release. On macOS and Linux, a release build verifies the download against SHA256SUMS before replacing the running binary on disk. Use --check to see whether a newer release is available. On Windows, use --check and install the new ZIP from GitHub Releases.",
		Examples:    []string{"scanmyapi update --check", "scanmyapi update"},
	},
	"doctor": {
		Invocation: "doctor [--pull] [--config FILE] [--docker-network N] [--zap] [--kali] [--ai-provider PROVIDER] [--json]",
		Synopsis:   "check this machine can run a scan, without running one",
		Description: "Check the server answers, the API key is accepted, local runs are enabled and " +
			"which passes the server can run; that Docker is up, the runner image is here and current, " +
			"and each network exists. Inside a project it also reads scanmyapi.yml: its networks, the " +
			"ZAP and Kali images its level or passes need, its spec, whether each identity's secret " +
			"variable is set (never the value), and whether an existing scan's target has its " +
			"ownership proof. It also reports the optional AI provider for saved-findings review. " +
			"--pull pulls each missing image without asking, which is how CI gets " +
			"them. Nothing is claimed, created or sent to a target. Each problem names the command " +
			"that fixes it; the exit code is 2 when anything would stop a run, 0 otherwise.",
		Examples: []string{
			"scanmyapi doctor",
			"scanmyapi doctor --pull            # in CI, before the scan",
			"scanmyapi doctor --no-config --docker-network scanmyapi --zap --json",
		},
	},
	"scans": {
		Invocation: "scans list [--target URL] | scans show [ID] | scans create --target URL --spec FILE | scans rm ID [--yes]",
		Synopsis:   "list, show, create and delete scans",
		Description: "Manage the scans on the server: list them, show one, create one, or delete one " +
			"and all of its data. `create` ingests an OpenAPI, Swagger, HAR or Postman spec and " +
			"prints the new scan's ID. Deleting is permanent and asks first. An ID may be its " +
			"first 4+ characters; --yes skips the delete prompt and requires the full UUID. Where " +
			"an ID is optional, scanmyapi.yml picks the scan.",
		Examples: []string{
			"scanmyapi scans list",
			"scanmyapi scans show 3f0c1a2b",
			"scanmyapi scans create --target https://api.example.com --spec openapi.json",
			"scanmyapi scans rm 3f0c1a2b",
		},
	},
	"identities": {
		Invocation: "identities list [ID] | identities add ID --name N --role R [--auth-type T] | " +
			"identities rm ID NAME --yes | identities check [ID] --authorized",
		Synopsis: "list, add, remove and check a scan's identities",
		Description: "An identity is a credential the authorization checks compare — for example " +
			"a normal user and an admin; scanmyapi.yml declares them under identities:. `add` " +
			"never takes the secret as a flag: it comes from a hidden prompt or --secret-stdin. " +
			"`check` sends, from the same runner container and network a scan uses, a few GET " +
			"requests per identity and the same ones anonymously, then says per identity: " +
			"accepted (a route that refuses anonymous callers answered 2xx), rejected, unproven " +
			"(2xx only where anyone gets 2xx), inconclusive, missing secret or grant failed. No " +
			"payload, no write, no redirect followed and no run opened; consent and the ownership " +
			"gate apply. `check` exits 0 when every identity is accepted, 1 when one is not, 3 " +
			"when the target did not answer.",
		Examples: []string{
			"scanmyapi identities add 3f0c1a2b --name alice --role user --auth-type bearer",
			"scanmyapi identities list 3f0c1a2b",
			`echo "$ADMIN_TOKEN" | scanmyapi identities add 3f0c1a2b --name admin --role admin --secret-stdin`,
			"scanmyapi identities check --authorized",
			"scanmyapi identities check 3f0c1a2b --authorized --docker-network staging_default --json",
		},
	},
	"cred": {
		Invocation:  "cred add|list|rm …",
		Synopsis:    "alias of identities add|list|rm",
		Description: "The earlier name for `identities add`, `identities list` and `identities rm`; it takes the same arguments and flags.",
		Examples:    []string{"scanmyapi cred add 3f0c1a2b --name alice --role user"},
	},
	"auth": {
		Invocation:  "auth check …",
		Synopsis:    "alias of identities check",
		Description: "The earlier name for `identities check`; it takes the same arguments and flags.",
		Examples:    []string{"scanmyapi auth check --authorized"},
	},
	"scan": {
		Invocation:  "scan create …",
		Synopsis:    "alias of scans create",
		Description: "The earlier name for `scans create`; it takes the same flags.",
		Examples:    []string{"scanmyapi scan create --target https://api.example.com --spec openapi.json"},
	},
	"run": {
		Invocation: "run ID [flags]",
		Synopsis:   "run a scan from this machine and wait for it",
		Description: "Run a scan from this machine: the engine runs in a container here, every " +
			"request to the target leaves from here, and the results, the request log and any " +
			"AI analysis go to the service. Consent is answered before any request reaches the " +
			"target: --authorized, or a y to a prompt naming it. --level picks how hard to look " +
			"(quick, standard, deep); --ai adds the AI passes and spends tokens. Every pass stays " +
			"off unless enabled by a level or an explicit flag. Writes and AI each need " +
			"their own switch. With --fail-on, --output picks the gate format: table, " +
			"json, github workflow commands, or junit XML. Without --fail-on, findings " +
			"do not cause a nonzero exit code.",
		Examples: []string{
			"scanmyapi run 3f0c1a2b --authorized",
			"scanmyapi run 3f0c1a2b --authorized --level standard",
			"scanmyapi run 3f0c1a2b --authorized --writes --ai",
			"scanmyapi run 3f0c1a2b --authorized --fail-on high --verified-only",
			"scanmyapi run 3f0c1a2b --authorized --fail-on high --output github",
			"scanmyapi run 3f0c1a2b --authorized --source . --docker-network app_internal,app_egress",
		},
	},
	"wait": {
		Invocation: "wait [ID] [flags]",
		Synopsis:   "attach to a scan's current run, then gate on it",
		Description: "Follow a run that is still going — one started from the web, or a run " +
			"whose AI analysis continues on the service after you stopped waiting — or read " +
			"the one that already finished, and gate on it. Ctrl-C detaches and leaves the run " +
			"going. --output picks the gate format: table, json, github workflow commands, or junit XML.",
		Examples: []string{
			"scanmyapi wait 3f0c1a2b --fail-on high",
			"scanmyapi wait 3f0c1a2b --fail-on high --output junit > scanmyapi.xml",
		},
	},
	"cost": {
		Invocation: "cost [ID] [--json]",
		Synopsis:   "show what a scan's AI steps spent",
		Description: "Print the scan's AI total, a per-model table and a per-phase total " +
			"aggregated from the call ledger. A scan that ran no AI step says so.",
		Examples: []string{
			"scanmyapi cost 3f0c1a2b",
			"scanmyapi cost 3f0c1a2b --json",
		},
	},
	"coverage": {
		Invocation: "coverage [ID] [--run N] [--json] [--untested | --inconclusive]",
		Synopsis:   "show what the latest run did to each endpoint",
		Description: "One line per endpoint with its requests, findings and the checks that " +
			"exercised it. A row with no requests was in scope but never probed; --untested " +
			"shows only those, and --inconclusive the endpoints that were reached but never " +
			"answered 2xx. --run picks an earlier run.",
		Examples: []string{
			"scanmyapi coverage 3f0c1a2b",
			"scanmyapi coverage 3f0c1a2b --untested",
		},
	},
	"runs": {
		Invocation: "runs [ID] [flags] | runs trace [ID] [RUN] [flags]",
		Synopsis:   "list a scan's run history, or one run's request log",
		Description: "One line per run: status, start, duration, findings, requests, who sent " +
			"the traffic and which passes ran — then any tool that did not run or a spent " +
			"request budget, which is why a finding can read as not retested. `trace` prints " +
			"the run's redacted request/response log, filterable and pageable; `--seq N` shows " +
			"one request in full.",
		Examples: []string{
			"scanmyapi runs 3f0c1a2b",
			"scanmyapi runs trace 3f0c1a2b --status 4xx --identity alice",
			"scanmyapi runs trace 3f0c1a2b 2 --seq 41",
		},
	},
	"cancel": {
		Invocation:  "cancel [ID]",
		Synopsis:    "stop a scan at its next check boundary",
		Description: "Ask the server to stop a scan. The run ends cancelled rather than failed. Inside a project, scanmyapi.yml picks the scan.",
		Examples:    []string{"scanmyapi cancel 3f0c1a2b", "scanmyapi cancel      # inside a project"},
	},
	"findings": {
		Invocation: "findings [ID] [flags] | findings show [ID] FINDING [--json] | " +
			"findings dismiss|confirm|reopen [SCAN] FINDING...",
		Synopsis: "list a scan's findings, show one, or triage it",
		Description: "Print a scan's findings, most severe first. A finding a person dismissed " +
			"is marked, and the gate never counts it. `show` prints one finding's evidence, " +
			"remediation and references, by its ID or fingerprint prefix. `dismiss`, `confirm` " +
			"and `reopen` set a finding's verdict; the server remembers it against the " +
			"fingerprint, so it carries to later runs. `reopen` makes it unreviewed.",
		Examples: []string{
			"scanmyapi findings show 3f0c1a2b 9d41",
			"scanmyapi findings dismiss 3f0c1a2b 9d41 --yes",
			"scanmyapi findings confirm 3f0c1a2b 9d41",
			"scanmyapi findings reopen 3f0c1a2b 9d41",
			"scanmyapi findings 3f0c1a2b --min-severity high",
		},
	},
	"diff": {
		Invocation:  "diff [ID] [flags]",
		Synopsis:    "compare two runs of a scan",
		Description: "Show what is new, fixed, not retested and unchanged between two runs: by default the latest and the one before it, or any archived pair with --from and --to. Not retested is never fixed: the newer run could not have found it again.",
		Examples:    []string{"scanmyapi diff 3f0c1a2b", "scanmyapi diff 3f0c1a2b --from 12 --to 15 --json"},
	},
	"retest": {
		Invocation: "retest [SCAN] FINDING [flags]",
		Synopsis:   "run the check behind one finding again, after a fix",
		Description: "Re-run the engine check that produced FINDING (an ID or fingerprint prefix), " +
			"with the original run's seed and passes, then compare with that run: exit 0 when the " +
			"check ran and its endpoint answered but did not find it again, 1 when it is still " +
			"there, 5 when the retest could not have found it (not a fix). The scope is the whole " +
			"check on every in-scope endpoint, not one request, and it is a real run: consent, the " +
			"ownership gate and the request budget apply, and writes and AI need their own flags.",
		Examples: []string{
			"scanmyapi retest 3f0c1a2b 9e41 --authorized",
			"scanmyapi retest 9e41 --authorized --writes   # the original run had writes on",
		},
	},
	"domains": {
		Invocation: "domains list | add HOST | verify HOST [--url URL] [--wait D] | check [SCAN] | rm HOST --yes",
		Synopsis:   "prove this workspace controls a public scan target",
		Description: "A public target is scanned only after the workspace proves it controls the " +
			"host: a DNS TXT record proves the name, an HTTP token served from the target proves " +
			"the machine. `add` prints exactly what to publish; `verify` runs both proofs on the " +
			"server and says which failed; `check` tells whether a scan's target needs proof at " +
			"all, without contacting it. add, verify and rm need a workspace admin. Every run " +
			"still re-proves ownership live; none of these starts a scan.",
		Examples: []string{
			"scanmyapi domains add api.example.com",
			"scanmyapi domains verify api.example.com --wait 10m",
			"scanmyapi domains check 3f0c1a2b",
		},
	},
	"report": {
		Invocation: "report [ID] --format FORMAT [-o FILE]",
		Synopsis:   "download a report",
		Description: "Download the scan's report in one of the server's formats. A report lists " +
			"weaknesses in an API, so the file is written owner-only. Without -o it is " +
			"scanmyapi-<id8>.<ext>, and an existing file is never overwritten.",
		Examples: []string{
			"scanmyapi report 3f0c1a2b --format sarif -o results.sarif",
			"scanmyapi report 3f0c1a2b --format html -o -",
		},
	},
	"completion": {
		Invocation: "completion bash|zsh|fish",
		Synopsis:   "print a shell completion script",
		Description: "Print a completion script for bash, zsh or fish to stdout. It is generated " +
			"from this build's commands and flags, so install it after upgrading the binary. " +
			"Source it or write it where your shell looks for completions.",
		Examples: []string{
			`scanmyapi completion zsh > "${fpath[1]}/_scanmyapi"`,
			"scanmyapi completion bash > /etc/bash_completion.d/scanmyapi",
			"scanmyapi completion fish > ~/.config/fish/completions/scanmyapi.fish",
		},
	},
	"mcp": {
		Invocation: "mcp",
		Synopsis:   "serve the setup tools and guides to a coding agent (MCP over stdio)",
		Description: "Run a Model Context Protocol server on stdin/stdout for Claude Code, Cursor " +
			"or another agent, started in the project's directory. It serves the setup guides " +
			"and tools that find the spec, draft and validate scanmyapi.yml, and list the " +
			"commands to run. It cannot start a scan and never handles a secret value; it reads " +
			"only inside the directory it was started in.",
		Examples: []string{
			"claude mcp add scanmyapi -- scanmyapi mcp",
			"claude mcp add --scope project scanmyapi -- scanmyapi mcp",
		},
	},
	"version": {
		Invocation: "version",
		Synopsis:   "print the CLI version",
		Description: "Print the CLI version, the platform it runs on and the Go toolchain " +
			"that built it.",
		Examples: []string{"scanmyapi version", "scanmyapi --version"},
	},
	"target": {
		Invocation: "[URL] [DIR] [flags]",
		Synopsis:   "scan an API in one step — the everyday form",
		Description: "Scan an API: reuse or create its scan, find a spec and identities, run it " +
			"and print what it found. A directory also reads that code in a local run; no " +
			"argument runs what ./scanmyapi.yml describes. With --fail-on, --output picks " +
			"the gate format: table, json, github workflow commands, or junit XML. Without " +
			"--fail-on, findings do not cause a nonzero exit code. --level chooses " +
			"quick (engine), standard (adds fuzzing and eligible premium checks), or " +
			"deep (adds external tools). Writes and AI each need their own switch.",
		Examples: []string{
			"scanmyapi https://api.example.com",
			"scanmyapi https://api.example.com ./my-project",
			"scanmyapi --authorized      # inside a project: run what scanmyapi.yml says",
			"scanmyapi --authorized --fail-on high --output github",
		},
	},
}

// Positional arguments for nested help; flags still come from each command.
var subcommandArguments = map[string]string{
	"ai review":  "FILE|-",
	"scans show": "[ID]", "scans rm": "ID",
	"identities add": "ID", "identities list": "[ID]", "identities rm": "ID NAME|ID",
	"identities check": "[ID]",
	"findings show":    "[SCAN] FINDING", "findings dismiss": "[SCAN] FINDING...",
	"findings confirm": "[SCAN] FINDING...", "findings reopen": "[SCAN] FINDING...",
	"runs trace":  "[SCAN] [RUN]",
	"domains add": "HOST", "domains verify": "HOST", "domains check": "[SCAN]", "domains rm": "HOST",
	"tests run": "[SUITE_ID]", "tests runs": "[SUITE_ID]",
	"tests show": "SUITE_ID", "tests pull": "SUITE_ID",
	"tests wait": "RUN_ID", "tests results": "RUN_ID", "tests coverage": "RUN_ID",
	"tests report": "RUN_ID", "tests cancel": "RUN_ID",
}

// commandHelp implements `scanmyapi help CMD [SUBCOMMAND]`. Asking the command itself for
// -h is what builds the flag set, so there is one list of flags, not two.
func commandHelp(ctx context.Context, e *Env, path []string) int {
	name := path[0]
	if _, ok := commandDocs[name]; !ok {
		return e.unknownCommand(name)
	}
	if len(path) > 2 {
		return e.usage("help takes a command and an optional subcommand (try `scanmyapi help scans list`)")
	}
	if len(path) == 2 {
		// Only dispatch known subcommands, always with -h. Never interpret a
		// positional argument or user-supplied flag as a help invocation.
		known := false
		for _, sub := range rootSubs(name) {
			known = known || path[1] == sub
		}
		if !known {
			return e.unknownSub(name, path[1])
		}
	}
	if name == "target" {
		return cmdTarget(ctx, e, []string{"-h"})
	}
	return Run(ctx, append(append([]string{}, path...), "-h"), *e)
}

// wantsHelp reports whether args ask for help before any subcommand, as in
// `scanmyapi scans -h`.
func wantsHelp(args []string) bool {
	return len(args) > 0 && (args[0] == "-h" || args[0] == "--help")
}

// printCommandHelp prints the command's help, then its flags, to stdout.
func (e *Env) printCommandHelp(cmd string, fs *flag.FlagSet) int {
	doc, ok := commandDocs[cmd]
	if !ok {
		return e.usage("unknown command %q (try `scanmyapi help`)", cmd)
	}
	invocation := doc.Invocation
	if fs != nil && strings.HasPrefix(fs.Name(), cmd+" ") {
		invocation = fs.Name()
		if args := subcommandArguments[fs.Name()]; args != "" {
			invocation += " " + args
		}
		invocation += " [flags]"
	}
	e.printf("scanmyapi %s\n  %s\n\n%s\n", invocation, doc.Synopsis, doc.Description)
	if len(doc.Examples) > 0 {
		e.printf("\nexamples:\n")
		for _, ex := range doc.Examples {
			e.printf("  %s\n", ex)
		}
	}
	e.printFlags(fs)
	return ExitOK
}

// printFlags keeps run help in task order. Other commands have one flag list.
func (e *Env) printFlags(fs *flag.FlagSet) {
	if fs == nil {
		return
	}
	if fs.Name() == "run" || fs.Name() == "scanmyapi" {
		e.printRunFlags(fs)
		return
	}
	e.printf("\nflags:\n")
	fs.VisitAll(func(f *flag.Flag) {
		e.printFlag(f)
	})
}

func (e *Env) printRunFlags(fs *flag.FlagSet) {
	groups := []struct {
		title string
		names []string
	}{
		{"scan options:", []string{"authorized", "spec", "config", "no-config", "new", "level", "writes", "ai", "source"}},
		{"results and CI gates:", []string{"fail-on", "verified-only", "new-only", "baseline-run", "require-complete", "min-exercised", "output", "json"}},
		{"scope and request rate:", []string{"checks", "rps", "resource-ids", "seed"}},
	}
	shown := map[string]bool{}
	for _, group := range groups {
		printed := false
		for _, name := range group.names {
			if f := fs.Lookup(name); f != nil {
				if !printed {
					e.printf("\n%s\n", group.title)
					printed = true
				}
				e.printFlag(f)
				shown[name] = true
			}
		}
	}
	// Unlisted flags remain visible when a new flag is added to a command.
	for _, passes := range []bool{false, true} {
		printed := false
		fs.VisitAll(func(f *flag.Flag) {
			_, pass := passField(f.Name)
			if shown[f.Name] || pass != passes {
				return
			}
			if !printed {
				if passes {
					e.printf("\nadvanced passes (also enabled by levels where applicable):\n")
				} else {
					e.printf("\nrunner and network options:\n")
				}
				printed = true
			}
			e.printFlag(f)
		})
	}
}

// flagColumn is where a flag's usage starts; the format adds two spaces.
const flagColumn = 25

// printFlag prints one flag as `  --name VALUE   usage (default: x)`.
func (e *Env) printFlag(f *flag.Flag) {
	label := "  --" + f.Name
	if v := flagValueName(f); v != "" {
		label += " " + v
	}
	_, usage := flag.UnquoteUsage(f)
	if def := flagDefault(f); def != "" {
		usage += " (default: " + def + ")"
	}
	e.printf("%-*s  %s\n", flagColumn, label, usage)
}

// flagPlaceholders names what a flag takes. The flag package can only say
// "string", which tells a reader nothing about --checks or --fail-on.
var flagPlaceholders = map[string]string{
	"auth-type": "TYPE", "check": "KEY", "checks": "KEYS", "config": "FILE",
	"docker-network": "NETWORK", "every": "DURATION", "fail-on": "SEV",
	"format": "FORMAT", "header-name": "HEADER", "identity": "NAME", "image": "IMAGE",
	"level":  "LEVEL",
	"method": "METHOD", "min-severity": "SEV", "name": "NAME", "o": "FILE",
	"output": "FORMAT", "role": "ROLE", "route": "TEXT", "resource-ids": "FILE",
	"min-exercised": "PCT",
	"runner-server": "URL", "secrets-file": "FILE", "server": "URL", "source": "DIR",
	"spec": "FILE", "status": "CODE", "target": "URL",
}

// flagValueName is the placeholder after --name: nothing for a boolean, a
// backquoted name from the usage, the table above, else the flag's type.
func flagValueName(f *flag.Flag) string {
	if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
		return ""
	}
	if strings.Contains(f.Usage, "`") {
		name, _ := flag.UnquoteUsage(f)
		return name
	}
	if name, ok := flagPlaceholders[f.Name]; ok {
		return name
	}
	if g, ok := f.Value.(flag.Getter); ok {
		switch g.Get().(type) {
		case time.Duration:
			return "DURATION"
		case int:
			return "N"
		}
	}
	return "VALUE"
}

// flagDefault is the default to show: only a non-zero, non-empty one.
func flagDefault(f *flag.Flag) string {
	if f.Name == "seed" && f.DefValue == "-1" {
		// The help already says a fresh seed is chosen. -1 is an internal
		// sentinel, not a payload-rotation seed a user can reproduce.
		return ""
	}
	switch f.DefValue {
	case "", "false", "0", "0s":
		return ""
	}
	return f.DefValue
}

// commandAliases maps each alias to the command it runs. An alias's help is
// that command's help, so it always shows the documented spelling.
var commandAliases = map[string]string{"cred": "identities", "auth": "identities", "scan": "scans"}

// helpGroups orders the full command list by task. Every completionRoots
// command is in exactly one group (help_test.go checks).
var helpGroups = []struct {
	title    string
	commands []string
}{
	{"set up:", []string{"login", "logout", "status", "doctor", "update", "init", "domains", "identities"}},
	{"scan (or the URL form above):", []string{"run", "wait", "cancel", "retest"}},
	{"results:", []string{"findings", "coverage", "diff", "runs", "report", "ai", "cost"}},
	{"more:", []string{"scans", "tests", "completion", "mcp", "version"}},
	{"aliases (earlier names, same commands):", []string{"cred", "auth", "scan"}},
}

// fullHelpText is `scanmyapi help`: the intro, then every command generated
// from commandDocs, so the list cannot drift from each command's own help.
func fullHelpText() string {
	var b strings.Builder
	b.WriteString(helpIntro)
	b.WriteString("commands:\n")
	for i, g := range helpGroups {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(g.title + "\n")
		for _, name := range g.commands {
			doc := commandDocs[name]
			b.WriteString("  " + doc.Invocation + "\n")
			b.WriteString("        " + doc.Synopsis + "\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(helpOutro)
	return b.String()
}

// unknownCommand is the usage error for a word that is not a command, with the
// nearest command name when one is close enough to be a typo.
func (e *Env) unknownCommand(word string) int {
	names := make([]string, len(completionRoots))
	for i, r := range completionRoots {
		names[i] = r.name
	}
	if near := nearest(word, names); near != "" {
		return e.usage("unknown command %q — did you mean %q? (try `scanmyapi help`)", word, near)
	}
	return e.usage("unknown command %q (try `scanmyapi help`)", word)
}

// unknownSub is the usage error for an unknown subcommand of cmd.
func (e *Env) unknownSub(cmd, word string) int {
	if near := nearest(word, rootSubs(cmd)); near != "" {
		return e.usage("unknown %s subcommand %q — did you mean %q? (try `scanmyapi help %s`)",
			cmd, word, near, cmd)
	}
	return e.usage("unknown %s subcommand %q (try `scanmyapi help %s`)", cmd, word, cmd)
}

// nearest is the candidate closest to word by edit distance, when it is at
// most 2 and shorter than word itself (so "ab" suggests nothing). Ties go to
// the earlier candidate.
func nearest(word string, candidates []string) string {
	best, bestDist := "", 3
	w := strings.ToLower(word)
	for _, c := range candidates {
		if d := editDistance(w, c); d < bestDist && d < len([]rune(w)) {
			best, bestDist = c, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

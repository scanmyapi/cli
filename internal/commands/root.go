package commands

import (
	"context"
	"errors"
	"os"
	"strings"

	"scanmyapi/cli/internal/api"
	"scanmyapi/cli/internal/config"
	"scanmyapi/cli/internal/project"
)

// shortHelpText is what a bare `scanmyapi` prints outside a project: the few
// commands a first scan needs. `scanmyapi help` prints fullHelpText.
const shortHelpText = `scanmyapi — scan an API for the OWASP API Top 10 from this machine.

get started (Docker must be running):
  scanmyapi login            save your workspace API key
  scanmyapi doctor           check the server, key, Docker and project
  scanmyapi init [URL]       write scanmyapi.yml for this project
  scanmyapi URL [DIR]        confirm authorization, scan, see results
  scanmyapi                  inside a project: run what scanmyapi.yml says

'scanmyapi help' lists every command; 'scanmyapi help <command>' shows one.
`

// helpIntro and helpOutro frame the generated command list in fullHelpText.
const helpIntro = `scanmyapi — drive a scanmyapi server from the terminal.

start here (Docker must be running):
  scanmyapi login                          save your workspace API key
  scanmyapi doctor                         check the server, key, Docker and project
  scanmyapi https://api.example.com --spec openapi.yaml
                                           confirm authorization, scan, see results

  The server stores results; the API being tested is the target. All scan
  traffic leaves this machine through Docker. A release offers to pull its
  runner image on first use; development builds need 'make runner-image'.

usage: scanmyapi [URL] [DIR] [flags]      scan an API; the everyday form
       scanmyapi <command> [flags]

  URL        scan this API: reuses the scan for it, or creates one, and
             finds the spec (--spec, scanmyapi.yml, the project, or the target)
  DIR        also read the code in DIR — the scan runs on this machine and
             findings point at file:line
  (nothing)  run what ./scanmyapi.yml describes

  Use 'scanmyapi init URL --spec FILE' to save project settings, then run
  'scanmyapi' in that folder. For all URL-form flags: 'scanmyapi help target'.

  common flags: --authorized --fail-on SEV --verified-only --new-only
                --baseline-run N --require-complete --min-exercised PCT
                --output table|json|github|junit
                --level quick|standard|deep   how hard to look (default quick)
                --writes   allow tests that change target data (changes can persist)
                --ai   use AI passes (spends tokens)
                --spec FILE --new --config FILE --no-config

  a scan ID may be the full UUID or its first 4+ hex characters; where an ID
  is optional, scanmyapi.yml's scan: (or target:) picks the scan

`

const helpOutro = `environment:
  login saves one server and key. SCANMYAPI_SERVER / SCANMYAPI_API_KEY
  override them for one command or a CI job; a saved key is never sent to
  another server.

exit codes: 0 command succeeded (findings allowed unless --fail-on is set),
            1 findings reached --fail-on, 2 usage/auth, 3 failed, 4 timeout,
            5 an opted-in quality policy failed (--require-complete, --min-exercised)

Secrets are never taken from flags (they land in shell history and ps): use a
prompt, --key-stdin / --secret-stdin, or SCANMYAPI_API_KEY.

run 'scanmyapi help <command> [subcommand]' for flags and examples
    'scanmyapi help scans list' shows just the list command's flags
`

// Run executes one command line and returns the process exit code.
func Run(ctx context.Context, args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	e := &env
	api.UserAgent = "scanmyapi-cli/" + Version
	if len(args) == 0 {
		// Inside a project, a bare `scanmyapi` runs what its file describes.
		if wd, err := e.workdir(); err == nil {
			if f, _ := project.Find(wd); f != nil {
				return cmdTarget(ctx, e, nil)
			}
		}
		e.printf("%s", shortHelpText)
		return ExitUsage
	}
	switch args[0] {
	case "-h", "--help":
		e.printf("%s", fullHelpText())
		return ExitOK
	case "help":
		if len(args) > 1 {
			return commandHelp(ctx, e, args[1:])
		}
		e.printf("%s", fullHelpText())
		return ExitOK
	case "version", "--version", "-v":
		// Before the target-form fallback: -v and --version are not flags of it.
		return cmdVersion(e, args[1:])
	}
	rest := args[1:]
	switch args[0] {
	case "tests":
		return cmdAPITests(ctx, e, rest)
	case "init":
		return cmdInit(ctx, e, rest)
	case "login":
		return cmdLogin(ctx, e, rest)
	case "logout":
		return cmdLogout(e, rest)
	case "status":
		return cmdStatus(ctx, e, rest)
	case "doctor":
		return cmdDoctor(ctx, e, rest)
	case "update":
		return cmdUpdate(ctx, e, rest)
	case "profile":
		return e.usage("profiles were removed: `scanmyapi login` saves one server and key; " +
			"set SCANMYAPI_SERVER and SCANMYAPI_API_KEY to use another server for a while")
	case "identities":
		return cmdIdentities(ctx, e, rest)
	case "scans":
		return cmdScans(ctx, e, rest)
	case "scan":
		return cmdScan(ctx, e, rest)
	case "cred":
		return cmdCred(ctx, e, rest)
	case "run":
		return cmdRun(ctx, e, rest)
	case "wait":
		return cmdWait(ctx, e, rest)
	case "cancel":
		return cmdCancel(ctx, e, rest)
	case "findings":
		return cmdFindings(ctx, e, rest)
	case "ai":
		return cmdAI(ctx, e, rest)
	case "cost":
		return cmdCost(ctx, e, rest)
	case "coverage":
		return cmdCoverage(ctx, e, rest)
	case "diff":
		return cmdDiff(ctx, e, rest)
	case "runs":
		return cmdRuns(ctx, e, rest)
	case "report":
		return cmdReport(ctx, e, rest)
	case "completion":
		return cmdCompletion(ctx, e, rest)
	case "mcp":
		return cmdMCP(ctx, e, rest)
	case "domains":
		return cmdDomains(ctx, e, rest)
	case "retest":
		return cmdRetest(ctx, e, rest)
	case "auth":
		return cmdAuth(ctx, e, rest)
	}
	if strings.HasPrefix(args[0], "-") || project.LooksLikeTarget(args[0]) || isDir(args[0]) {
		return cmdTarget(ctx, e, args)
	}
	return e.unknownCommand(args[0])
}

func cmdLogin(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("login")
	server := fs.String("server", config.DefaultServer, "server URL")
	keyStdin := fs.Bool("key-stdin", false, "read the API key from stdin (one line)")
	noKey := fs.Bool("no-key", false, "the server runs with auth off (local dev)")
	insecure := fs.Bool("insecure-http", false, "allow http:// to a non-loopback host")
	if _, err := parse(fs, args); err != nil {
		return e.parseFailed("login", fs, err)
	}
	norm, err := config.NormalizeServer(*server, *insecure)
	if err != nil {
		return e.usage("%v", err)
	}
	path, err := e.configPath()
	if err != nil {
		return e.usage("%v", err)
	}
	key := ""
	switch {
	case *noKey:
	case *keyStdin:
		if key, err = e.readLine(); err != nil || key == "" {
			return e.usage("--key-stdin: expected the API key on one line of stdin")
		}
	case e.IsTTY():
		if key, err = e.ReadSecret("API key (input hidden): "); err != nil || key == "" {
			return e.usage("no API key entered")
		}
	default:
		return e.usage("no terminal to prompt on: pass --key-stdin or --no-key")
	}

	// Prove the server answers and the key works before saving anything.
	candidate := &Env{Stdin: e.Stdin, Stdout: e.Stdout, Stderr: e.Stderr, Getenv: func(k string) string {
		switch k {
		case "SCANMYAPI_SERVER":
			return norm
		case "SCANMYAPI_API_KEY":
			return key
		case "SCANMYAPI_INSECURE_HTTP":
			if *insecure {
				return "1"
			}
		}
		return ""
	}, ConfigPath: path + ".none"}
	c, err := candidate.client()
	if err != nil {
		return e.usage("%v", err)
	}
	if err := c.Ready(ctx); err != nil {
		return e.exitFor(err)
	}
	if _, err := c.ListScans(ctx); err != nil {
		return e.exitFor(err)
	}
	// One login: this replaces whatever was saved, an earlier version's
	// profiles and their keys included.
	if err := config.Save(path, config.Login{Server: norm, APIKey: key}); err != nil {
		return e.usage("could not save config: %v", err)
	}
	e.printf("logged in to %s\n", norm)
	return ExitOK
}

func cmdLogout(e *Env, args []string) int {
	fs := e.newFlagSet("logout")
	if _, err := parse(fs, args); err != nil {
		return e.parseFailed("logout", fs, err)
	}
	path, err := e.configPath()
	if err != nil {
		return e.usage("%v", err)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		e.printf("not logged in\n")
		return ExitOK
	}
	// The whole file goes, an earlier version's other profiles with it.
	if err := config.Clear(path); err != nil {
		return e.usage("%v", err)
	}
	e.printf("logged out\n")
	return ExitOK
}

func cmdStatus(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("status")
	if _, err := parse(fs, args); err != nil {
		return e.parseFailed("status", fs, err)
	}
	e.printf("cli: %s\n", Version)
	path, err := e.configPath()
	if err != nil {
		return e.usage("%v", err)
	}
	cfg, err := config.Load(path, e.Getenv)
	if err != nil {
		return e.usage("%v", err)
	}
	if cfg.Server == "" {
		return e.usage("not logged in")
	}
	// Never print the key — only whether one is set.
	keyState := "none (auth off?)"
	if cfg.APIKey != "" {
		keyState = "set"
	}
	serverNote := ""
	if cfg.ServerFromEnv {
		serverNote = " (from SCANMYAPI_SERVER)"
	}
	e.printf("server: %s%s\napi key: %s\n", cfg.Server, serverNote, keyState)
	c, err := e.client()
	if err != nil {
		return e.usage("%v", err)
	}
	if err := c.Ready(ctx); err != nil {
		e.printf("reachable: no\n")
		return e.exitFor(err)
	}
	e.printf("reachable: yes\n")
	caps, err := c.Capabilities(ctx)
	if err != nil {
		// Advisory: an older server without the route must not fail status.
		e.printf("passes: unknown (server has no /capabilities)\n")
		return ExitOK
	}
	printCapabilities(e, caps)
	return ExitOK
}

// severityRank orders severities for --fail-on and --min-severity.
var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

func validSeverity(s string) bool {
	_, ok := severityRank[strings.ToLower(s)]
	return ok
}

func isDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

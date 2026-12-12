package commands

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const aiReviewFixture = `{
  "scan": {"target_base_url": "https://private.example"},
  "findings": [
    {"check":"dismissed_check","severity":"critical","verdict":"dismissed"},
    {"check":"heuristic_check","severity":"high","confidence":"heuristic"},
    {"id":"11111111-1111-1111-1111-111111111111","check":"data_exposure","severity":"high",
     "confidence":"verified","verdict":"unreviewed","owasp_id":"API3:2023",
     "title":"fixture-secret","description":"fixture-secret","remediation":"fixture-secret",
     "evidence":{"method":"GET","issue":"credential","route":"/private-route","raw":"fixture-secret"}}
  ]
}`

func TestAIReviewPreviewKeepsPrivateReportDataLocal(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var stdout, stderr bytes.Buffer
	e := Env{Stdin: strings.NewReader(aiReviewFixture), Stdout: &stdout, Stderr: &stderr}
	if got := Run(context.Background(), []string{"ai", "review", "-", "--limit", "1", "--preview"}, e); got != ExitOK {
		t.Fatalf("preview exit %d, stderr %s", got, &stderr)
	}
	for _, want := range []string{"version 2", "11111111-1111-1111-1111-111111111111", "data_exposure", `"method": "GET"`, `"issue": "credential"`, "API3:2023", "verified"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("preview missing %q: %s", want, &stdout)
		}
	}
	for _, excluded := range []string{"fixture-secret", "private.example", "private-route", "heuristic_check", "dismissed_check"} {
		if strings.Contains(stdout.String(), excluded) {
			t.Errorf("preview unexpectedly contains %q", excluded)
		}
	}
}

func TestAIReviewUsesNativeProviderAndWritesMarkdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Codex is a POSIX shell script")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("SCANMYAPI_API_KEY", "fixture-secret")
	t.Setenv("OPENAI_API_KEY", "fixture-secret")
	t.Setenv("CODEX_API_KEY", "fixture-secret")
	t.Setenv("OPENAI_BASE_URL", "https://private.example")
	ambient := t.TempDir()
	t.Setenv("CODEX_HOME", ambient)
	if err := os.WriteFile(filepath.Join(ambient, "AGENTS.md"), []byte("private global instructions"), 0o600); err != nil {
		t.Fatal(err)
	}
	const fakeCodex = `#!/bin/sh
set -eu
test -z "${SCANMYAPI_API_KEY-}${OPENAI_API_KEY-}${CODEX_API_KEY-}${OPENAI_BASE_URL-}"
test "${CODEX_HOME##*/}" = codex-review
test -d "$HOME"
test "$(cd "$HOME/.." && pwd -P)" = "$(pwd -P)"
test ! -e "$CODEX_HOME/AGENTS.md"
case "$1" in
  login)
    if [ "$2" = status ]; then
      test -f "$CODEX_HOME/fake-login"
      printf 'Logged in using ChatGPT\n' >&2
    else
      : > "$CODEX_HOME/fake-login"
    fi
    exit 0 ;;
  mcp)
    if [ -f "$CODEX_HOME/fake-enabled-mcp" ]; then
      printf '[{"enabled":true}]\n'
    else
      printf '[]\n'
    fi
    exit 0 ;;
  exec) shift ;;
  *) exit 10 ;;
esac
output=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output-schema) test -s "$2"; shift ;;
    --output-last-message) output="$2"; shift ;;
    --sandbox) test "$2" = read-only; shift ;;
    -) prompt=$(/bin/cat);;
  esac
  shift
done
case "$prompt" in *fixture-secret*) exit 11 ;; esac
case "$prompt" in *data_exposure*) ;; *) exit 12 ;; esac
test -n "$output"
/bin/cat > "$output" <<'JSON'
{"recommendations":[{"finding_id":"11111111-1111-1111-1111-111111111111","why":"Limit the data returned by this endpoint.","fix":"Use an explicit response schema <field>.","regression_test":"Assert the response matches the declared fields.","expected_result":"Only documented fields are present.","open_question":"Which serializer owns the response?"}]}
JSON
`
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte(fakeCodex), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "review.md")
	var stdout, stderr bytes.Buffer
	e := Env{
		Stdin: strings.NewReader(aiReviewFixture), Stdout: &stdout, Stderr: &stderr,
		ConfigPath: filepath.Join(dir, "config.json"),
		Getenv: func(key string) string {
			t.Fatalf("local review read ScanMyAPI environment setting %s", key)
			return ""
		},
	}
	if got := Run(context.Background(), []string{"ai", "login"}, e); got != ExitOK {
		t.Fatalf("sign-in exit %d, stderr %s", got, &stderr)
	}
	e.Stdin = strings.NewReader(aiReviewFixture)
	if got := Run(context.Background(), []string{"ai", "review", "-", "-o", path}, e); got != ExitOK {
		t.Fatalf("review exit %d, stderr %s", got, &stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"data_exposure` · high · verified", "Regression test", "Expected result", "What to inspect", "&lt;field&gt;",
		"Partial review", "Reviewed 1 of 2 selected findings", "`row-2` · `heuristic_check`"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("review missing %q: %s", want, data)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || stdout.Len() != 0 {
		t.Fatalf("review file mode = %o, stdout = %q", info.Mode().Perm(), &stdout)
	}
	profile := filepath.Join(dir, "codex-review")
	for _, tc := range []struct {
		file string
		want string
		code int
	}{
		{"fake-enabled-mcp", "MCP servers prevent an isolated review", ExitFailed},
		{"AGENTS.override.md", "isolated review profile requires AGENTS.override.md to be absent", ExitUsage},
	} {
		fixture := filepath.Join(profile, tc.file)
		if err := os.WriteFile(fixture, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		e.Stdin = strings.NewReader(aiReviewFixture)
		stderr.Reset()
		if got := Run(context.Background(), []string{"ai", "review", "-"}, e); got != tc.code || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: review exit %d, stderr %s", tc.file, got, &stderr)
		}
		if err := os.Remove(fixture); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAIReviewUsesAPIKeyOnlyWhenSelected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Codex is a POSIX shell script")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const key = "api-fixture-secret"
	t.Setenv("CODEX_API_KEY", key)
	const script = `#!/bin/sh
set -eu
test "$CODEX_HOME" = "$HOME"
case "$1" in
  mcp) test -z "${CODEX_API_KEY-}"; printf '[]\n'; exit 0 ;;
  exec) test "$CODEX_API_KEY" = api-fixture-secret ;;
  *) exit 1 ;;
esac
case " $* " in *api-fixture-secret*) exit 1 ;; esac
case " $* " in *'forced_login_method="api"'*) ;; *) exit 1 ;; esac
while [ "$1" != --output-last-message ]; do shift; done
printf '%s\n' '{"recommendations":[{"finding_id":"11111111-1111-1111-1111-111111111111","why":"Review the impact.","fix":"Limit returned fields.","regression_test":"Check the response schema.","expected_result":"Only documented fields appear."}]}' > "$2"
`
	if err := os.WriteFile(filepath.Join(dir, "codex"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	e := Env{
		Stdin: strings.NewReader(aiReviewFixture), Stdout: &stdout, Stderr: &stderr,
		ConfigPath: filepath.Join(dir, "config.json"),
	}
	args := []string{"ai", "review", "-", "--provider", "openai-api-key"}
	if got := Run(context.Background(), args, e); got != ExitUsage || !strings.Contains(stderr.String(), "set CODEX_API_KEY") {
		t.Fatalf("missing key: exit %d, stderr %s", got, &stderr)
	}
	stderr.Reset()
	e.Stdin = strings.NewReader(aiReviewFixture)
	e.Getenv = os.Getenv
	if got := Run(context.Background(), args, e); got != ExitOK || !strings.Contains(stdout.String(), "Limit returned fields.") {
		t.Fatalf("API key review: exit %d, stdout %s, stderr %s", got, &stdout, &stderr)
	}
	if strings.Contains(stdout.String()+stderr.String(), key) {
		t.Fatal("review printed the API key")
	}
	if _, err := os.Stat(filepath.Join(dir, "codex-review")); !os.IsNotExist(err) {
		t.Fatalf("API key review must not create a persistent profile, got %v", err)
	}
}

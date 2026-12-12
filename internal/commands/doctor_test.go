package commands

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// doctorHarness gives the harness a Docker that answers as told.
func doctorHarness(t *testing.T, f *fake, daemon error, images, networks map[string]bool) *harness {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	h := newHarness(t, srv, "", false)
	// A directory of its own: doctor reads scanmyapi.yml from here.
	h.env.Dir = t.TempDir()
	h.env.DockerVersion = func(context.Context) (string, error) {
		if daemon != nil {
			return "", daemon
		}
		return "27.1.0", nil
	}
	h.env.ImageExists = func(_ context.Context, image string) (bool, error) { return images[image], nil }
	h.env.NetworkExists = func(_ context.Context, name string) (bool, error) { return networks[name], nil }
	return h
}

func allPasses() map[string]any {
	return map[string]any{"passes": map[string]any{"zap": map[string]any{"available": true, "reason": nil}},
		"premium": map[string]any{"available": false, "plan": "free", "reason": "free plan"},
		"levels":  map[string]any{}}
}

func TestDoctorPassesOnAReadyMachineAndTouchesNothing(t *testing.T) {
	f := &fake{capabilities: allPasses()}
	h := doctorHarness(t, f, nil, map[string]bool{runnerImageDefault: true}, map[string]bool{"scan-net": true})
	if got := h.run("doctor", "--docker-network", "scan-net", "--json"); got != ExitOK {
		t.Fatalf("exit = %d\n%s", got, h.out.String())
	}
	var doc struct {
		Ready  bool             `json:"ready"`
		Checks []readinessCheck `json:"checks"`
	}
	if err := json.Unmarshal(h.out.Bytes(), &doc); err != nil || !doc.Ready {
		t.Fatalf("doc = %+v, err = %v\n%s", doc, err, h.out.String())
	}
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("doctor must only read: %v", f.requests)
		}
	}
	h.assertNoSecretPrinted(t)
}

func TestDoctorReportsOptionalReviewProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Codex is a POSIX shell script")
	}
	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "ai provider CLIs", checkSkip, "none found")
	wantCheck(t, checks, "ai provider", checkSkip, "Codex CLI is unavailable")

	codex := writeFile(t, binDir, "codex", `#!/bin/sh
set -eu
test -z "${CODEX_API_KEY-}"
case "$1" in
  login) test "$2" = status; printf 'Logged in using ChatGPT\n' ;;
  mcp) printf '[]\n' ;;
  *) exit 1 ;;
esac
`)
	claude := writeFile(t, binDir, "claude", "#!/bin/sh\nexit 1\n")
	for _, bin := range []string{codex, claude} {
		if err := os.Chmod(bin, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.out.Reset()
	_, checks = doctorChecks(t, h)
	wantCheck(t, checks, "ai provider CLIs", checkOK, "codex, claude")
	wantCheck(t, checks, "ai provider", checkSkip, "scanmyapi ai login")
	if err := os.Mkdir(filepath.Join(filepath.Dir(h.cfg), "codex-review"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.out.Reset()
	_, checks = doctorChecks(t, h)
	wantCheck(t, checks, "ai provider", checkOK, "ChatGPT (Codex) · signed in")

	h.out.Reset()
	_, checks = doctorChecks(t, h, "--ai-provider", "openai-api-key")
	wantCheck(t, checks, "ai provider", checkSkip, "set CODEX_API_KEY")
	getenv := h.env.Getenv
	h.env.Getenv = func(key string) string {
		if key == "CODEX_API_KEY" {
			return "doctor-fixture-secret"
		}
		return getenv(key)
	}
	h.out.Reset()
	code, checks := doctorChecks(t, h, "--ai-provider", "openai-api-key")
	if code != ExitOK || strings.Contains(h.out.String()+h.errOut.String(), "doctor-fixture-secret") {
		t.Fatal("an optional AI provider must preserve scan readiness and keep its key private")
	}
	wantCheck(t, checks, "ai provider", checkOK, "OpenAI API (Codex) · key configured")
}

func TestDoctorNamesTheFixForEachBlocker(t *testing.T) {
	cases := []struct {
		name     string
		daemon   error
		images   map[string]bool
		networks map[string]bool
		args     []string
		want     string
	}{
		{"docker down", errors.New("the Docker daemon did not answer"), nil, nil, nil, "install Docker and start it"},
		{"no runner image", nil, map[string]bool{}, nil, nil, "make runner-image"},
		{"missing network", nil, map[string]bool{runnerImageDefault: true}, map[string]bool{},
			[]string{"--docker-network", "scan-net"}, "docker network create scan-net"},
		{"zap without a network", nil, map[string]bool{runnerImageDefault: true, zapImageDefault: true}, nil,
			[]string{"--zap"}, "docker network create scanmyapi"},
		{"zap image missing", nil, map[string]bool{runnerImageDefault: true}, map[string]bool{"n": true},
			[]string{"--zap", "--docker-network", "n"}, "scanmyapi doctor --pull --zap, or docker pull " + zapImageDefault},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := doctorHarness(t, &fake{capabilities: allPasses()}, c.daemon, c.images, c.networks)
			if got := h.run(append([]string{"doctor"}, c.args...)...); got != ExitUsage {
				t.Fatalf("exit = %d, want %d\n%s", got, ExitUsage, h.out.String())
			}
			if !strings.Contains(h.out.String(), "fix: "+c.want) {
				t.Fatalf("want fix %q:\n%s", c.want, h.out.String())
			}
		})
	}
}

func TestDoctorReportsARejectedKeyAndAnOlderServer(t *testing.T) {
	f := &fake{apiKey: "a-different-key", capabilities: allPasses()}
	h := doctorHarness(t, f, nil, map[string]bool{runnerImageDefault: true}, nil)
	if got := h.run("doctor"); got != ExitUsage || !strings.Contains(h.out.String(), "missing or rejected") {
		t.Fatalf("exit = %d\n%s", got, h.out.String())
	}
	h.assertNoSecretPrinted(t)

	// No /capabilities: the key is proven another way and the passes are unknown.
	h = doctorHarness(t, &fake{}, nil, map[string]bool{runnerImageDefault: true}, nil)
	if got := h.run("doctor"); got != ExitOK {
		t.Fatalf("an older server is a warning, not a blocker: exit = %d\n%s", got, h.out.String())
	}
	if !strings.Contains(h.out.String(), "older than this CLI") {
		t.Fatalf("out = %s", h.out.String())
	}
}

func TestDeepLevelStartsZapFromTheServersExpansion(t *testing.T) {
	caps := allPasses()
	caps["levels"] = map[string]any{"deep": map[string]any{"passes": []any{"fuzz", "zap"}, "ai": []any{}, "ai_with_writes": []any{}}}
	f := &fake{capabilities: caps}
	h, calls := localHarness(t, f, "completed", nil, nil)
	// No network: refused before the claim, because the level implies ZAP.
	if got := h.run("run", fakeScanID, "--authorized", "--level", "deep"); got != ExitUsage {
		t.Fatalf("exit = %d\n%s", got, h.errOut.String())
	}
	if f.sawRequest("POST "+fakeScanPath+"/local-runs") || len(*calls) != 0 {
		t.Fatal("a missing prerequisite must stop before the claim")
	}

	// With a network, the sibling starts from what the level turned on.
	f2 := &fake{capabilities: caps, claimOptions: map[string]any{"fuzz": true, "zap": true}}
	h, _ = localHarness(t, f2, "completed", nil, nil)
	var started []string
	h.env.StartContainer = func(_ context.Context, name string, _ []string) error {
		started = append(started, name)
		return nil
	}
	h.env.StopContainer = func(string) {}
	if got := h.run("run", fakeScanID, "--authorized", "--level", "deep", "--docker-network", "n"); got != ExitOK {
		t.Fatalf("exit = %d\n%s", got, h.errOut.String())
	}
	if len(started) != 1 || !strings.HasPrefix(started[0], "scanmyapi-zap-") {
		t.Fatalf("started = %v", started)
	}
}

// doctorChecks runs doctor --json and returns its checks by name.
func doctorChecks(t *testing.T, h *harness, args ...string) (int, map[string]readinessCheck) {
	t.Helper()
	code := h.run(append([]string{"doctor", "--json"}, args...)...)
	var doc struct {
		Ready  bool             `json:"ready"`
		Checks []readinessCheck `json:"checks"`
	}
	if err := json.Unmarshal(h.out.Bytes(), &doc); err != nil {
		t.Fatalf("doctor --json is not JSON: %v\n%s", err, h.out.String())
	}
	if doc.Ready != (code == ExitOK) {
		t.Fatalf("ready = %v but exit = %d", doc.Ready, code)
	}
	byName := map[string]readinessCheck{}
	for _, c := range doc.Checks {
		byName[c.Name] = c
	}
	return code, byName
}

func wantCheck(t *testing.T, checks map[string]readinessCheck, name, status, detail string) readinessCheck {
	t.Helper()
	c, ok := checks[name]
	if !ok {
		t.Fatalf("no %q check in %+v", name, checks)
	}
	if c.Status != status || !strings.Contains(c.Detail, detail) {
		t.Fatalf("%s = %+v, want %s containing %q", name, c, status, detail)
	}
	return c
}

func TestDoctorChecksWhatTheProjectFileAsksFor(t *testing.T) {
	caps := allPasses()
	caps["levels"] = map[string]any{"deep": map[string]any{
		"passes": []any{"fuzz", "zap", "kali"}, "ai": []any{}, "ai_with_writes": []any{}}}
	f := &fake{capabilities: caps}
	images := map[string]bool{}
	h := doctorHarness(t, f, nil, images, map[string]bool{"app_net": true})
	images[defaultRunnerImage(&h.env)] = true
	images[zapImageDefault] = true
	images[defaultKaliImage(&h.env)] = true
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\n"+
		"level: deep\ndocker_networks: [app_net]\nenv_file: .env.scanmyapi\n"+
		"identities:\n"+
		"  - {name: alice, role: user, secret_env: ALICE_TOKEN}\n"+
		"  - {name: admin, role: admin, secret_env: ADMIN_TOKEN}\n")
	envFile := writeFile(t, h.env.Dir, ".env.scanmyapi", "ALICE_TOKEN=alice-env-file-secret\n")
	if err := os.Chmod(envFile, 0o600); err != nil {
		t.Fatal(err)
	}

	code, checks := doctorChecks(t, h)
	if code != ExitOK {
		t.Fatalf("missing secrets warn, they do not block: exit = %d\n%s", code, h.out.String())
	}
	wantCheck(t, checks, "project", checkOK, "scanmyapi.yml")
	// The networks and the adjuncts come from the file and the server's level.
	wantCheck(t, checks, "network app_net", checkOK, "exists")
	wantCheck(t, checks, "zap image", checkOK, zapImageDefault)
	wantCheck(t, checks, "kali image", checkOK, "")
	wantCheck(t, checks, "secret alice", checkOK, "$ALICE_TOKEN is set")
	admin := wantCheck(t, checks, "secret admin", checkWarn, "$ADMIN_TOKEN is not set")
	if !strings.Contains(admin.Fix, "export ADMIN_TOKEN=") {
		t.Fatalf("the fix should name the variable: %+v", admin)
	}
	wantCheck(t, checks, "ownership", checkOK, "local target")
	for _, out := range []string{h.out.String(), h.errOut.String()} {
		if strings.Contains(out, "alice-env-file-secret") {
			t.Fatalf("a secret value was printed:\n%s", out)
		}
	}
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("doctor must only read: %v", f.requests)
		}
	}
	h.assertNoSecretPrinted(t)
}

func TestDoctorFindsTheProjectsSpecOrSaysItIsMissing(t *testing.T) {
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\nauth: public\n")
	writeFile(t, h.env.Dir, "docs/api/openapi.yaml", "openapi: 3.0.0\n")
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "spec", checkOK, filepath.Join("docs", "api", "openapi.yaml")+" (found in the project)")
	wantCheck(t, checks, "identities", checkOK, "auth: public")

	// A spec: that is not there is what a run would refuse.
	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\nspec: missing.yaml\nauth: public\n")
	code, checks := doctorChecks(t, h)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	wantCheck(t, checks, "spec", checkFail, "missing.yaml")
}

func TestDoctorRefusesAProjectFileARunWouldRefuse(t *testing.T) {
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\nauth: public\npasses: [nope]\n")
	code, checks := doctorChecks(t, h)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	wantCheck(t, checks, "passes", checkFail, `unknown pass "nope"`)

	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\ntoken: abc\n")
	code, checks = doctorChecks(t, h)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	wantCheck(t, checks, "project", checkFail, "")

	// --no-config checks the machine alone.
	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\ntoken: abc\n")
	if code, checks := doctorChecks(t, h, "--no-config"); code != ExitOK || checks["project"].Name != "" {
		t.Fatalf("exit = %d, checks = %+v", code, checks)
	}
}

func TestDoctorJudgesOwnershipFromTheProjectsScanWithoutCreatingOne(t *testing.T) {
	target := "https://api.example.com"
	f := &fake{capabilities: allPasses(),
		scanList: []map[string]any{{"id": fakeScanID, "target_base_url": target + "/", "status": "completed",
			"progress": 100, "finding_counts": map[string]int{}, "last_run_at": nil}},
		ownership: map[string]any{"host": "api.example.com", "allowed": true, "required": true,
			"exempt": nil, "domain_id": nil, "verified_at": nil, "last_error": nil, "reason": nil}}
	h := doctorHarness(t, f, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: "+target+"\nauth: public\n")
	code, checks := doctorChecks(t, h)
	if code != ExitUsage {
		t.Fatalf("an unproven public target blocks a run: exit = %d", code)
	}
	own := wantCheck(t, checks, "ownership", checkFail, "is public")
	if !strings.Contains(own.Fix, "scanmyapi domains add api.example.com") {
		t.Fatalf("fix = %q", own.Fix)
	}
	if !f.sawRequest("GET " + fakeScanPath + "/ownership") {
		t.Fatalf("requests = %v", f.requests)
	}

	// No scan for the target yet: nothing is created to find out.
	f = &fake{capabilities: allPasses(), scanList: []map[string]any{}}
	h = doctorHarness(t, f, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: "+target+"\nauth: public\n")
	if code, checks := doctorChecks(t, h); code != ExitOK || checks["ownership"].Status != checkSkip {
		t.Fatalf("exit = %d, ownership = %+v", code, checks["ownership"])
	}
	for _, r := range f.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("doctor must only read: %v", f.requests)
		}
	}
}

func TestDoctorFailsWhenTheServerHasLocalRunsOff(t *testing.T) {
	caps := allPasses()
	caps["local_runs"] = map[string]any{"available": false,
		"reason": "local runs are off on this server: set LOCAL_RUNNER_ENABLED=true on the API"}
	h := doctorHarness(t, &fake{capabilities: caps}, nil, map[string]bool{runnerImageDefault: true}, nil)
	if got := h.run("doctor"); got != ExitUsage {
		t.Fatalf("exit = %d\n%s", got, h.out.String())
	}
	if !strings.Contains(h.out.String(), "fix: set LOCAL_RUNNER_ENABLED=true on the API") {
		t.Fatalf("out = %s", h.out.String())
	}

	caps["local_runs"] = map[string]any{"available": true, "reason": nil}
	h = doctorHarness(t, &fake{capabilities: caps}, nil, map[string]bool{runnerImageDefault: true}, nil)
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "local runs", checkOK, "enabled")
}

func TestDoctorPullFetchesWhatIsMissingWithoutAsking(t *testing.T) {
	released := "ghcr.io/example/runner@sha256:" + strings.Repeat("a", 64)
	images := map[string]bool{}
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, images, map[string]bool{"n": true})
	var pulled []string
	h.env.PullImage = func(_ context.Context, image string, _ io.Writer) error {
		pulled = append(pulled, image)
		images[image] = true
		return nil
	}
	// A closed stdin: --pull must not wait on a prompt.
	h.env.Stdin = strings.NewReader("")
	code, checks := doctorChecks(t, h, "--pull", "--image", released, "--zap", "--docker-network", "n")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.out.String())
	}
	if strings.Join(pulled, ",") != released+","+zapImageDefault {
		t.Fatalf("pulled = %v", pulled)
	}
	wantCheck(t, checks, "runner image", checkOK, "(pulled)")

	// The locally built default is never pulled: that name on a registry is
	// whatever someone published under it.
	pulled = nil
	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{}, nil)
	h.env.PullImage = func(_ context.Context, image string, _ io.Writer) error {
		pulled = append(pulled, image)
		return nil
	}
	code, checks = doctorChecks(t, h, "--pull")
	if code != ExitUsage || len(pulled) != 0 {
		t.Fatalf("exit = %d, pulled = %v", code, pulled)
	}
	if c := checks["runner image"]; !strings.Contains(c.Fix, "make runner-image") {
		t.Fatalf("runner image = %+v", c)
	}

	// A failed pull is a blocker that says why.
	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{}, nil)
	h.env.PullImage = func(context.Context, string, io.Writer) error { return errors.New("denied: no access") }
	code, checks = doctorChecks(t, h, "--pull", "--image", released)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	wantCheck(t, checks, "runner image", checkFail, "denied: no access")
}

func TestDoctorJudgesTheTargetTheRunWouldScan(t *testing.T) {
	// No scheme: the run scans http://localhost:9000, a local target.
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: localhost:9000\nauth: public\n")
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "ownership", checkOK, "local target")

	// A target the run would refuse is a blocker here too.
	h = doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: ftp://files.example.com\nauth: public\n")
	code, checks := doctorChecks(t, h)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	wantCheck(t, checks, "target", checkFail, "http")
}

func TestDoctorAcceptsAUniqueRolesSecretVariable(t *testing.T) {
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{runnerImageDefault: true}, nil)
	base := h.env.Getenv
	h.env.Getenv = func(k string) string {
		if k == "SCANMYAPI_SECRET_ADMIN" {
			return "role-keyed-secret"
		}
		return base(k)
	}
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: http://localhost:9000\nidentities:\n"+
		"  - {name: alice, role: admin, secret_env: ALICE_TOKEN}\n"+
		"  - {name: bob, role: user, secret_env: BOB_TOKEN}\n"+
		"  - {name: carol, role: user, secret_env: CAROL_TOKEN}\n")
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "secret alice", checkOK, "$SCANMYAPI_SECRET_ADMIN is set")
	// A role shared by two identities is never a key for either: the run refuses it.
	h.env.Getenv = func(k string) string {
		if k == "SCANMYAPI_SECRET_USER" {
			return "shared"
		}
		return base(k)
	}
	h.out.Reset()
	_, checks = doctorChecks(t, h)
	wantCheck(t, checks, "secret bob", checkWarn, "$BOB_TOKEN is not set")
	if strings.Contains(h.out.String(), "role-keyed-secret") || strings.Contains(h.out.String(), "shared\"") {
		t.Fatalf("a secret value was printed:\n%s", h.out.String())
	}
}

func TestDoctorSaysWhyAPinnedScanIsNotJudged(t *testing.T) {
	f := &fake{capabilities: allPasses(),
		scanList: []map[string]any{{"id": fakeScanID, "target_base_url": "https://old.example.com", "status": "completed",
			"progress": 100, "finding_counts": map[string]int{}, "last_run_at": nil}},
		ownership: map[string]any{"host": "old.example.com", "allowed": true, "required": false,
			"exempt": "allowlist", "domain_id": nil, "verified_at": nil, "last_error": nil, "reason": nil}}
	h := doctorHarness(t, f, nil, map[string]bool{runnerImageDefault: true}, nil)
	writeFile(t, h.env.Dir, "scanmyapi.yml", "target: https://new.example.com\nscan: "+fakeScanID[:8]+"\nauth: public\n")
	_, checks := doctorChecks(t, h)
	wantCheck(t, checks, "ownership", checkSkip, "move the pinned scan")
	if f.sawRequest("GET " + fakeScanPath + "/ownership") {
		t.Fatal("the old target's answer must not stand for the new one")
	}
}

func TestDoctorPullThatLeavesNoImageDoesNotLoop(t *testing.T) {
	released := "ghcr.io/example/runner@sha256:" + strings.Repeat("e", 64)
	h := doctorHarness(t, &fake{capabilities: allPasses()}, nil, map[string]bool{}, nil)
	h.env.PullImage = func(context.Context, string, io.Writer) error { return nil }
	code, checks := doctorChecks(t, h, "--pull", "--image", released)
	if code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
	c := wantCheck(t, checks, "runner image", checkFail, "still does not list it")
	if strings.Contains(c.Fix, "doctor --pull") {
		t.Fatalf("the fix must not be the command just run: %+v", c)
	}
}

// Each unavailable pass gets its own line with the server's reason, so the
// reader does not need `status` to learn why.
func TestDoctorSaysWhyEachPassIsUnavailable(t *testing.T) {
	caps := allPasses()
	caps["passes"] = map[string]any{
		"zap":  map[string]any{"available": false, "reason": "ZAP_API_URL is not set"},
		"kali": map[string]any{"available": false, "reason": nil},
		"fuzz": map[string]any{"available": true, "reason": nil},
	}
	h := doctorHarness(t, &fake{capabilities: caps}, nil, map[string]bool{runnerImageDefault: true}, nil)
	_, checks := doctorChecks(t, h, "--no-config")
	wantCheck(t, checks, "capabilities", checkWarn, "2 pass(es) unavailable here: --kali, --zap")
	wantCheck(t, checks, "pass --zap", checkWarn, "unavailable — ZAP_API_URL is not set")
	wantCheck(t, checks, "pass --kali", checkWarn, "unavailable — no reason given")
	if c := checks["capabilities"]; strings.Contains(c.Fix, "status") {
		t.Fatalf("doctor should not send the reader to status: %+v", c)
	}
	if _, ok := checks["pass --fuzz"]; ok {
		t.Fatal("an available pass gets no line of its own")
	}
}

func TestDoctorSaysTheAdjunctNetworkIsCreatedPerRun(t *testing.T) {
	caps := allPasses()
	h := doctorHarness(t, &fake{capabilities: caps}, nil,
		map[string]bool{runnerImageDefault: true, zapImageDefault: true}, nil)
	created := false
	h.env.CreateNetwork = func(context.Context, string) error { created = true; return nil }
	code, checks := doctorChecks(t, h, "--zap")
	if code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.out.String())
	}
	if c := checks["adjunct network"]; c.Status != checkOK || !strings.Contains(c.Detail, "created per run") {
		t.Fatalf("adjunct network = %+v", c)
	}
	if created {
		t.Fatal("doctor creates nothing")
	}
}

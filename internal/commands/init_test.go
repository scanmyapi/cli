package commands

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanmyapi/cli/internal/project"
)

func loadInit(t *testing.T, h *harness) *project.Loaded {
	t.Helper()
	loaded, err := project.Load(filepath.Join(h.env.Dir, project.FileName))
	if err != nil {
		t.Fatalf("the written file must load: %v", err)
	}
	return loaded
}

func TestInitSingleKeyFollowsTheSpecsScheme(t *testing.T) {
	s := &stateful{hints: map[string]any{
		"suggested": "single", "reason": "one key", "operations": 1, "protected_operations": 1,
		"schemes": []any{map[string]any{
			"name": "key", "kind": "apiKey", "auth_type": "query", "header_name": "api_key",
			"grant_type": "static", "scopes": []any{},
		}},
		"roles": []any{},
	}}
	h, _, hits := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	f := loadInit(t, h).File
	if f.TokenEnv != "SCANMYAPI_TOKEN" || f.TokenAuth != "query" || f.TokenHeader != "api_key" {
		t.Fatalf("want a query-key shorthand, got %+v", f)
	}
	if f.Spec != "openapi.json" {
		t.Errorf("the spec found on disk should be recorded, got %q", f.Spec)
	}
	if *hits != 0 {
		t.Errorf("init must never contact the target (%d hits)", *hits)
	}
	if got := s.last("POST /specs/auth-hints")["spec"]; got != testSpec {
		t.Errorf("the local spec should be sent for hints, got %v", got)
	}
	if !strings.Contains(h.errOut.String(), "export SCANMYAPI_TOKEN=") {
		t.Errorf("init should say which variable to export:\n%s", h.errOut.String())
	}
}

func TestInitRolesWithAnOAuthGrant(t *testing.T) {
	s := &stateful{hints: map[string]any{
		"suggested": "roles", "reason": "admin scopes", "operations": 2, "protected_operations": 2,
		"schemes": []any{map[string]any{
			"name": "oauth", "kind": "oauth2", "auth_type": "bearer", "grant_type": "client_credentials",
			"token_url": "https://auth.example/token", "scopes": []any{"read", "admin"},
		}},
		"roles": []any{
			map[string]any{"name": "user", "privilege": 1},
			map[string]any{"name": "admin", "privilege": 3},
		},
	}}
	h, _, _ := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	ids := loadInit(t, h).File.Identities
	if len(ids) != 2 || ids[0].Name != "user" || *ids[0].Rank != 1 || *ids[1].Rank != 3 {
		t.Fatalf("want user(1) and admin(3), got %+v", ids)
	}
	g := ids[1].Grant
	if g == nil || g.Type != "client_credentials" || g.TokenURL != "https://auth.example/token" ||
		g.ClientID != grantPlaceholder {
		t.Fatalf("want a client_credentials grant with a placeholder client_id, got %+v", g)
	}
	if ids[1].SecretEnv != "SCANMYAPI_ADMIN_TOKEN" {
		t.Errorf("secret_env = %q", ids[1].SecretEnv)
	}
	if !strings.Contains(h.errOut.String(), grantPlaceholder) {
		t.Errorf("init should say what to fill in:\n%s", h.errOut.String())
	}
}

func TestInitWithoutHintsWritesAUserAndAnAdmin(t *testing.T) {
	s := &stateful{} // no hints route: an older server
	h, _, _ := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	ids := loadInit(t, h).File.Identities
	if len(ids) != 2 || ids[0].Role != "user" || ids[1].Role != "admin" {
		t.Fatalf("got %+v", ids)
	}
	if !strings.Contains(h.errOut.String(), "auth hints unavailable") {
		t.Errorf("a failed hint lookup should be explained:\n%s", h.errOut.String())
	}
}

func TestInitAsksWhatKindOfAPIOnATerminal(t *testing.T) {
	s := &stateful{}
	h, _, _ := targetHarness(t, s, "public\n", true, nil)
	if code := h.run("init"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h).File; f.Auth != "public" || len(f.Identities) != 0 {
		t.Fatalf("want auth: public, got %+v", f)
	}
}

func TestInitRefusesToOverwrite(t *testing.T) {
	s := &stateful{}
	h, _, _ := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, project.FileName, "level: quick\n")
	if code := h.run("init", "--yes"); code != ExitUsage {
		t.Fatalf("exit = %d, want %d", code, ExitUsage)
	}
	data, _ := os.ReadFile(filepath.Join(h.env.Dir, project.FileName))
	if string(data) != "level: quick\n" {
		t.Errorf("the existing file must be left alone, got %q", data)
	}
	if code := h.run("init", "--yes", "--force"); code != ExitOK {
		t.Fatalf("--force should overwrite: exit = %d\n%s", code, h.errOut.String())
	}
}

func TestTargetFormPublicAPIIsNotWarnedAboutIdentities(t *testing.T) {
	s := &stateful{}
	h, target, _ := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, project.FileName, "auth: public\n")
	if code := h.run(target, "--authorized"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if strings.Contains(h.errOut.String(), "no identities") {
		t.Errorf("auth: public is deliberate; no warning expected:\n%s", h.errOut.String())
	}
}

func TestTargetFormTokenEnvShorthandAddsOneIdentity(t *testing.T) {
	s := &stateful{}
	h, target, _ := targetHarness(t, s, "", false, map[string]string{"MY_KEY": "k-123"})
	writeFile(t, h.env.Dir, project.FileName,
		"token_env: MY_KEY\ntoken_auth: api_key\ntoken_header: X-Api-Token\n")
	if code := h.run(target, "--authorized"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	// The shape goes to the server; the secret stays on this machine.
	body := s.last("POST /scans/new1/credentials")
	if body["name"] != "default" || body["auth_type"] != "api_key" ||
		body["header_name"] != "X-Api-Token" || body["local_only"] != true || body["secret"] != nil {
		t.Fatalf("want the expanded identity, local-only, got %v", body)
	}
}

func TestCredAddUpdateReplacesAnExistingIdentity(t *testing.T) {
	s := &stateful{scans: []map[string]any{{
		"id": fakeScanID, "target_base_url": "http://t", "status": "draft", "operations": []any{},
		"managed_config": map[string]any{},
		"credential_profiles": []any{map[string]any{
			"id": "c-alice", "name": "alice", "role": "user", "auth_type": "bearer",
		}},
	}}}
	h, _, _ := targetHarness(t, s, "new-secret\n", false, nil)
	args := []string{"cred", "add", fakeScanID, "--name", "alice", "--role", "viewer",
		"--auth-type", "cookie", "--header-name", "sid", "--privilege", "0", "--secret-stdin"}
	if code := h.run(append(args, "--update")...); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	body := s.last("PATCH /scans/" + fakeScanID + "/credentials/c-alice")
	if body["role"] != "viewer" || body["auth_type"] != "cookie" || body["header_name"] != "sid" ||
		body["privilege"] != float64(0) {
		t.Fatalf("want the new shape patched, got %v", body)
	}
	if body["secret"] != "new-secret" {
		t.Errorf("the new secret should replace the stored one: %v", body)
	}
}

func TestInitTenantsWritesBothBoundariesAndExplainsThem(t *testing.T) {
	s := &stateful{pairs: map[string]any{
		"tenants_declared": true,
		"object_level":     map[string]any{"owner": "a-admin", "attacker": "b-user"},
		"function_level":   map[string]any{"privileged": "a-admin", "lower": "a-user"},
		"left_out":         []any{},
	}}
	h, _, _ := targetHarness(t, s, "", false, nil)
	if code := h.run("init", "--yes", "--tenants"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	ids := loadInit(t, h).File.Identities
	got := []string{}
	for _, id := range ids {
		got = append(got, id.Name+"/"+id.Role+"/"+id.Tenant)
	}
	if strings.Join(got, " ") != "a-admin/admin/a a-user/user/a b-user/user/b" {
		t.Fatalf("identities = %v", got)
	}
	// The server was asked with shapes only, and its answer is shown.
	sent := s.last("POST /specs/identity-pairs")
	if raw, _ := json.Marshal(sent); strings.Contains(string(raw), "secret") {
		t.Fatalf("shapes only: %s", raw)
	}
	out := h.errOut.String()
	if !strings.Contains(out, "object-level (BOLA), across tenants: a-admin's objects read as b-user") ||
		!strings.Contains(out, "function-level (BFLA): a-admin's functions called as a-user") {
		t.Fatalf("pairs not explained:\n%s", out)
	}
}

func TestInitAsksAboutTenantsOnATerminal(t *testing.T) {
	s := &stateful{}
	// roles, multi-tenant yes, then no extra identities.
	h, _, _ := targetHarness(t, s, "roles\ny\n\n", true, nil)
	if code := h.run("init"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if ids := loadInit(t, h).File.Identities; len(ids) != 3 || ids[2].Tenant != "b" {
		t.Fatalf("got %+v", ids)
	}
}

func TestInitTenantsNeedsRoles(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "public\n", true, nil)
	if code := h.run("init", "--tenants"); code != ExitUsage {
		t.Fatalf("exit = %d", code)
	}
}

func TestInitKeepsTheShortcutsWithoutTenants(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d", code)
	}
	for _, id := range loadInit(t, h).File.Identities {
		if id.Tenant != "" {
			t.Fatalf("no tenant unless asked: %+v", id)
		}
	}
}

func TestInitFindsASpecBelowTheWorkingDirectory(t *testing.T) {
	s := &stateful{}
	h, _, hits := targetHarness(t, s, "", false, nil)
	writeFile(t, h.env.Dir, "docs/api/openapi.yaml", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h).File; f.Spec != "docs/api/openapi.yaml" {
		t.Fatalf("spec = %q, want the relative path", f.Spec)
	}
	if got := s.last("POST /specs/auth-hints")["spec"]; got != testSpec {
		t.Errorf("the nested spec should be sent for hints, got %v", got)
	}
	if *hits != 0 {
		t.Errorf("init must never contact the target (%d hits)", *hits)
	}
}

func TestInitWithSeveralSpecsTakesTheFirstAndNamesIt(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	writeFile(t, h.env.Dir, "b/openapi.json", testSpec)
	writeFile(t, h.env.Dir, "a/swagger.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h).File; f.Spec != "a/swagger.json" {
		t.Fatalf("spec = %q", f.Spec)
	}
	if !strings.Contains(h.errOut.String(), "found 2 specs; using a/swagger.json") {
		t.Errorf("the choice should be named:\n%s", h.errOut.String())
	}
}

func TestInitAsksWhichSpecOnATerminal(t *testing.T) {
	// second spec, public, no env file.
	h, _, _ := targetHarness(t, &stateful{}, "2\npublic\n", true, nil)
	writeFile(t, h.env.Dir, "a/openapi.json", testSpec)
	writeFile(t, h.env.Dir, "b/openapi.json", testSpec)
	if code := h.run("init"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h).File; f.Spec != "b/openapi.json" {
		t.Fatalf("spec = %q", f.Spec)
	}
}

func TestInitSpecFlagStillWins(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	writeFile(t, h.env.Dir, "other/api.json", testSpec)
	if code := h.run("init", "--yes", "--spec", "other/api.json"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h).File; f.Spec != "other/api.json" {
		t.Fatalf("spec = %q", f.Spec)
	}
}

func TestInitWithoutALoginSaysTheSchemesWereNotRead(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false,
		map[string]string{"SCANMYAPI_SERVER": "", "SCANMYAPI_API_KEY": ""})
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	out := h.errOut.String()
	if !strings.Contains(out, "not logged in") || !strings.Contains(out, "scanmyapi init --force") {
		t.Fatalf("want the login hint:\n%s", out)
	}
}

func TestInitLoggedInWithoutAKeySaysSo(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, map[string]string{"SCANMYAPI_API_KEY": ""})
	writeFile(t, h.env.Dir, "openapi.json", testSpec)
	if code := h.run("init", "--yes"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	out := h.errOut.String()
	if !strings.Contains(out, "logged in without an API key") || strings.Contains(out, "not logged in") {
		t.Fatalf("want the missing-key hint:\n%s", out)
	}
}

func TestInitListsAtMostTwentySpecs(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "\npublic\n", true, nil)
	for i := 0; i < 25; i++ {
		writeFile(t, h.env.Dir, fmt.Sprintf("svc%02d/openapi.json", i), testSpec)
	}
	if code := h.run("init"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	out := h.errOut.String()
	if !strings.Contains(out, "Found 25 specs; the first 20") || strings.Contains(out, "21) ") {
		t.Fatalf("want a capped list:\n%s", out)
	}
	if f := loadInit(t, h).File; f.Spec != "svc00/openapi.json" {
		t.Fatalf("spec = %q", f.Spec)
	}
}

func TestInitEnvFileGitignoreFailureIsAWarning(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	h.env.GitIgnores = func(string, string) (bool, bool) { return true, false }
	// A directory where .gitignore should be cannot be appended to.
	if err := os.Mkdir(filepath.Join(h.env.Dir, ".gitignore"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := h.run("init", "--yes", "--env-file"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if !strings.Contains(h.errOut.String(), "add .env.scanmyapi to .gitignore yourself") {
		t.Fatalf("want a warning:\n%s", h.errOut.String())
	}
}

func TestInitEnvFileWritesNamesOnly(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	var asked []string
	h.env.GitIgnores = func(dir, name string) (bool, bool) {
		asked = append(asked, name)
		return true, false
	}
	writeFile(t, h.env.Dir, ".gitignore", "node_modules")
	if code := h.run("init", "--yes", "--env-file"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	loaded := loadInit(t, h)
	if len(loaded.EnvFile) != 1 || loaded.EnvFile[0] != initEnvFile {
		t.Fatalf("env_file = %v", loaded.EnvFile)
	}
	path := filepath.Join(h.env.Dir, initEnvFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %#o, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "SCANMYAPI_USER_TOKEN=\n") ||
		!strings.Contains(string(data), "SCANMYAPI_ADMIN_TOKEN=\n") {
		t.Fatalf("want one empty line per variable, got %q", data)
	}
	// Empty values read as unset, and are not claimed as supplied.
	values, _, err := loaded.EnvFileValues()
	if err != nil {
		t.Fatalf("the skeleton must load: %v", err)
	}
	for k, v := range values {
		if v != "" {
			t.Errorf("%s has a value %q", k, v)
		}
	}
	gi, _ := os.ReadFile(filepath.Join(h.env.Dir, ".gitignore"))
	if string(gi) != "node_modules\n/"+initEnvFile+"\n" {
		t.Errorf(".gitignore = %q", gi)
	}
	if len(asked) != 1 || asked[0] != initEnvFile {
		t.Errorf("git was asked about %v", asked)
	}
	out := h.errOut.String()
	if strings.Contains(out, "export ") || !strings.Contains(out, "fill in "+initEnvFile) {
		t.Errorf("want 'fill in', not export lines:\n%s", out)
	}
}

func TestInitEnvFileNeverOverwritesOrReignores(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	h.env.GitIgnores = func(string, string) (bool, bool) { return true, true }
	p := writeFile(t, h.env.Dir, initEnvFile, "SCANMYAPI_USER_TOKEN=kept\n")
	if code := h.run("init", "--yes", "--env-file"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if data, _ := os.ReadFile(p); string(data) != "SCANMYAPI_USER_TOKEN=kept\n" {
		t.Fatalf("an existing env file must be left alone, got %q", data)
	}
	if _, err := os.Stat(filepath.Join(h.env.Dir, ".gitignore")); err == nil {
		t.Errorf("an already-ignored file needs no .gitignore entry")
	}
}

func TestInitEnvFileIsSkippedForAPublicAPI(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "public\n", true, nil)
	if code := h.run("init", "--env-file"); code != ExitOK {
		t.Fatalf("exit = %d\n%s", code, h.errOut.String())
	}
	if f := loadInit(t, h); len(f.EnvFile) != 0 {
		t.Fatalf("no secrets, no env file: %v", f.EnvFile)
	}
	if _, err := os.Stat(filepath.Join(h.env.Dir, initEnvFile)); err == nil {
		t.Fatalf("no file expected")
	}
}

func TestProjectEnvDoesNotClaimEmptyValues(t *testing.T) {
	h, _, _ := targetHarness(t, &stateful{}, "", false, nil)
	writeFile(t, h.env.Dir, project.FileName,
		"env_file: .env.local\nidentities:\n  - {name: a, role: user, secret_env: A_TOKEN}\n"+
			"  - {name: b, role: admin, secret_env: B_TOKEN}\n")
	p := writeFile(t, h.env.Dir, ".env.local", "A_TOKEN=\nB_TOKEN=b\n")
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded := loadInit(t, h)
	if err := useProjectEnv(&h.env, loaded); err != nil {
		t.Fatal(err)
	}
	out := h.errOut.String()
	if !strings.Contains(out, "from env_file: B_TOKEN\n") {
		t.Fatalf("only the filled name is claimed:\n%s", out)
	}
}

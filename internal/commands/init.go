package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"scanmyapi/cli/internal/api"
	"scanmyapi/cli/internal/config"
	"scanmyapi/cli/internal/project"
)

// initEnvFile is the git-ignored file `init --env-file` writes: one empty
// NAME= line per secret the project file reads, for the person to fill in.
const initEnvFile = ".env.scanmyapi"

// initFile is the document `init` writes. Its keys are a deliberate subset of
// project.File: omitempty keeps the generated file short.
type initFile struct {
	Target      string         `yaml:"target,omitempty"`
	Spec        string         `yaml:"spec,omitempty"`
	Auth        string         `yaml:"auth,omitempty"`
	TokenEnv    string         `yaml:"token_env,omitempty"`
	TokenAuth   string         `yaml:"token_auth,omitempty"`
	TokenHeader string         `yaml:"token_header,omitempty"`
	Identities  []initIdentity `yaml:"identities,omitempty"`
	EnvFile     string         `yaml:"env_file,omitempty"`
}

type initIdentity struct {
	Name      string     `yaml:"name"`
	Role      string     `yaml:"role"`
	Rank      *int       `yaml:"rank,omitempty"`
	Auth      string     `yaml:"auth,omitempty"`
	Header    string     `yaml:"header,omitempty"`
	Tenant    string     `yaml:"tenant,omitempty"`
	SecretEnv string     `yaml:"secret_env"`
	Grant     *initGrant `yaml:"grant,omitempty"`
}

type initGrant struct {
	Type     string `yaml:"type"`
	TokenURL string `yaml:"token_url"`
	ClientID string `yaml:"client_id,omitempty"`
	Username string `yaml:"username,omitempty"`
	Scope    string `yaml:"scope,omitempty"`
}

// grantPlaceholder marks a non-secret grant value init cannot know. It is
// written so the file loads, and named so the user sees what to fill in.
const grantPlaceholder = "CHANGE-ME"

// cmdInit writes a scanmyapi.yml that fits the API. It finds a spec on this
// machine (never by calling the target), asks the server what the spec says
// about authentication, and turns that into one of the three shorthands. It
// only ever writes environment variable names, never a secret.
func cmdInit(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("init")
	specFlag := fs.String("spec", "", "OpenAPI/Swagger file to read auth hints from")
	force := fs.Bool("force", false, "overwrite an existing scanmyapi.yml")
	yes := fs.Bool("yes", false, "take the suggested answers without prompting")
	tenants := fs.Bool("tenants", false, "the API is multi-tenant: write identities in two tenants, so both BOLA and BFLA can be tested")
	envFile := fs.Bool("env-file", false, "also write "+initEnvFile+" with an empty line per secret variable, and point env_file: at it")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("init", fs, err)
	}
	if len(pos) > 1 {
		return e.usage("init takes at most one target URL")
	}
	wd, err := e.workdir()
	if err != nil {
		return e.usage("%v", err)
	}
	if !*force {
		for _, name := range project.FileNames {
			if _, err := os.Stat(filepath.Join(wd, name)); err == nil {
				return e.usage("%s already exists; pass --force to overwrite it", name)
			}
		}
	}

	target := ""
	if len(pos) == 1 {
		if target, err = project.NormalizeTarget(pos[0]); err != nil {
			return e.usage("%v", err)
		}
	}

	interactive := e.IsTTY() && !*yes

	// A spec is read here, so init never sends a request to the target.
	specPath := *specFlag
	if specPath == "" {
		if specPath, err = chooseInitSpec(e, wd, interactive); err != nil {
			return e.usage("%v", err)
		}
	}
	var specText string
	if specPath != "" {
		data, err := os.ReadFile(resolveIn(wd, specPath))
		if err != nil {
			return e.usage("cannot read spec %s: %v", specPath, err)
		}
		specText = string(data)
	}

	// What the server makes of the spec, when both a spec and a login exist.
	var hints api.AuthHints
	if specText != "" {
		if h, ok := fetchAuthHints(ctx, e, specText); ok {
			hints = h
		}
	}
	kind := "roles"
	if hints.Suggested != "" {
		kind = hints.Suggested
	}
	if kind != "public" && kind != "single" && kind != "roles" {
		kind = "roles"
	}
	if interactive {
		e.errorf("What kind of API is this? [public/single/roles] (default: %s): ", kind)
		line, _ := e.readLine()
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
		case "public", "single", "roles":
			kind = strings.ToLower(strings.TrimSpace(line))
		default:
			return e.usage("%q is not one of public, single or roles", strings.TrimSpace(line))
		}
	}

	multi := *tenants
	if interactive && kind == "roles" && !multi {
		e.errorf("Do accounts belong to separate tenants (organisations, workspaces) whose data " +
			"must not mix? [y/N]: ")
		line, _ := e.readLine()
		multi = strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "y")
	}
	if multi && kind != "roles" {
		return e.usage("--tenants describes several identities: it needs the roles kind, not %s", kind)
	}
	cfg := draftInitFile(e, kind, target, specPath, hints, interactive, multi)
	envs := identityEnvNames(cfg)
	withEnvFile := *envFile
	if !withEnvFile && interactive && len(envs) > 0 {
		e.errorf("Write %s for the secrets, so a run needs no exports? [y/N]: ", initEnvFile)
		line, _ := e.readLine()
		withEnvFile = strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "y")
	}
	if withEnvFile && len(envs) > 0 {
		// Set here, not in draftInitFile, so the MCP server's draft is unchanged.
		cfg.EnvFile = initEnvFile
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return e.usage("cannot render %s: %v", project.FileName, err)
	}
	content := append([]byte(initHeader), data...)

	// Prove the document loads before it can be committed.
	tmp, err := os.CreateTemp(wd, ".scanmyapi-init-*.yml")
	if err != nil {
		return e.usage("cannot write %s: %v", project.FileName, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return e.usage("cannot write %s: %v", project.FileName, err)
	}
	if err := tmp.Close(); err != nil {
		return e.usage("cannot write %s: %v", project.FileName, err)
	}
	if _, err := project.Load(tmpName); err != nil {
		return e.usage("the generated %s would not load: %v", project.FileName, err)
	}
	if err := os.WriteFile(filepath.Join(wd, project.FileName), content, 0o644); err != nil {
		return e.usage("cannot write %s: %v", project.FileName, err)
	}
	e.printf("wrote %s\n", project.FileName)
	if strings.Contains(string(data), grantPlaceholder) {
		e.errorf("edit %s: replace %s with the grant's client_id / username\n",
			project.FileName, grantPlaceholder)
	}

	explainPairs(ctx, e, cfg.Identities)

	switch {
	case len(envs) == 0:
		e.errorf("this API takes no credentials: nothing to set\n")
	case cfg.EnvFile != "":
		if err := writeInitEnvFile(e, wd, envs); err != nil {
			return e.usage("%v", err)
		}
		e.errorf("fill in %s (%s) before running scanmyapi\n", cfg.EnvFile, strings.Join(envs, ", "))
	default:
		e.errorf("set these environment variables before running scanmyapi\n" +
			"(or run `scanmyapi init --force --env-file` to keep them in a git-ignored file):\n")
		for _, name := range envs {
			e.errorf("  export %s=...\n", name)
		}
	}
	if cfg.Target == "" {
		e.errorf("set target: in %s to your API's base URL before scanning\n", project.FileName)
	}
	e.errorf("\nnext steps (from this directory):\n" +
		"  scanmyapi doctor     # check server login, Docker and runner image\n" +
		"  scanmyapi            # confirm authorization and start the scan\n" +
		"  scanmyapi findings   # review results\n" +
		"  scanmyapi coverage   # check which endpoints were exercised\n")
	return ExitOK
}

// draftInitFile is the file init writes for one kind of API (public, single
// or roles), shared with the MCP server's suggest_config so an agent's draft
// and init's file never differ.
func draftInitFile(e *Env, kind, target, specPath string, hints api.AuthHints, interactive, tenants bool) initFile {
	cfg := initFile{Target: target, Spec: specPath}
	switch kind {
	case "public":
		cfg.Auth = "public"
	case "single":
		cfg.TokenEnv = "SCANMYAPI_TOKEN"
		cfg.TokenAuth, cfg.TokenHeader = singleTokenShape(hints)
	case "roles":
		cfg.Identities = roleIdentities(e, hints, interactive, tenants)
	}
	return cfg
}

// explainPairs says which authorization boundaries the written identities can
// test, from the server's own pairing rules. Advisory: with no server or an
// older one, it says nothing.
func explainPairs(ctx context.Context, e *Env, ids []initIdentity) {
	if len(ids) == 0 {
		return
	}
	shapes := make([]api.IdentityShape, 0, len(ids))
	for _, id := range ids {
		s := api.IdentityShape{Name: id.Name, Role: id.Role, Privilege: id.Rank}
		if id.Tenant != "" {
			t := id.Tenant
			s.Tenant = &t
		}
		shapes = append(shapes, s)
	}
	path, err := e.configPath()
	if err != nil {
		return
	}
	if cfg, err := config.Load(path, e.Getenv); err != nil || cfg.Server == "" || cfg.APIKey == "" {
		return
	}
	c, err := e.client()
	if err != nil {
		return
	}
	pairs, err := c.IdentityPairs(ctx, shapes)
	if err != nil {
		return
	}
	printPairs(e.errorf, pairs)
}

// printPairs writes what each boundary is tested with, or what to add.
func printPairs(write func(string, ...any), p api.IdentityPairs) {
	write("authorization checks these identities support:\n")
	if p.ObjectLevel != nil {
		scope := "between identities"
		if p.TenantsDeclared {
			scope = "across tenants"
		}
		write("  ✓ object-level (BOLA), %s: %s's objects read as %s\n", scope,
			printable(p.ObjectLevel.Owner), printable(p.ObjectLevel.Attacker))
	} else if p.ObjectLevelGap != nil {
		write("  ✗ object-level (BOLA): %s\n", printable(*p.ObjectLevelGap))
	}
	if p.FunctionLevel != nil {
		write("  ✓ function-level (BFLA): %s's functions called as %s\n",
			printable(p.FunctionLevel.Privileged), printable(p.FunctionLevel.Lower))
	} else if p.FunctionLevelGap != nil {
		write("  ✗ function-level (BFLA): %s\n", printable(*p.FunctionLevelGap))
	}
	if len(p.LeftOut) > 0 {
		write("  ! no tenant, so left out of the pairing: %s\n", printableList(p.LeftOut))
	}
}

// initHeader is the comment at the top of a generated project file.
const initHeader = "# scanmyapi.yml — written by `scanmyapi init`.\n" +
	"# Commit this file: it names environment variables, never secrets.\n"

// chooseInitSpec finds a spec under wd the way a run does (project.FindSpecs)
// and returns it relative to wd. Several: a terminal picks from a list, else the
// first is taken and named. None: "".
func chooseInitSpec(e *Env, wd string, interactive bool) (string, error) {
	hits, err := project.FindSpecs(wd)
	if err != nil {
		return "", fmt.Errorf("cannot look for a spec: %w", err)
	}
	rel := make([]string, 0, len(hits))
	for _, h := range hits {
		r, err := filepath.Rel(wd, h)
		if err != nil {
			r = h
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	switch {
	case len(rel) == 0:
		return "", nil
	case len(rel) == 1:
		e.errorf("using spec %s\n", rel[0])
		return rel[0], nil
	case !interactive:
		e.errorf("found %d specs; using %s (pass --spec to choose another)\n", len(rel), rel[0])
		return rel[0], nil
	}
	// As the MCP find_spec tool does: a monorepo's list stays readable, and
	// --spec reaches the rest.
	const maxChoices = 20
	if len(rel) > maxChoices {
		e.errorf("Found %d specs; the first %d (pass --spec for another):\n", len(rel), maxChoices)
		rel = rel[:maxChoices]
	} else {
		e.errorf("Found several specs:\n")
	}
	for i, r := range rel {
		e.errorf("  %d) %s\n", i+1, r)
	}
	e.errorf("Which one? [1-%d] (default: 1): ", len(rel))
	line, _ := e.readLine()
	line = strings.TrimSpace(line)
	if line == "" {
		return rel[0], nil
	}
	n, err := strconv.Atoi(line)
	if err != nil || n < 1 || n > len(rel) {
		return "", fmt.Errorf("%q is not a number from 1 to %d", line, len(rel))
	}
	return rel[n-1], nil
}

// writeInitEnvFile writes one empty NAME= line per secret variable, mode 0600,
// and never over an existing file. An empty value reads as unset, so a run
// still prompts or warns until the person fills it in. In a git repository it
// makes sure the file is ignored.
func writeInitEnvFile(e *Env, wd string, names []string) error {
	path := filepath.Join(wd, initEnvFile)
	var b strings.Builder
	b.WriteString("# Secrets for scanmyapi.yml — written by `scanmyapi init`. Never commit this file.\n")
	for _, name := range names {
		b.WriteString(name + "=\n")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, os.ErrExist):
		e.errorf("%s already exists; left as it is\n", initEnvFile)
	case err != nil:
		return fmt.Errorf("cannot write %s: %w", initEnvFile, err)
	default:
		_, werr := f.WriteString(b.String())
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return fmt.Errorf("cannot write %s: %w", initEnvFile, werr)
		}
		e.printf("wrote %s\n", initEnvFile)
	}
	inRepo, ignored := e.gitIgnores(wd, initEnvFile)
	if !inRepo || ignored {
		return nil
	}
	if err := ignoreInGit(wd, initEnvFile); err != nil {
		// The secrets file itself is written; say what is left to do.
		e.errorf("warning: %v; add %s to .gitignore yourself\n", err, initEnvFile)
		return nil
	}
	e.errorf("added %s to .gitignore\n", initEnvFile)
	return nil
}

// ignoreInGit appends /name to dir's .gitignore.
func ignoreInGit(dir, name string) error {
	gi := filepath.Join(dir, ".gitignore")
	existing, err := os.ReadFile(gi)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot read .gitignore: %w", err)
	}
	line := "/" + name + "\n"
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		line = "\n" + line
	}
	g, err := os.OpenFile(gi, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("cannot update .gitignore: %w", err)
	}
	_, werr := g.WriteString(line)
	if cerr := g.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("cannot update .gitignore: %w", werr)
	}
	return nil
}

// resolveIn makes p absolute against dir when it is relative.
func resolveIn(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// fetchAuthHints asks the server what the spec says about authentication. It
// is advisory: an unconfigured login or any server error means init continues
// with the defaults, after one line saying why.
func fetchAuthHints(ctx context.Context, e *Env, specText string) (api.AuthHints, bool) {
	hints, why, ok := lookupAuthHints(ctx, e, specText)
	if !ok {
		switch why {
		case errNotLoggedIn, errNoAPIKey:
			// Otherwise the spec's securitySchemes would go unread without a word.
			need := "not logged in"
			if why == errNoAPIKey {
				need = "logged in without an API key"
			}
			e.errorf("%s, so the spec's auth schemes were not read and the defaults are suggested; "+
				"run `scanmyapi login` with a key, then `scanmyapi init --force` to use them\n", need)
		default:
			e.errorf("auth hints unavailable: %s\n", why)
		}
		return api.AuthHints{}, false
	}
	if hints.Reason != "" {
		e.errorf("auth hints: %s\n", hints.Reason)
	}
	return hints, true
}

// lookupAuthHints' reasons when it does not ask: no server saved, or a server
// saved without a key (a dev server with auth off answers hints only to a key).
const (
	errNotLoggedIn = "not logged in — run `scanmyapi login`"
	errNoAPIKey    = "logged in without an API key; auth hints need one — run `scanmyapi login` with a key"
)

// lookupAuthHints is fetchAuthHints without the printing: on failure it says
// why, so a caller with no terminal (the MCP server) can report it.
func lookupAuthHints(ctx context.Context, e *Env, specText string) (api.AuthHints, string, bool) {
	path, err := e.configPath()
	if err != nil {
		return api.AuthHints{}, errNotLoggedIn, false
	}
	cfg, err := config.Load(path, e.Getenv)
	if err != nil || cfg.Server == "" {
		return api.AuthHints{}, errNotLoggedIn, false
	}
	if cfg.APIKey == "" {
		return api.AuthHints{}, errNoAPIKey, false
	}
	c, err := e.client()
	if err != nil {
		return api.AuthHints{}, err.Error(), false
	}
	hints, err := c.AuthHints(ctx, specText)
	if err != nil {
		return api.AuthHints{}, err.Error(), false
	}
	return hints, "", true
}

// singleTokenShape picks token_auth / token_header from the first scheme. A
// bearer token is the default, so it is not written.
func singleTokenShape(hints api.AuthHints) (string, string) {
	if len(hints.Schemes) == 0 {
		return "", ""
	}
	s := hints.Schemes[0]
	if s.AuthType == "" || s.AuthType == "bearer" {
		return "", ""
	}
	if s.AuthType == "query" || s.AuthType == "cookie" ||
		s.AuthType == "header" || s.AuthType == "api_key" {
		if s.HeaderName == nil || *s.HeaderName == "" {
			return "", ""
		}
		return s.AuthType, *s.HeaderName
	}
	return s.AuthType, ""
}

// roleIdentities builds the roles branch: one identity per hinted role, or the
// classic user/admin pair. Interactive runs then let the user add more.
func roleIdentities(e *Env, hints api.AuthHints, interactive, tenants bool) []initIdentity {
	grant := grantFromHints(hints)
	// Every identity is sent the way the spec says, unless a grant mints it a
	// bearer token instead.
	auth, header := "", ""
	if grant == nil {
		auth, header = singleTokenShape(hints)
	}
	identity := func(name, role string, rank int, tenant string) initIdentity {
		id := initIdentity{
			Name: name, Role: role, Rank: &rank, Auth: auth, Header: header, Tenant: tenant,
			SecretEnv: secretEnvFor(name),
		}
		if grant != nil {
			g := *grant // each identity edits its own client_id / username
			id.Grant = &g
		}
		return id
	}
	var out []initIdentity
	switch {
	case tenants:
		// Both boundaries: an admin and a user in tenant a (function level,
		// BFLA) and a user of the same role in tenant b (object level, BOLA).
		// The spec's most and least privileged roles, else admin and user.
		top, low := api.AuthHintRole{Name: "admin", Privilege: 3}, api.AuthHintRole{Name: "user", Privilege: 1}
		if len(hints.Roles) >= 2 {
			hi, lo := hints.Roles[0], hints.Roles[0]
			for _, r := range hints.Roles[1:] {
				if r.Privilege > hi.Privilege {
					hi = r
				}
				if r.Privilege < lo.Privilege {
					lo = r
				}
			}
			if hi.Privilege > lo.Privilege {
				top, low = hi, lo
			}
		}
		out = append(out,
			identity("a-"+top.Name, top.Name, top.Privilege, "a"),
			identity("a-"+low.Name, low.Name, low.Privilege, "a"),
			identity("b-"+low.Name, low.Name, low.Privilege, "b"))
	default:
		for _, r := range hints.Roles {
			out = append(out, identity(r.Name, r.Name, r.Privilege, ""))
		}
		if len(out) == 0 {
			out = append(out, identity("user", "user", 1, ""), identity("admin", "admin", 3, ""))
		}
	}
	if !interactive {
		return out
	}
	seen := map[string]bool{}
	for _, id := range out {
		seen[id.Name] = true
	}
	for len(out) < 20 {
		e.errorf("Identity name (empty to finish): ")
		name, _ := e.readLine()
		if name = strings.TrimSpace(name); name == "" {
			break
		}
		if seen[name] {
			e.errorf("identity %q is already listed\n", name)
			continue
		}
		e.errorf("Role for %s (e.g. user, admin) [user]: ", name)
		role, _ := e.readLine()
		if role = strings.TrimSpace(role); role == "" {
			role = "user"
		}
		rank := defaultRank(role)
		e.errorf("Privilege for %s (0 lowest … 3 highest) [%d]: ", name, rank)
		if p, _ := e.readLine(); strings.TrimSpace(p) != "" {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > project.MaxRank {
				e.errorf("privilege must be a number from 0 to %d; %s skipped\n", project.MaxRank, name)
				continue
			}
			rank = n
		}
		tenant := ""
		if tenants {
			e.errorf("Tenant for %s (e.g. a, b) [a]: ", name)
			tenant, _ = e.readLine()
			if tenant = strings.TrimSpace(tenant); tenant == "" {
				tenant = "a"
			}
		}
		seen[name] = true
		out = append(out, identity(name, role, rank, tenant))
	}
	return out
}

// grantFromHints adds a token-minting grant when the spec's oauth2 scheme
// mints tokens itself.
func grantFromHints(hints api.AuthHints) *initGrant {
	for _, s := range hints.Schemes {
		if s.Kind != "oauth2" {
			continue
		}
		if s.GrantType != "client_credentials" && s.GrantType != "password" {
			continue
		}
		if s.TokenURL == nil || *s.TokenURL == "" {
			continue
		}
		g := &initGrant{
			Type: s.GrantType, TokenURL: *s.TokenURL,
			Scope: strings.Join(s.Scopes, " "),
		}
		// Minting needs the non-secret half too; the spec never holds it.
		if s.GrantType == "client_credentials" {
			g.ClientID = grantPlaceholder
		} else {
			g.Username = grantPlaceholder
		}
		return g
	}
	return nil
}

// secretEnvFor names the environment variable an identity's secret lives in.
func secretEnvFor(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return "SCANMYAPI_" + b.String() + "_TOKEN"
}

// identityEnvNames lists what the generated file expects in the environment.
func identityEnvNames(cfg initFile) []string {
	if cfg.TokenEnv != "" {
		return []string{cfg.TokenEnv}
	}
	out := make([]string, 0, len(cfg.Identities))
	for _, id := range cfg.Identities {
		out = append(out, id.SecretEnv)
	}
	return out
}

// defaultRank mirrors the server's inference for a role name
// (ROLE_RANKS in services/api/app/domain/privilege.py): higher means more
// privileged. It is only the prompt's default; the file records the answer.
func defaultRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "administrator", "superuser", "root", "superadmin":
		return 3
	case "editor", "manager", "staff", "support", "moderator", "operator":
		return 2
	case "user", "member", "customer":
		return 1
	case "guest", "anonymous", "viewer", "readonly", "read_only", "read-only", "reader":
		return 0
	}
	return 1
}

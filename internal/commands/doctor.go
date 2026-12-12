package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"

	"scanmyapi/cli/internal/api"
	"scanmyapi/cli/internal/config"
	"scanmyapi/cli/internal/localai"
	"scanmyapi/cli/internal/project"
)

// `doctor` answers "can this machine run a scan?" without claiming a run,
// creating a scan or sending anything to a target: the server is asked who it
// is and what it can do, Docker is asked what it has, and the project file is
// read for what a run of it will need. Each problem comes with the one command
// that fixes it. --pull is the one thing it changes, and only on this machine:
// it pulls the images a run needs.

// Check statuses.
const (
	checkOK   = "ok"
	checkWarn = "warn" // the run works, but less than asked or with a caveat
	checkFail = "fail" // a run would fail or be refused
	checkSkip = "skip" // this check could not be made here
)

// readinessCheck is one line of a readiness report, stable for --json.
type readinessCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Fix is the one command (or step) that resolves a warn or fail.
	Fix string `json:"fix,omitempty"`
}

type readiness struct {
	checks []readinessCheck
}

func (r *readiness) add(name, status, detail, fix string) {
	r.checks = append(r.checks, readinessCheck{Name: name, Status: status, Detail: detail, Fix: fix})
}

func (r *readiness) failed() bool {
	for _, c := range r.checks {
		if c.Status == checkFail {
			return true
		}
	}
	return false
}

// print writes the report as a table; a fix goes under its line.
func (r *readiness) print(e *Env) {
	marks := map[string]string{checkOK: "✓", checkWarn: "!", checkFail: "✗", checkSkip: "-"}
	for _, c := range r.checks {
		e.printf("%s %-22s %s\n", marks[c.Status], c.Name, c.Detail)
		if c.Fix != "" && c.Status != checkOK {
			e.printf("  %-22s fix: %s\n", "", c.Fix)
		}
	}
}

func cmdDoctor(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("doctor")
	asJSON := fs.Bool("json", false, "print the checks as JSON")
	image := fs.String("image", defaultRunnerImage(e), "runner image to check")
	var networks dockerNetworks
	fs.Var(&networks, "docker-network", "docker network a run will join; repeat or comma-separate for several")
	zap := fs.Bool("zap", false, "also check what ZAP needs (its image, a shared network)")
	kali := fs.Bool("kali", false, "also check what Kali needs (its image, a shared network)")
	pull := fs.Bool("pull", false, "pull each missing image a run needs, without asking (works in CI)")
	configFlag := fs.String("config", "", "project file (default: scanmyapi.yml in this directory)")
	noConfig := fs.Bool("no-config", false, "ignore scanmyapi.yml")
	aiProvider := fs.String("ai-provider", aiProviderCodex, "saved-findings review provider: codex or openai-api-key")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("doctor", fs, err)
	}
	if len(pos) != 0 {
		return e.usage("doctor takes no arguments")
	}
	if aiProviderName(*aiProvider) == "" {
		return e.usage("unknown AI provider %q (choose codex or openai-api-key)", *aiProvider)
	}
	r := &readiness{}
	r.add("cli", checkOK, Version, "")
	checkReviewProvider(ctx, e, r, *aiProvider)
	c, caps := checkServer(ctx, e, r)

	// The project file says what a run of this project will need, so the
	// person does not repeat it as flags. A file that does not load is itself a
	// blocker: the run would refuse it the same way.
	var file *project.Loaded
	if !*noConfig {
		file = loadDoctorProject(e, r, *configFlag)
	}
	identities := 0
	if file != nil {
		networks = projectNetworks(networks, file)
		passes := checkProject(ctx, e, r, c, caps, file)
		*zap = *zap || passes["zap"]
		*kali = *kali || passes["kali"]
		if file.Auth != "public" {
			identities = len(file.ExpandIdentities())
		}
	}
	checkDocker(ctx, e, r, dockerWants{image: *image, networks: networks, zap: *zap, kali: *kali, pull: *pull})

	ready := !r.failed()
	if *asJSON {
		printJSON(e, map[string]any{"ready": ready, "checks": r.checks})
	} else {
		r.print(e)
		if ready {
			e.printf("ready: this machine can run a scan\n")
			if identities > 0 {
				e.printf("next: scanmyapi identities check --authorized   (are the identities' credentials accepted?)\n")
			}
		} else {
			e.printf("not ready: fix the ✗ lines first\n")
		}
	}
	if !ready {
		return ExitUsage
	}
	return ExitOK
}

func checkReviewProvider(ctx context.Context, e *Env, r *readiness, provider string) {
	var installed []string
	for _, bin := range []string{"codex", "claude"} {
		if _, err := exec.LookPath(bin); err == nil {
			installed = append(installed, bin)
		}
	}
	if len(installed) > 0 {
		r.add("ai provider CLIs", checkOK, strings.Join(installed, ", "), "")
	} else {
		r.add("ai provider CLIs", checkSkip, "none found", "")
	}
	name := aiProviderName(provider)
	if !slices.Contains(installed, "codex") {
		r.add("ai provider", checkSkip, name+" · Codex CLI is unavailable", "install Codex CLI")
		return
	}
	codex, err := codexForProvider(e, provider)
	if err == nil {
		err = codex.CheckReview(ctx)
	}
	if err != nil {
		detail := strings.TrimPrefix(err.Error(), localai.ErrCodexSetup.Error()+": ")
		r.add("ai provider", checkSkip, name+" · "+detail, "")
		return
	}
	detail := "signed in for saved-findings review"
	if provider == aiProviderKey {
		detail = "key configured for saved-findings review"
	}
	r.add("ai provider", checkOK, name+" · "+detail, "")
}

// loadDoctorProject finds the project file the way a run does: --config, else
// scanmyapi.yml in this directory. No file is not a problem; doctor
// then checks the machine alone.
func loadDoctorProject(e *Env, r *readiness, configFlag string) *project.Loaded {
	var (
		file *project.Loaded
		err  error
	)
	if configFlag != "" {
		file, err = project.Load(configFlag)
	} else {
		wd, werr := e.workdir()
		if werr != nil {
			r.add("project", checkFail, werr.Error(), "")
			return nil
		}
		file, err = project.Find(wd)
	}
	if err != nil {
		r.add("project", checkFail, err.Error(), "fix the project file; `scanmyapi init --force` writes a fresh one")
		return nil
	}
	if file == nil {
		return nil
	}
	// env_file fills the secret names exactly as a run would; its own notes
	// ("from env_file: …") go to stderr, which keeps --json clean.
	if err := useProjectEnv(e, file); err != nil {
		r.add("project", checkFail, e.display(file.Path)+": "+err.Error(), "")
		return nil
	}
	r.add("project", checkOK, e.display(file.Path), "")
	return file
}

// checkProject adds what the project file asks of a run: the passes it turns
// on, its target, spec, secrets and the target's ownership proof. It returns
// the passes the server's level expansion predicts, so ZAP and Kali are
// checked when the file implies them.
func checkProject(ctx context.Context, e *Env, r *readiness, c *api.Client, caps *api.Capabilities,
	file *project.Loaded) map[string]bool {
	body := map[string]any{}
	if file.Level != "" {
		body["level"] = file.Level
	}
	if err := addFilePasses(body, file.Passes); err != nil {
		r.add("passes", checkFail, err.Error(), "fix passes: in "+project.FileName)
	}
	passes := expectedPasses(body, caps)

	// The run scans the normalised target, so judge that one.
	target := ""
	if file.Target == "" {
		r.add("target", checkWarn, "scanmyapi.yml sets no target:",
			"set target: in "+project.FileName+", or pass the URL when scanning")
	} else if t, err := project.NormalizeTarget(file.Target); err != nil {
		r.add("target", checkFail, errorText(err), "fix target: in "+project.FileName)
	} else {
		target = t
	}
	checkSpec(e, r, file)
	checkSecrets(e, r, &file.File)
	if target != "" {
		checkOwnership(ctx, r, c, file.Scan, target)
	}
	return passes
}

// checkSpec looks for the spec a run would upload, in the same order a run
// does. No spec file is a warning: a run can still use the scan's saved spec or
// ask the target for one.
func checkSpec(e *Env, r *readiness, file *project.Loaded) {
	if file.Spec != "" {
		path := file.Resolve(file.Spec)
		info, err := os.Stat(path)
		switch {
		case err != nil:
			r.add("spec", checkFail, fmt.Sprintf("%s (spec: in %s) cannot be read: %v",
				e.display(path), project.FileName, errorText(err)), "fix spec: in "+project.FileName)
		case info.IsDir():
			r.add("spec", checkFail, e.display(path)+" is a directory, not a spec file", "fix spec: in "+project.FileName)
		default:
			r.add("spec", checkOK, e.display(path), "")
		}
		return
	}
	searchIn := file.Dir
	if file.Source != "" {
		searchIn = file.Resolve(file.Source)
	}
	found, err := project.FindSpec(searchIn)
	switch {
	case err != nil:
		r.add("spec", checkWarn, fmt.Sprintf("looking in %s: %v", e.display(searchIn), err), "")
	case found != "":
		r.add("spec", checkOK, e.display(found)+" (found in the project)", "")
	default:
		r.add("spec", checkWarn, "no spec file in the project; a run uses the scan's saved spec "+
			"or asks the target for /openapi.json and similar",
			"set spec: in "+project.FileName+" if the target publishes none")
	}
}

// checkSecrets says, per identity, whether this machine has its secret where a
// run looks without prompting: the variable secret_env names (env_file
// included), else SCANMYAPI_SECRET_<NAME>. Never a value. Missing is a
// warning: a run on a terminal asks for it, and one in CI drops that identity.
func checkSecrets(e *Env, r *readiness, f *project.File) {
	if f.Auth == "public" {
		r.add("identities", checkOK, "auth: public, so none are needed", "")
		return
	}
	ids := f.ExpandIdentities()
	if len(ids) == 0 {
		r.add("identities", checkWarn, project.FileName+" lists none; a run uses the scan's own identities "+
			"from the web, or skips the authorization checks", "add identities: (scanmyapi init writes them)")
	}
	// A role key stands for an identity only when no other identity has that
	// role and none is named after it: the rule collectSecrets applies.
	roles, names := map[string]int{}, map[string]bool{}
	for _, id := range ids {
		if id.Auth != "none" {
			roles[envName(id.Role)]++
			names[envName(id.Name)] = true
		}
	}
	for _, id := range ids {
		if id.Auth == "none" {
			continue
		}
		fallback := "SCANMYAPI_SECRET_" + envName(id.Name)
		roleKey := envName(id.Role)
		byRole := "SCANMYAPI_SECRET_" + roleKey
		switch {
		case id.SecretEnv != "" && e.Getenv(id.SecretEnv) != "":
			r.add("secret "+id.Name, checkOK, "$"+id.SecretEnv+" is set", "")
		case e.Getenv(fallback) != "":
			r.add("secret "+id.Name, checkOK, "$"+fallback+" is set", "")
		case roleKey != "" && roleKey != envName(id.Name) && roles[roleKey] == 1 && !names[roleKey] &&
			e.Getenv(byRole) != "":
			r.add("secret "+id.Name, checkOK, "$"+byRole+" is set", "")
		case id.SecretEnv != "":
			r.add("secret "+id.Name, checkWarn, "$"+id.SecretEnv+" is not set; a run asks for it on a terminal "+
				"and drops this identity without one",
				"export "+id.SecretEnv+"=…   (or put it in an env_file)")
		default:
			r.add("secret "+id.Name, checkWarn, "no secret_env, and $"+fallback+" is not set",
				"set secret_env: for "+id.Name+" in "+project.FileName)
		}
	}
	if f.Schema != nil && f.Schema.PasswordEnv != "" {
		if e.Getenv(f.Schema.PasswordEnv) != "" {
			r.add("schema password", checkOK, "$"+f.Schema.PasswordEnv+" is set", "")
		} else {
			r.add("schema password", checkWarn, "$"+f.Schema.PasswordEnv+" is not set; a run records the "+
				"schema as unavailable", "export "+f.Schema.PasswordEnv+"=…   (or put it in an env_file)")
		}
	}
}

// checkOwnership says whether the target passes the ownership gate as the
// workspace records it now. It reads an existing scan's answer and never
// creates a scan or contacts the target; with no scan yet, the first run is
// where the server judges it.
func checkOwnership(ctx context.Context, r *readiness, c *api.Client, pinned, target string) {
	if project.IsLoopbackTarget(target) {
		r.add("ownership", checkOK, "a local target needs no ownership proof", "")
		return
	}
	if c == nil {
		r.add("ownership", checkSkip, "needs the server", "")
		return
	}
	id, why := doctorScanID(ctx, c, pinned, target)
	if id == "" {
		r.add("ownership", checkSkip, why, "scanmyapi domains add HOST, if the target is public")
		return
	}
	o, err := c.Ownership(ctx, id)
	if err != nil {
		r.add("ownership", checkSkip, "the server did not say: "+errorText(err), "")
		return
	}
	a := judgeOwnership(o)
	if a.ok {
		r.add("ownership", checkOK, a.detail, "")
		return
	}
	r.add("ownership", checkFail, a.detail, a.next)
}

// doctorScanID is the scan a run of this project would reuse, chosen the way
// the target form chooses it but quietly: the pinned scan: when it still points
// at this target, else the latest one for target:. With none, it says why.
func doctorScanID(ctx context.Context, c *api.Client, pinned, target string) (string, string) {
	all, err := c.ListScans(ctx)
	if err != nil {
		return "", "the server did not list scans: " + errorText(err)
	}
	if pinned == "" {
		latest, _, ok := latestScanFor(all, target)
		if !ok {
			return "", "no scan for this target yet; the first run checks it"
		}
		return latest.ID, ""
	}
	lower := strings.ToLower(pinned)
	if !fullID.MatchString(pinned) && !idPrefix.MatchString(lower) {
		return "", "scan: in " + project.FileName + " is not a scan ID; the run will say so"
	}
	matches := scansWithPrefix(all, lower)
	switch {
	case len(matches) == 0:
		return "", "the pinned scan is not on this server; the run will say so"
	case len(matches) > 1:
		return "", "the pinned scan: matches several scans; the run will say so"
	case !project.SameTarget(matches[0].TargetBaseURL, target):
		return "", "the run will move the pinned scan to this target, and the server checks it then"
	}
	return matches[0].ID, ""
}

// errorText is an error on one printable line.
func errorText(err error) string { return reasonText(err.Error()) }

// checkServer adds the config, reachability, key and capability checks.
// It returns the client and capabilities when they are usable (nil otherwise).
func checkServer(ctx context.Context, e *Env, r *readiness) (*api.Client, *api.Capabilities) {
	path, err := e.configPath()
	if err != nil {
		r.add("config", checkFail, err.Error(), "scanmyapi login")
		return nil, nil
	}
	cfg, err := config.Load(path, e.Getenv)
	if err != nil {
		r.add("config", checkFail, err.Error(), "scanmyapi login")
		return nil, nil
	}
	if cfg.Server == "" {
		r.add("server", checkFail, "no server configured", "scanmyapi login")
		return nil, nil
	}
	c, err := e.client()
	if err != nil {
		r.add("server", checkFail, err.Error(), "scanmyapi login")
		return nil, nil
	}
	var apiErr *api.APIError
	if err := c.Ready(ctx); err != nil {
		if errors.As(err, &apiErr) && apiErr.Status == 401 {
			// It answered: it is the key it refused.
			r.add("server", checkOK, cfg.Server+" answers", "")
			r.add("api key", checkFail, "missing or rejected", "scanmyapi login")
			return nil, nil
		}
		r.add("server", checkFail, fmt.Sprintf("%s does not answer: %v", cfg.Server, err),
			"check the URL with `scanmyapi status`, or start the server")
		return nil, nil
	}
	r.add("server", checkOK, cfg.Server+" answers", "")
	caps, capsErr := c.Capabilities(ctx)
	switch {
	case capsErr == nil:
		r.add("api key", checkOK, "accepted", "")
	case errors.As(capsErr, &apiErr) && apiErr.Status == 401:
		r.add("api key", checkFail, "missing or rejected", "scanmyapi login")
		return nil, nil
	default:
		// An older server without /capabilities: prove the key another way.
		if _, err := c.ListScans(ctx); err != nil {
			if errors.As(err, &apiErr) && apiErr.Status == 401 {
				r.add("api key", checkFail, "missing or rejected", "scanmyapi login")
				return nil, nil
			}
			r.add("api key", checkFail, err.Error(), "scanmyapi login")
			return nil, nil
		}
		r.add("api key", checkOK, "accepted", "")
		r.add("capabilities", checkWarn, "unknown: the server has no /capabilities (it is older than this CLI)",
			"upgrade the server to see which passes it can run")
		return c, nil
	}
	// One line per unavailable pass, each with the server's own reason, so the
	// reader does not need a second command to learn why.
	type offPass struct{ flag, why string }
	var off []offPass
	for field, pc := range caps.Passes {
		if pc.Available {
			continue
		}
		name, ok := passFlag(field)
		if !ok {
			continue
		}
		why := "no reason given"
		if pc.Reason != nil && *pc.Reason != "" {
			why = reasonText(*pc.Reason)
		}
		off = append(off, offPass{"--" + name, why})
	}
	sort.Slice(off, func(i, j int) bool { return off[i].flag < off[j].flag })
	if len(off) > 0 {
		flags := make([]string, len(off))
		for i, p := range off {
			flags[i] = p.flag
		}
		r.add("capabilities", checkWarn, fmt.Sprintf("%d pass(es) unavailable here: %s",
			len(off), printableList(flags)), "")
		for _, p := range off {
			r.add("pass "+p.flag, checkWarn, "unavailable — "+p.why, "")
		}
	} else {
		r.add("capabilities", checkOK, "every pass this CLI knows is available", "")
	}
	if caps.Levels == nil {
		r.add("levels", checkWarn, "the server does not publish its level policy (older server)", "")
	}
	// Every CLI run is a local run: with local runs off, the claim 404s however
	// ready this machine is. An older server does not say, and is not judged.
	if lr := caps.LocalRuns; lr != nil {
		if lr.Available {
			r.add("local runs", checkOK, "enabled on the server", "")
		} else {
			detail := "off on this server, so every CLI run is refused"
			if lr.Reason != nil && *lr.Reason != "" {
				detail = reasonText(*lr.Reason)
			}
			r.add("local runs", checkFail, detail, "set LOCAL_RUNNER_ENABLED=true on the API and restart it")
		}
	}
	return c, &caps
}

// dockerWants is what the Docker checks look for: the runner image, the
// networks a run joins, the adjuncts it starts, and whether to pull what is
// missing.
type dockerWants struct {
	image     string
	networks  []string
	zap, kali bool
	pull      bool
}

// checkDocker adds the daemon, image and network checks a local run needs.
func checkDocker(ctx context.Context, e *Env, r *readiness, w dockerWants) {
	if e.DockerVersion == nil {
		r.add("docker", checkSkip, "not checked by this build", "")
		return
	}
	version, err := e.DockerVersion(ctx)
	if err != nil {
		r.add("docker", checkFail, err.Error(), "install Docker and start it (every run starts its runner in a container)")
		return
	}
	r.add("docker", checkOK, "daemon "+version, "")
	checkImage(ctx, e, r, "runner image", w.image, imageBuildHint(w.image), w.pull)
	if w.image == runnerImageDefault && e.ImageRevision != nil && Version != "dev" {
		if rev, err := e.ImageRevision(ctx, w.image); err == nil {
			clean := func(v string) string { return strings.TrimSuffix(v, "-dirty") }
			if clean(rev) != clean(Version) {
				r.add("runner version", checkWarn, fmt.Sprintf("image is %s, CLI is %s", printable(versionLabel(rev)), Version),
					"make runner-image")
			}
		}
	}
	for _, n := range w.networks {
		if n == "host" || n == "bridge" || n == "none" || strings.HasPrefix(n, "container:") {
			r.add("network "+n, checkOK, "built-in", "")
			continue
		}
		if e.NetworkExists == nil {
			r.add("network "+n, checkSkip, "not checked by this build", "")
			continue
		}
		ok, err := e.NetworkExists(ctx, n)
		switch {
		case err != nil:
			r.add("network "+n, checkFail, err.Error(), "")
		case !ok:
			r.add("network "+n, checkFail, "does not exist", "docker network create "+n)
		default:
			r.add("network "+n, checkOK, "exists", "")
		}
	}
	if w.zap || w.kali {
		switch {
		case len(w.networks) > 0:
		case e.CreateNetwork != nil:
			// Nothing is created here: doctor only reports what a run will do.
			r.add("adjunct network", checkOK, "created per run (or pass --docker-network)", "")
		default:
			r.add("adjunct network", checkFail, "ZAP and Kali need a shared Docker network with the runner",
				"docker network create scanmyapi, then pass --docker-network scanmyapi")
		}
		if w.zap {
			checkImage(ctx, e, r, "zap image", envOr(e, "SCANMYAPI_ZAP_IMAGE", zapImageDefault), "", w.pull)
		}
		if w.kali {
			image := defaultKaliImage(e)
			hint := ""
			if image == kaliImageDefault {
				hint = "make kali-image"
			}
			checkImage(ctx, e, r, "kali image", image, hint, w.pull)
		}
	}
}

// checkImage reports whether an image is here. With pull, a missing image that
// can be pulled is pulled first, without a prompt: the flag is the consent. An
// image with a build hint is a local build and is never pulled, since that
// name on a registry is whatever someone published under it.
func checkImage(ctx context.Context, e *Env, r *readiness, name, image, build string, pull bool) {
	if e.ImageExists == nil {
		r.add(name, checkSkip, image+": not checked by this build", "")
		return
	}
	present, err := e.ImageExists(ctx, image)
	if err == nil && !present && build == "" && pull && e.PullImage != nil {
		// Progress goes to stderr, so --json output stays parseable.
		if perr := e.PullImage(ctx, image, e.Stderr); perr != nil {
			r.add(name, checkFail, "could not pull "+image+": "+errorText(perr), "docker pull "+image)
			return
		}
		present, err = e.ImageExists(ctx, image)
		if err == nil && present {
			r.add(name, checkOK, image+" (pulled)", "")
			return
		}
		if err == nil {
			// Pulling again would not help: say what happened instead.
			r.add(name, checkFail, "pulled "+image+", but Docker still does not list it", "docker pull "+image)
			return
		}
	}
	switch {
	case err != nil:
		r.add(name, checkFail, err.Error(), "")
	case present:
		r.add(name, checkOK, image, "")
	case build != "":
		r.add(name, checkFail, image+" is not on this machine", build)
	default:
		r.add(name, checkFail, image+" is not on this machine", doctorPullHint(e, image)+", or docker pull "+image)
	}
}

// doctorPullHint is the doctor command that pulls image: the adjunct images
// are only considered when their pass is asked for.
func doctorPullHint(e *Env, image string) string {
	switch image {
	case defaultRunnerImage(e):
		return "scanmyapi doctor --pull"
	case envOr(e, "SCANMYAPI_ZAP_IMAGE", zapImageDefault):
		return "scanmyapi doctor --pull --zap"
	case defaultKaliImage(e):
		return "scanmyapi doctor --pull --kali"
	}
	return "scanmyapi doctor --pull --image " + image
}

func imageBuildHint(image string) string {
	if image == runnerImageDefault {
		return "make runner-image (in the scanmyapi repository), " +
			"or set SCANMYAPI_RUNNER_IMAGE to the image in a release's runner.json"
	}
	return ""
}

func versionLabel(s string) string {
	if s == "" {
		return "unversioned"
	}
	return s
}

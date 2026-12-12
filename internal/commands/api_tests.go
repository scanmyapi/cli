package commands

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
	"scanmyapi/cli/internal/api"
	"scanmyapi/cli/internal/project"
)

func testFile(path string) (map[string]any, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	if len(data) > 1_000_000 {
		return nil, "", errors.New("suite exceeds 1 MB")
	}
	var doc map[string]any
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return nil, "", errors.New("invalid suite YAML")
	}
	if doc["kind"] != "api-test-suite" || doc["api_version"] != "scanmyapi.io/v1alpha1" {
		return nil, "", errors.New("unsupported API test suite version")
	}
	known := map[string]bool{"kind": true, "api_version": true, "name": true, "spec_file": true, "spec_digest": true, "defaults": true, "tests": true, "gaps": true}
	for key := range doc {
		if !known[key] {
			return nil, "", fmt.Errorf("unknown suite key %q", key)
		}
	}
	ref, _ := doc["spec_file"].(string)
	if ref == "" {
		return nil, "", errors.New("suite needs spec_file")
	}
	if !filepath.IsAbs(ref) {
		ref = filepath.Join(filepath.Dir(path), ref)
	}
	spec, err := os.ReadFile(ref)
	if err != nil {
		return nil, "", err
	}
	if len(spec) > 2_000_000 {
		return nil, "", errors.New("spec exceeds 2 MB")
	}
	sum := sha256.Sum256(spec)
	if doc["spec_digest"] != "sha256:"+hex.EncodeToString(sum[:]) {
		return nil, "", errors.New("spec digest changed; generate and review a new suite revision")
	}
	cases, ok := doc["tests"].([]any)
	if !ok || len(cases) == 0 || len(cases) > 500 {
		return nil, "", errors.New("suite needs between 1 and 500 cases")
	}
	ids := map[string]bool{}
	var specDoc map[string]any
	if err = yaml.Unmarshal(spec, &specDoc); err != nil {
		return nil, "", errors.New("invalid OpenAPI document")
	}
	paths, _ := specDoc["paths"].(map[string]any)
	baselines := map[string]map[string]any{}
	for _, raw := range cases {
		row, ok := raw.(map[string]any)
		if !ok {
			return nil, "", errors.New("case must be an object")
		}
		id, _ := row["id"].(string)
		if !regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,100}$`).MatchString(id) || ids[id] {
			return nil, "", errors.New("case IDs must be nonempty and unique")
		}
		if base, _ := row["requires_baseline"].(string); base != "" && !ids[base] {
			return nil, "", errors.New("baseline must precede its dependent case")
		}
		ids[id] = true
		op, ok := row["operation"].(map[string]any)
		if !ok {
			return nil, "", errors.New("case needs an operation")
		}
		method, _ := op["method"].(string)
		path, _ := op["path"].(string)
		if !map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true}[method] || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#\r\n\\") {
			return nil, "", errors.New("case operation must be a supported local route")
		}
		item, resolveErr := testPathItem(paths[path], specDoc)
		if resolveErr != nil {
			return nil, "", resolveErr
		}
		if _, ok = item[strings.ToLower(method)]; !ok {
			return nil, "", errors.New("case operation is absent from the pinned spec")
		}
		if base, _ := row["requires_baseline"].(string); base != "" {
			before := baselines[base]
			beforeOp, _ := before["operation"].(map[string]any)
			if before == nil || before["mode"] != "positive" || beforeOp["method"] != method || beforeOp["path"] != path {
				return nil, "", errors.New("baseline must be positive and on the same operation")
			}
		}
		baselines[id] = row
		if assertions, ok := row["assertions"].([]any); ok {
			if err = validateTestAssertions(assertions); err != nil {
				return nil, "", err
			}
		}
		if basis, ok := row["basis"].(map[string]any); ok && basis["kind"] == "assumption" && basis["accepted"] != true {
			return nil, "", errors.New("suite contains an unaccepted assumption")
		}
	}
	if defaults, ok := doc["defaults"].(map[string]any); ok {
		if assertions, ok := defaults["assertions"].([]any); ok {
			if err = validateTestAssertions(assertions); err != nil {
				return nil, "", err
			}
		}
	}
	return doc, string(spec), nil
}

// Mirror the server's bounded, internal-only path-item resolution. Validation
// must accept the same operation that init generated, without fetching a ref.
func testPathItem(value any, root map[string]any) (map[string]any, error) {
	for depth := 0; depth <= 15; depth++ {
		item, ok := value.(map[string]any)
		if !ok {
			break
		}
		raw, exists := item["$ref"]
		if !exists {
			return item, nil
		}
		ref, ok := raw.(string)
		if !ok || !strings.HasPrefix(ref, "#/") {
			return nil, errors.New("path references must be bundled and internal")
		}
		value = root
		for _, token := range strings.Split(ref[2:], "/") {
			node, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("invalid internal path reference")
			}
			token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
			value = node[token]
		}
	}
	return nil, errors.New("invalid or recursive path reference")
}

func validateTestAssertions(assertions []any) error {
	allowed := map[string]bool{"documented_status": true, "documented_content_type": true, "documented_headers": true, "response_schema": true, "no_server_error": true, "status_in": true, "json_pointer_exists": true, "json_pointer_type": true, "json_pointer_equals": true, "json_pointer_range": true, "json_pointer_length": true}
	if len(assertions) > 30 {
		return errors.New("too many assertions")
	}
	for _, raw := range assertions {
		a, ok := raw.(map[string]any)
		if !ok {
			return errors.New("assertion must be an object")
		}
		kind, _ := a["kind"].(string)
		if !allowed[kind] {
			return errors.New("unsupported assertion; executable code is not allowed")
		}
		if p, ok := a["pointer"].(string); ok && p != "" && !strings.HasPrefix(p, "/") {
			return errors.New("assertion pointer must be a JSON pointer")
		}
	}
	return nil
}

func writeTestFile(path string, data []byte, force bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if !force {
		if _, err := os.Stat(path); err == nil {
			return errors.New("output exists; use --force to replace it")
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".api-tests-*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if force {
		return os.Rename(temp, path)
	}
	return os.Link(temp, path)
}

func testObject(data []byte) (api.LocalClaim, error) {
	var out api.LocalClaim
	err := json.Unmarshal(data, &out)
	return out, err
}

type testSelection []string

func (s *testSelection) String() string { return strings.Join(*s, ",") }
func (s *testSelection) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("selection cannot be empty")
	}
	*s = append(*s, value)
	return nil
}

func cmdAPITests(ctx context.Context, e *Env, args []string) int {
	if len(args) == 0 || wantsHelp(args) {
		fs := e.newFlagSet("tests")
		return e.printCommandHelp("tests", fs)
	}
	sub := args[0]
	args = args[1:]
	if sub == "suggestions" {
		if len(args) < 2 || args[0] != "show" {
			return e.usage("tests suggestions show FILE")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return e.usage("%v", err)
		}
		e.printf("%s\n", data)
		return ExitOK
	}
	fs := e.newFlagSet("tests " + sub)
	suitePath := fs.String("suite", "", "local suite file")
	specPath := fs.String("spec", "", "OpenAPI file")
	out := fs.String("o", "", "output file")
	name := fs.String("name", "API contract", "suite name")
	force := fs.Bool("force", false, "replace an existing output file")
	includeWrites := fs.Bool("include-writes", false, "generate POST/PUT/PATCH cases; never executes them")
	authorized := fs.Bool("authorized", false, "I am authorized to test the target")
	writes := fs.Bool("writes", false, "allow target data changes for this run")
	scanRef := fs.String("scan", "", "API configuration ID")
	suiteID := fs.String("suite-id", "", "saved suite ID")
	revision := fs.Int("revision", 0, "saved suite revision")
	baseRevision := fs.Int("if-revision", 0, "revision required for a shared suite update")
	maxCost := fs.Float64("max-cost-usd", 0, "explicit maximum AI generation spend")
	maxSuggestions := fs.Int("max-suggestions", 10, "maximum AI proposals, 1-10")
	yes := fs.Bool("yes", false, "confirm the explicit AI generation allowance")
	dry := fs.Bool("dry-run", false, "preview generation scope without an AI call")
	suggestions := fs.String("suggestions", "", "suggestion JSON file")
	proposalID := fs.String("id", "", "suggestion ID to accept")
	assumption := fs.Bool("accept-assumption", false, "accept the proposed business expectation")
	maxRequests := fs.Int("max-requests", 250, "request ceiling")
	timeout := fs.Duration("timeout", 5*time.Minute, "execution or observation timeout")
	minExercised := fs.Int("min-exercised", 0, "positive endpoint coverage floor")
	seed := fs.Int("seed", 0, "saved input generation seed")
	format := fs.String("format", "junit", "report format: junit, json, html")
	output := fs.String("output", "table", "table, json, github or junit")
	jsonOutput := fs.Bool("json", false, "JSON output")
	junitPath := fs.String("junit", "", "write an additional JUnit artifact")
	status := fs.String("status", "", "result outcome filter")
	limit := fs.Int("limit", 50, "maximum returned rows, 1-100")
	resourceFile := fs.String("resource-ids", "", "local resource ID file")
	var networks dockerNetworks
	fs.Var(&networks, "docker-network", "runner Docker network")
	var endpoints, cases testSelection
	fs.Var(&endpoints, "endpoint", "select METHOD /route (repeatable)")
	fs.Var(&cases, "case", "select a case ID (repeatable; includes its baseline)")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("tests", fs, err)
	}
	if *jsonOutput {
		*output = "json"
	}
	if !map[string]bool{"table": true, "json": true, "github": true, "junit": true}[*output] {
		return e.usage("invalid --output")
	}
	wd, err := e.workdir()
	if err != nil {
		return e.usage("%v", err)
	}
	pf, err := project.Find(wd)
	if err != nil {
		return e.usage("%v", err)
	}
	if pf != nil && pf.APITests != nil {
		a := pf.APITests
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if *suitePath == "" && a.SuiteFile != "" {
			*suitePath = pf.Resolve(a.SuiteFile)
		}
		if *suiteID == "" {
			*suiteID = a.SuiteID
		}
		if !set["revision"] {
			*revision = a.Revision
		}
		if !set["max-requests"] && a.MaxRequests > 0 {
			*maxRequests = a.MaxRequests
		}
		if !set["timeout"] && a.Timeout != "" {
			*timeout, _ = time.ParseDuration(a.Timeout)
		}
		if !set["min-exercised"] {
			*minExercised = a.MinExercised
		}
	}
	if *scanRef == "" && pf != nil {
		*scanRef = pf.Scan
	}
	if len(pos) > 0 && *suiteID == "" && sub == "run" {
		*suiteID = pos[0]
		if *suitePath != "" {
			*suitePath = ""
		}
	}
	var doc map[string]any
	var spec string
	needsFile := sub == "validate" || sub == "suggest" || sub == "accept" || sub == "push" || (sub == "run" && *suiteID == "")
	if needsFile {
		if *suitePath == "" {
			return e.usage("--suite FILE or api_tests.suite_file is required")
		}
		doc, spec, err = testFile(*suitePath)
		if err != nil {
			return e.usage("%v", err)
		}
	}
	if needsFile {
		source := *specPath
		if source == "" && pf != nil && pf.Spec != "" {
			source = pf.Resolve(pf.Spec)
		}
		if source != "" {
			raw, readErr := os.ReadFile(source)
			if readErr != nil {
				return e.usage("%v", readErr)
			}
			sum := sha256.Sum256(raw)
			if doc["spec_digest"] != "sha256:"+hex.EncodeToString(sum[:]) {
				return e.usage("configured spec differs from the saved suite; generate and review a new revision")
			}
			spec = string(raw)
		}
	}
	if sub == "validate" {
		e.printf("Suite and spec digest are valid locally; the service validates the complete assertion contract at save/admission.\n")
		return ExitOK
	}
	if sub == "accept" {
		data, err := os.ReadFile(*suggestions)
		if err != nil {
			return e.usage("%v", err)
		}
		job, err := testObject(data)
		if err != nil {
			return e.usage("invalid suggestion JSON")
		}
		if job["spec_digest"] != doc["spec_digest"] {
			return e.usage("suggestions refer to a different spec")
		}
		for _, raw := range doc["tests"].([]any) {
			row := raw.(map[string]any)
			if row["id"] == *proposalID {
				e.printf("Suggestion already accepted.\n")
				return ExitOK
			}
		}
		proposals, ok := job["suggestions"].([]any)
		if !ok {
			return e.usage("suggestion file has no proposals")
		}
		baseTests, ok := job["base_tests"].([]any)
		if !ok {
			return e.usage("suggestion file has no base suite snapshot")
		}
		current := map[string]any{}
		for _, raw := range doc["tests"].([]any) {
			row := raw.(map[string]any)
			current[row["id"].(string)] = raw
		}
		for _, raw := range baseTests {
			row, ok := raw.(map[string]any)
			if !ok {
				return e.usage("invalid base case")
			}
			before, _ := json.Marshal(raw)
			after, _ := json.Marshal(current[fmt.Sprint(row["id"])])
			if !bytes.Equal(before, after) {
				return e.usage("suite changed since generation; request suggestions again")
			}
		}
		for _, raw := range proposals {
			p, ok := raw.(map[string]any)
			if !ok {
				return e.usage("invalid proposal")
			}
			if p["id"] != *proposalID {
				continue
			}
			test, ok := p["test"].(map[string]any)
			if !ok {
				return e.usage("invalid proposal test")
			}
			basis, ok := test["basis"].(map[string]any)
			if !ok {
				return e.usage("proposal has no expectation basis")
			}
			if basis["kind"] == "assumption" && !*assumption {
				return e.usage("review the expectation, then pass --accept-assumption")
			}
			basis["accepted"] = true
			doc["tests"] = append(doc["tests"].([]any), test)
			data, err = yaml.Marshal(doc)
			if err != nil {
				return e.usage("%v", err)
			}
			if err = writeTestFile(*suitePath, data, true); err != nil {
				return e.usage("%v", err)
			}
			e.printf("Added %s; review and commit the suite.\n", *proposalID)
			return ExitOK
		}
		return e.usage("suggestion ID not found")
	}
	if sub == "run" && !*authorized && !e.IsTTY() {
		return e.usage("API tests require --authorized without a terminal")
	}
	c, err := e.client()
	if err != nil {
		return e.exitFor(err)
	}
	call := func(action, id string, q url.Values, body any) ([]byte, int) {
		data, err := c.APITests(ctx, action, id, q, body)
		if err != nil {
			return nil, e.exitFor(err)
		}
		return data, ExitOK
	}
	switch sub {
	case "init":
		if *specPath == "" && pf != nil {
			*specPath = pf.Resolve(pf.Spec)
		}
		if *specPath == "" {
			return e.usage("--spec FILE is required")
		}
		data, err := os.ReadFile(*specPath)
		if err != nil {
			return e.usage("%v", err)
		}
		generated, code := call("generate", "", nil, map[string]any{"spec_text": string(data), "name": *name, "include_writes": *includeWrites})
		if code != 0 {
			return code
		}
		doc, err := testObject(generated)
		if err != nil {
			return e.exitFor(err)
		}
		if *out == "" {
			return e.usage("-o FILE is required")
		}
		absSpec, _ := filepath.Abs(*specPath)
		absOutput, _ := filepath.Abs(*out)
		ref, err := filepath.Rel(filepath.Dir(absOutput), absSpec)
		if err != nil {
			return e.usage("%v", err)
		}
		doc["spec_file"] = filepath.ToSlash(ref)
		encoded, err := yaml.Marshal(doc)
		if err != nil {
			return e.exitFor(err)
		}
		if err = writeTestFile(*out, encoded, *force); err != nil {
			return e.usage("%v", err)
		}
		e.printf("Saved %s; review the suite before running.\n", *out)
		return ExitOK
	case "suggest":
		if *dry {
			e.printf("AI preview: structural schema and case metadata only; max %d suggestions; cap USD %.6f. No model call.\n", *maxSuggestions, *maxCost)
			return ExitOK
		}
		if *maxCost <= 0 || math.IsNaN(*maxCost) || math.IsInf(*maxCost, 0) || *maxSuggestions < 1 || *maxSuggestions > 10 {
			return e.usage("suggest needs --max-cost-usd > 0 and --max-suggestions 1-10")
		}
		if !*yes {
			if !e.IsTTY() {
				return e.usage("noninteractive AI generation needs --yes and an explicit cost cap")
			}
			e.errorf("Spend up to USD %.6f generating suggestions? [y/N] ", *maxCost)
			line, _ := e.readLine()
			if strings.ToLower(strings.TrimSpace(line)) != "y" {
				return e.usage("AI generation cancelled")
			}
		}
		data, code := call("suggest", "", nil, map[string]any{"definition": doc, "spec_text": spec, "idempotency_key": randomHex(24), "max_suggestions": *maxSuggestions, "max_cost_usd": *maxCost})
		if code != 0 {
			return code
		}
		job, err := testObject(data)
		if err != nil {
			return e.exitFor(err)
		}
		job["spec_digest"] = doc["spec_digest"]
		job["base_tests"] = doc["tests"]
		data, _ = json.MarshalIndent(job, "", "  ")
		if *out != "" {
			if err = writeTestFile(*out, data, *force); err != nil {
				return e.usage("%v", err)
			}
		} else {
			e.printf("%s\n", data)
		}
		if job.Str("status") != "completed" {
			return ExitFailed
		}
		return ExitOK
	case "list", "runs", "show", "pull", "results", "coverage", "cancel", "report", "wait":
		id := argOrEmpty(pos)
		q := url.Values{}
		if *limit < 1 || *limit > 100 {
			return e.usage("--limit must be 1-100")
		}
		if sub == "list" || sub == "runs" || sub == "results" {
			q.Set("limit", fmt.Sprint(*limit))
		}
		if sub == "list" && *scanRef != "" {
			q.Set("scan_id", *scanRef)
		}
		if sub == "runs" && id != "" {
			q.Set("suite_id", id)
			id = ""
		}
		if sub == "results" && *status != "" {
			q.Set("outcome", *status)
		}
		if *revision > 0 {
			q.Set("revision", fmt.Sprint(*revision))
		}
		action := sub
		if sub == "pull" {
			action = "show"
		}
		if sub == "wait" {
			action = "run"
		}
		if sub != "list" && sub != "runs" && id == "" {
			return e.usage("tests %s needs an ID", sub)
		}
		if sub == "report" {
			if !map[string]bool{"json": true, "html": true, "junit": true}[*format] {
				return e.usage("unsupported report format")
			}
			q.Set("format", *format)
		}
		data, code := call(action, id, q, nil)
		if code != 0 {
			return code
		}
		if sub == "wait" {
			deadline := time.Now().Add(*timeout)
			for {
				r, err := testObject(data)
				if err != nil {
					return e.exitFor(err)
				}
				if r.Str("status") != "queued" && r.Str("status") != "running" {
					return showAPITestRun(ctx, e, c, id, r, data, *output, *junitPath)
				}
				if time.Now().After(deadline) {
					return ExitTimeout
				}
				select {
				case <-ctx.Done():
					return ExitFailed
				case <-time.After(time.Second):
				}
				data, code = call("run", id, nil, nil)
				if code != 0 {
					return code
				}
			}
		}
		if sub == "pull" {
			if *out == "" {
				return e.usage("pull needs -o FILE")
			}
			record, err := testObject(data)
			if err != nil {
				return e.exitFor(err)
			}
			definition := record["definition"].(map[string]any)
			specOut := *out + ".openapi.json"
			definition["spec_file"] = filepath.Base(specOut)
			if err = writeTestFile(specOut, []byte(record.Str("spec_text")), *force); err != nil {
				return e.usage("%v", err)
			}
			data, _ = yaml.Marshal(definition)
		}
		if *out != "" {
			if err = writeTestFile(*out, data, *force || sub == "report"); err != nil {
				return e.usage("%v", err)
			}
		} else {
			e.printf("%s\n", data)
		}
		return ExitOK
	case "push":
		if *scanRef == "" {
			return e.usage("push needs --scan ID")
		}
		id, code := resolveScan(ctx, e, c, *scanRef, false)
		if code != 0 {
			return code
		}
		body := map[string]any{"scan_id": id, "definition": doc, "spec_text": spec}
		action := "create"
		if *suiteID != "" {
			action = "revise"
			body["base_revision"] = *baseRevision
		}
		data, code := call(action, *suiteID, nil, body)
		if code != 0 {
			return code
		}
		e.printf("%s\n", data)
		return ExitOK
	case "run":
		if *suiteID != "" && *suitePath != "" {
			return e.usage("choose a saved suite ID or --suite FILE")
		}
		if *maxRequests < 1 || *maxRequests > 750 || *minExercised < 0 || *minExercised > 100 || *seed < 0 || *seed >= 1<<31 || *timeout < time.Second || *timeout > 15*time.Minute {
			return e.usage("invalid request, timeout, seed or coverage limit")
		}
		var scan api.Scan
		var supplied map[string]string
		var code int
		body := map[string]any{"options": map[string]any{"authorized": true, "writes": *writes, "max_requests": *maxRequests, "timeout_seconds": int(timeout.Seconds()), "min_exercised": *minExercised, "seed": *seed}}
		if len(endpoints) > 0 {
			body["options"].(map[string]any)["endpoints"] = []string(endpoints)
		}
		if len(cases) > 0 {
			body["options"].(map[string]any)["cases"] = []string(cases)
		}
		if *suiteID != "" {
			body["suite_id"] = *suiteID
			if *revision > 0 {
				body["revision"] = *revision
			}
			data, code := call("show", *suiteID, nil, nil)
			if code != 0 {
				return code
			}
			r, err := testObject(data)
			if err != nil {
				return e.exitFor(err)
			}
			*scanRef = r.Str("scan_id")
		}
		if *scanRef != "" {
			id, code := resolveScan(ctx, e, c, *scanRef, false)
			if code != 0 {
				return code
			}
			scan, err = c.GetScan(ctx, id)
			if err != nil {
				return e.exitFor(err)
			}
		} else if pf != nil && pf.Target != "" {
			scan, _, code = findOrCreateScan(ctx, e, c, pf.Target, "", false)
			if code != 0 {
				return code
			}
		} else {
			return e.usage("run needs --scan ID or a project target")
		}
		if pf != nil && pf.Target != "" && !project.SameTarget(pf.Target, scan.TargetBaseURL) {
			return e.usage("project target differs from the selected API configuration; select the correct configuration before running")
		}
		if code = e.consent(*authorized, "API contract tests", func() (string, int) { return scan.TargetBaseURL, ExitOK }); code != 0 {
			return code
		}
		body["expected_target"] = scan.TargetBaseURL
		if pf != nil {
			if err = useProjectEnv(e, pf); err != nil {
				return e.usage("%v", err)
			}
			supplied, code = applyIdentities(ctx, e, c, &scan, pf.File, false)
			if code != 0 {
				return code
			}
		}
		if *suiteID == "" {
			body["definition"] = doc
			body["spec_text"] = spec
			body["scan_id"] = scan.ID
		}
		resources, err := resolveResourceIDs(pf, *resourceFile)
		if err != nil {
			return e.usage("%v", err)
		}
		lf := localFlags{image: defaultRunnerImage(e), networks: projectNetworks(networks, pf), secrets: supplied}
		if e.Docker == nil {
			return e.usage("this build cannot start containers")
		}
		if code = ensureImage(ctx, e, lf.image, "build it with make runner-image"); code != 0 {
			return code
		}
		data, code := call("claim", "", nil, body)
		if code != 0 {
			return code
		}
		claim, err := testObject(data)
		if err != nil {
			return e.exitFor(err)
		}
		runID := claim.Str("run_id")
		token := claim.Str("token")
		abandon := func() {
			bg, cancel := context.WithTimeout(context.Background(), serverCallTimeout)
			defer cancel()
			_ = c.FailAPITest(bg, runID, token)
		}
		secrets, err := collectSecrets(e, claim, "", supplied)
		if err != nil {
			abandon()
			return e.usage("%v", err)
		}
		cfg, err := runnerConfig(c.Base(), claim, secrets, "", "", nil, nil, resources)
		if err != nil {
			abandon()
			return e.exitFor(err)
		}
		runCtx, cancel := context.WithTimeout(ctx, *timeout+20*time.Second)
		defer cancel()
		container := "scanmyapi-tests-" + shortID(runID)
		var buffer bytes.Buffer
		containerArgs := dockerArgs(container, lf)
		containerArgs[len(containerArgs)-1] = "app.api_tests"
		runErr := e.Docker(runCtx, container, containerArgs, bytes.NewReader(cfg), &buffer, e.Stderr)
		if runErr != nil {
			abandon()
			e.errorf("API test runner did not finish; rebuild the runner image with make runner-image.\n")
		}
		bg, stop := context.WithTimeout(context.Background(), serverCallTimeout)
		defer stop()
		data, err = c.APITests(bg, "run", runID, nil, nil)
		if err != nil {
			return e.exitFor(err)
		}
		record, err := testObject(data)
		if err != nil {
			return e.exitFor(err)
		}
		if record.Str("status") == "running" || record.Str("status") == "queued" {
			abandon()
			return ExitFailed
		}
		resultCode := showAPITestRun(bg, e, c, runID, record, data, *output, *junitPath)
		if resultCode == ExitFailed {
			return resultCode
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return ExitTimeout
		}
		return resultCode
	default:
		return e.unknownSub("tests", sub)
	}
}

func showAPITestRun(ctx context.Context, e *Env, c *api.Client, id string, record api.LocalClaim, data []byte, output, junitPath string) int {
	if junitPath != "" || output == "junit" {
		xml, err := c.APITests(ctx, "report", id, url.Values{"format": {"junit"}}, nil)
		if err != nil {
			return e.exitFor(err)
		}
		if junitPath != "" {
			if err = writeTestFile(junitPath, xml, true); err != nil {
				e.errorf("could not write JUnit report: %v\n", err)
				return ExitFailed
			}
		}
		if output == "junit" {
			e.printf("%s\n", xml)
		}
	}
	sum, _ := record["summary"].(map[string]any)
	switch output {
	case "json":
		e.printf("%s\n", data)
	case "github":
		if testExit(record) == 0 {
			e.printf("::notice title=API tests::All selected assertions passed and execution was complete\n")
		} else {
			e.printf("::error title=API tests::Assertions or execution quality failed; inspect the archived test run\n")
		}
	case "table":
		e.printf("API tests: %v\n%v\n", sum["verdict"], sum["counts"])
	}
	e.errorf("view: %s/api-tests/runs/%s\n", c.Base(), id)
	return testExit(record)
}

func testExit(run api.LocalClaim) int {
	sum, _ := run["summary"].(map[string]any)
	v, ok := sum["exit_code"].(float64)
	if !ok {
		return ExitFailed
	}
	return int(v)
}

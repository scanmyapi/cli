package commands

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func apiTestSuiteFile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	spec := `{"openapi":"3.0.3","info":{"title":"Test","version":"1"},"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	if err := os.WriteFile(filepath.Join(dir, "openapi.json"), []byte(spec), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(spec))
	doc := fmt.Sprintf(`{"api_version":"scanmyapi.io/v1alpha1","kind":"api-test-suite","name":"Contract","spec_file":"openapi.json","spec_digest":"sha256:%s","defaults":{"identity":"public","assertions":[{"kind":"documented_status"}]},"tests":[{"id":"items","name":"Items","operation":{"method":"GET","path":"/items"},"mode":"positive","basis":{"kind":"spec"},"request":{"path":{},"query":{}},"assertions":[]}]}`, hex.EncodeToString(sum[:]))
	path := filepath.Join(dir, "suite.json")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAPIValidationPinsTheSpecAndRefusesExecutableAssertions(t *testing.T) {
	path := apiTestSuiteFile(t)
	if _, _, err := testFile(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	data = []byte(strings.ReplaceAll(string(data), "documented_status", "execute_python"))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := testFile(path); err == nil {
		t.Fatal("executable assertion was accepted")
	}
	path = apiTestSuiteFile(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "openapi.json"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := testFile(path); err == nil {
		t.Fatal("changed spec was accepted")
	}
}

func TestAPIValidationResolvesInternalPathItems(t *testing.T) {
	for _, ref := range []string{"#/x-path-items/~1items~0shared", "#/paths/~1items", "https://invalid.test/spec"} {
		t.Run(ref, func(t *testing.T) {
			path := apiTestSuiteFile(t)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err = json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			spec := map[string]any{
				"openapi": "3.0.3", "info": map[string]any{"title": "Test", "version": "1"},
				"paths":        map[string]any{"/items": map[string]any{"$ref": ref}},
				"x-path-items": map[string]any{"/items~shared": map[string]any{"get": map[string]any{"responses": map[string]any{"200": map[string]any{"description": "ok"}}}}},
			}
			raw, _ := json.Marshal(spec)
			sum := sha256.Sum256(raw)
			doc["spec_digest"] = "sha256:" + hex.EncodeToString(sum[:])
			data, _ = json.Marshal(doc)
			if err = os.WriteFile(filepath.Join(filepath.Dir(path), "openapi.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			_, _, err = testFile(path)
			if ref == "#/x-path-items/~1items~0shared" && err != nil {
				t.Fatal(err)
			}
			if ref != "#/x-path-items/~1items~0shared" && err == nil {
				t.Fatal("unsafe or recursive path ref was accepted")
			}
		})
	}
}

func TestAPITestingRefusesUnattendedRunBeforeRequests(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; http.Error(w, "unexpected", 500) }))
	defer srv.Close()
	h := newHarness(t, srv, "", false)
	code := h.run("tests", "run", "--suite", apiTestSuiteFile(t), "--scan", fakeScanID)
	if code != ExitUsage || calls != 0 {
		t.Fatalf("code %d, requests %d", code, calls)
	}
}

func TestAPITestingLocalRunnerReceivesOnlyRunTokenAndExitGate(t *testing.T) {
	completed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case fakeScanPath:
			fmt.Fprintf(w, `{"id":%q,"target_base_url":"http://target.test","credential_profiles":[]}`, fakeScanID)
		case "/api-tests/local-runs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["suite_id"] != nil {
				t.Error("file run overwrote a shared suite")
			}
			fmt.Fprint(w, `{"run_id":"test-run","token":"scoped-test-token","kind":"api_tests","target_base_url":"http://target.test","credentials":[],"options":{"authorized":true}}`)
		case "/api-tests/runs/test-run":
			if !completed {
				t.Error("read result before running")
			}
			fmt.Fprint(w, `{"id":"test-run","status":"completed","summary":{"exit_code":5,"verdict":"incomplete","counts":{"blocked":1}}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
	defer srv.Close()
	h := newHarness(t, srv, "", false)
	h.env.Docker = func(_ context.Context, _ string, args []string, in io.Reader, _, _ io.Writer) error {
		if args[len(args)-1] != "app.api_tests" {
			t.Fatal("API tests must use the dedicated entry point")
		}
		data, _ := io.ReadAll(in)
		if strings.Contains(string(data), secretKey) || strings.Contains(strings.Join(args, " "), "scoped-test-token") {
			t.Fatal("credential in container API key or argv")
		}
		if !strings.Contains(string(data), `"kind":"api_tests"`) {
			t.Fatal("missing API test dispatch kind")
		}
		completed = true
		return nil
	}
	code := h.run("tests", "run", "--suite", apiTestSuiteFile(t), "--scan", fakeScanID, "--authorized", "--output", "json")
	if code != ExitIncomplete {
		t.Fatalf("exit %d: %s", code, h.errOut.String())
	}
	if !json.Valid(h.out.Bytes()) {
		t.Fatalf("stdout is not JSON: %s", h.out.String())
	}
}

func TestAPITestingPremiumRefusalNeverStartsContainer(t *testing.T) {
	started := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == fakeScanPath {
			fmt.Fprintf(w, `{"id":%q,"target_base_url":"http://target.test","credential_profiles":[]}`, fakeScanID)
			return
		}
		w.WriteHeader(402)
		fmt.Fprint(w, `{"detail":"premium tier required"}`)
	}))
	defer srv.Close()
	h := newHarness(t, srv, "", false)
	h.env.Docker = func(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error {
		started = true
		return nil
	}
	if code := h.run("tests", "run", "--suite", apiTestSuiteFile(t), "--scan", fakeScanID, "--authorized"); code != ExitUsage || started {
		t.Fatalf("code %d, started %v", code, started)
	}
}

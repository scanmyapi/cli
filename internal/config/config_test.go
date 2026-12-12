package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func noEnv(string) string { return "" }

func TestOnlyTheScanmyapiEnvironmentIsRead(t *testing.T) {
	got, err := Load(filepath.Join(t.TempDir(), "config.json"), env(map[string]string{
		"AIDETECTOR_SERVER":  "https://old.example",
		"AIDETECTOR_API_KEY": "old-key",
	}))
	if err != nil || got.ServerFromEnv || got.APIKey != "" {
		t.Fatalf("Load = %+v, %v; want no server or key from another namespace", got, err)
	}
}

func TestConfigLivesInTheScanmyapiDirectory(t *testing.T) {
	dir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Path("")
	if want := filepath.Join(dir, "scanmyapi", "config.json"); err != nil || got != want {
		t.Fatalf("Path = %q, %v; want %q", got, err, want)
	}
}

func env(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestSaveWritesOneLoginOwnerOnlyAndLoadsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	if err := Save(path, Login{Server: "https://prod.example", APIKey: "prod-key"}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("config mode = %#o, want 0600", info.Mode().Perm())
		}
		dir, _ := os.Stat(filepath.Dir(path))
		if dir.Mode().Perm() != 0o700 {
			t.Fatalf("config dir mode = %#o, want 0700", dir.Mode().Perm())
		}
	}
	// The saved file is the flat shape: one server, one key, no profiles.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["profiles"]; ok {
		t.Fatalf("the file must not have profiles: %s", data)
	}
	got, err := Load(path, noEnv)
	if err != nil || got.Server != "https://prod.example" || got.APIKey != "prod-key" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
}

func writeProfiles(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// An earlier version's profiles file still loads, as the login it meant.
func TestAnEarlierProfilesFileLoadsAsOneLogin(t *testing.T) {
	cases := []struct {
		name, body, server string
	}{
		{"the current profile", `{"current":"staging","profiles":{
			"default":{"server":"https://prod.example","api_key":"prod-key"},
			"staging":{"server":"https://staging.example","api_key":"staging-key"}}}`,
			"https://staging.example"},
		{"default when none is current", `{"profiles":{
			"default":{"server":"https://prod.example","api_key":"prod-key"},
			"staging":{"server":"https://staging.example","api_key":"staging-key"}}}`,
			"https://prod.example"},
		{"the only one", `{"profiles":{"local":{"server":"http://localhost:18000","api_key":"k"}}}`,
			"http://localhost:18000"},
	}
	for _, c := range cases {
		path := filepath.Join(t.TempDir(), "config.json")
		writeProfiles(t, path, c.body)
		got, err := Load(path, noEnv)
		if err != nil || got.Server != c.server || got.APIKey == "" {
			t.Errorf("%s: Load = %+v, %v; want %s with its key", c.name, got, err, c.server)
		}
	}
}

// Several profiles and none current: which server the next scan goes to is
// unknowable, so it is an error naming them rather than a guess.
func TestAnAmbiguousProfilesFileIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeProfiles(t, path, `{"profiles":{
		"prod":{"server":"https://prod.example","api_key":"a"},
		"staging":{"server":"https://staging.example","api_key":"b"}}}`)
	_, err := Load(path, noEnv)
	if err == nil {
		t.Fatal("several profiles with none current must be an error")
	}
	for _, want := range []string{"prod", "staging", "scanmyapi login"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q is missing %q", err, want)
		}
	}
}

// A login replaces an earlier profiles file whole, other profiles' keys too.
func TestSavingReplacesAnEarlierProfilesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeProfiles(t, path, `{"current":"a","profiles":{
		"a":{"server":"https://a.example","api_key":"a-key"},
		"b":{"server":"https://b.example","api_key":"b-key"}}}`)
	if err := Save(path, Login{Server: "https://c.example", APIKey: "c-key"}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "b-key") || strings.Contains(string(data), "profiles") {
		t.Fatalf("an old profile survived the login: %s", data)
	}
}

// SCANMYAPI_PROFILE used to pick a server. Ignoring it would send a CI scan
// that relied on it to whatever server is saved, so it is refused.
func TestTheRetiredProfileVariableIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, Login{Server: "https://prod.example", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path, env(map[string]string{"SCANMYAPI_PROFILE": "staging"}))
	if err == nil || !strings.Contains(err.Error(), "SCANMYAPI_SERVER") {
		t.Fatalf("want a refusal pointing at SCANMYAPI_SERVER, got %v", err)
	}
}

func TestLoadReadsALegacyFlatFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"server":"https://old.example","api_key":"k-123"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, noEnv)
	if err != nil || got.Server != "https://old.example" || got.APIKey != "k-123" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
}

func TestEnvironmentServerOverridesTheSavedLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, Login{Server: "https://prod.example", APIKey: "prod-key"}); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path, env(map[string]string{
		"SCANMYAPI_SERVER":  "https://ci.example",
		"SCANMYAPI_API_KEY": "ci-key",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !got.ServerFromEnv || got.Server != "https://ci.example" || got.APIKey != "ci-key" {
		t.Fatalf("Load = %+v", got)
	}
}

func TestLoadRefusesAConfigOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes on windows")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"server":"https://s","api_key":"k"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path, noEnv)
	if err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Fatalf("want a refusal naming the mode, got %v", err)
	}
}

func TestSaveTightensAnExistingLooseFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes on windows")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(path, []byte("{}"), 0o644)
	if err := Save(path, Login{Server: "https://s"}); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %#o after Save, want 0600", info.Mode().Perm())
	}
}

func TestEnvironmentWorksWithNoFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "none.json")
	got, err := Load(path, env(map[string]string{
		"SCANMYAPI_SERVER":  "https://ci.example",
		"SCANMYAPI_API_KEY": "ci-key",
	}))
	if err != nil || got.Server != "https://ci.example" || got.APIKey != "ci-key" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
}

func TestNormalizeServer(t *testing.T) {
	cases := []struct {
		in       string
		insecure bool
		want     string
		wantErr  string
	}{
		{"https://scan.example.com/", false, "https://scan.example.com", ""},
		{"http://localhost:8000", false, "http://localhost:8000", ""},
		{"http://127.0.0.1:8000/", false, "http://127.0.0.1:8000", ""},
		{"http://[::1]:8000", false, "http://[::1]:8000", ""},
		{"http://scan.example.com", false, "", "clear text"},
		{"http://scan.example.com", true, "http://scan.example.com", ""},
		{"ftp://scan.example.com", false, "", "unsupported scheme"},
		{"not a url", false, "", "not a server URL"},
		{"https://s.example/api?x=1#f", false, "https://s.example/api", ""},
	}
	for _, c := range cases {
		got, err := NormalizeServer(c.in, c.insecure)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("NormalizeServer(%q) err = %v, want %q", c.in, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("NormalizeServer(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

// A saved key must not follow SCANMYAPI_SERVER to a different host.
func TestASavedKeyStaysWithItsServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	if err := Save(path, Login{Server: "https://scan.example.com", APIKey: "saved-key"}); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	c, err := Load(path, env(map[string]string{"SCANMYAPI_SERVER": "https://other.example.net"}))
	if err != nil || c.APIKey != "" {
		t.Fatalf("key = %q, err = %v: a saved key must not go to another server", c.APIKey, err)
	}
	c, _ = Load(path, env(map[string]string{"SCANMYAPI_SERVER": "https://SCAN.example.com/"}))
	if c.APIKey != "saved-key" {
		t.Fatalf("the same server (case, slash) keeps its key, got %q", c.APIKey)
	}
	c, _ = Load(path, env(map[string]string{
		"SCANMYAPI_SERVER": "https://other.example.net", "SCANMYAPI_API_KEY": "ci-key",
	}))
	if c.APIKey != "ci-key" {
		t.Fatalf("an explicit key goes with an explicit server, got %q", c.APIKey)
	}
}

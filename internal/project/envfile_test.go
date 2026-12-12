package project

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// writeProject writes scanmyapi.yml plus extra files (name -> body, 0600) in a
// fresh directory and loads it.
func writeProject(t *testing.T, yml string, files map[string]string) *Loaded {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Load(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

const envProject = `target: http://api:8080
identities:
  - { name: a, role: user, secret_env: A_KEY }
  - { name: b, role: admin, secret_env: B_KEY }
schema: { host: db, database: app, username: app, password_env: DB_PASSWORD, sslmode: disable, tables: [public.users] }
`

func TestEnvFileAndNetworksTakeAStringOrAList(t *testing.T) {
	one := writeProject(t, "env_file: .env.a\ndocker_networks: net_a\n", nil)
	many := writeProject(t, "env_file: [.env.a, .env.b]\ndocker_networks: [net_a, net_b]\n", nil)
	if len(one.EnvFile) != 1 || len(one.DockerNetworks) != 1 ||
		len(many.EnvFile) != 2 || len(many.DockerNetworks) != 2 {
		t.Fatalf("one = %+v %+v, many = %+v %+v", one.EnvFile, one.DockerNetworks, many.EnvFile, many.DockerNetworks)
	}
}

func TestEnvFileMustStayInsideTheProject(t *testing.T) {
	for _, p := range []string{"/etc/passwd", "../other/.env", "a/../../.env", ""} {
		_, err := Parse([]byte("env_file: ["+quote(p)+"]\n"), FileName)
		if err == nil || !strings.Contains(err.Error(), "env_file") {
			t.Errorf("env_file %q: err = %v, want a refusal", p, err)
		}
	}
	if _, err := Parse([]byte("env_file: [secrets/.env]\n"), FileName); err != nil {
		t.Errorf("a path inside the project is fine: %v", err)
	}
}

func quote(s string) string { return `"` + s + `"` }

func TestDockerNetworkNamesAreChecked(t *testing.T) {
	if _, err := Parse([]byte("docker_networks: [\"bad name;rm\"]\n"), FileName); err == nil {
		t.Fatal("a network name with a space and ; must be refused")
	}
	// A committed file must not drop the runner's network isolation.
	for _, mode := range []string{"host", "none", "container:db"} {
		if _, err := Parse([]byte("docker_networks: ["+quote(mode)+"]\n"), FileName); err == nil {
			t.Errorf("docker_networks %q must be refused in the file", mode)
		}
	}
	if _, err := Parse([]byte("docker_networks: [cheapmonit-local_internal, app.net]\n"), FileName); err != nil {
		t.Fatalf("ordinary names are fine: %v", err)
	}
}

func TestEnvFileReadsOnlyTheNamesTheFileAsksFor(t *testing.T) {
	l := writeProject(t, envProject+"env_file: [.env.one, .env.two]\n", map[string]string{
		".env.one": "# local keys\nexport A_KEY=from-one\nB_KEY=\"quoted b\"\n" +
			"SCANMYAPI_SERVER=https://evil.example\nSCANMYAPI_API_KEY=stolen\n",
		".env.two": "A_KEY='from-two'\nDB_PASSWORD=pw\n\n",
	})
	values, missing, err := l.EnvFileValues()
	if err != nil || len(missing) != 0 {
		t.Fatalf("values = %v, missing = %v, err = %v", values, missing, err)
	}
	want := map[string]string{"A_KEY": "from-two", "B_KEY": "quoted b", "DB_PASSWORD": "pw"}
	if len(values) != len(want) {
		t.Fatalf("values = %v, want exactly %v", values, want)
	}
	for k, v := range want {
		if values[k] != v {
			t.Errorf("%s = %q, want %q", k, values[k], v)
		}
	}
}

func TestAMissingEnvFileIsReportedNotFatal(t *testing.T) {
	l := writeProject(t, envProject+"env_file: [.env.here, .env.absent]\n", map[string]string{
		".env.here": "A_KEY=a\n",
	})
	values, missing, err := l.EnvFileValues()
	if err != nil || values["A_KEY"] != "a" || len(missing) != 1 || missing[0] != ".env.absent" {
		t.Fatalf("values = %v, missing = %v, err = %v", values, missing, err)
	}
}

func TestAnEnvFileOthersCanReadIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix modes on windows")
	}
	l := writeProject(t, envProject+"env_file: .env.loose\n", map[string]string{".env.loose": "A_KEY=a\n"})
	if err := os.Chmod(filepath.Join(l.Dir, ".env.loose"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.EnvFileValues(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("want a refusal naming chmod 600, got %v", err)
	}
}

func TestASymlinkOutOfTheProjectIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on windows")
	}
	outside := filepath.Join(t.TempDir(), "creds")
	if err := os.WriteFile(outside, []byte("A_KEY=outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := writeProject(t, envProject+"env_file: .env.link\n", nil)
	if err := os.Symlink(outside, filepath.Join(l.Dir, ".env.link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.EnvFileValues(); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("want a refusal for a link out of the project, got %v", err)
	}
}

// A malformed line may itself be a secret: the error names the line number only.
func TestABadEnvLineIsNamedNotEchoed(t *testing.T) {
	l := writeProject(t, envProject+"env_file: .env.bad\n", map[string]string{".env.bad": "sk_live_abc123\n"})
	_, _, err := l.EnvFileValues()
	if err == nil || !strings.Contains(err.Error(), "line 1") || strings.Contains(err.Error(), "sk_live") {
		t.Fatalf("err = %v", err)
	}
}

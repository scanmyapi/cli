package project

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// The local-run keys: env_file names git-ignored files that hold the secrets
// secret_env / password_env / token_env point at, and docker_networks the
// networks the runner container joins. Neither reaches the server.

// maxEnvFileBytes bounds one env file: a handful of keys, never megabytes.
const maxEnvFileBytes = 64 << 10

// dockerNetworkRE is a Docker network name.
var dockerNetworkRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// StringList is a YAML value that is one string or a list of them, so
// `env_file: .env.local` and `env_file: [.env.a, .env.b]` both read.
type StringList []string

// UnmarshalYAML accepts a scalar as a one-item list.
func (l *StringList) UnmarshalYAML(unmarshal func(any) error) error {
	var one string
	if err := unmarshal(&one); err == nil {
		*l = StringList{one}
		return nil
	}
	var many []string
	if err := unmarshal(&many); err != nil {
		return errors.New("expected a string or a list of strings")
	}
	*l = many
	return nil
}

// validateLocalKeys checks env_file and docker_networks.
func (f *File) validateLocalKeys() error {
	for _, p := range f.EnvFile {
		if err := checkEnvFilePath(p); err != nil {
			return fmt.Errorf("env_file %q: %w", p, err)
		}
	}
	for _, n := range f.DockerNetworks {
		// host and none change the runner's isolation, not which network it
		// joins: a committed file must not choose that for whoever runs it. The
		// --docker-network flag still can, as a deliberate per-run choice.
		if n == "host" || n == "none" {
			return fmt.Errorf("docker_networks: %q is a network mode, not a network; "+
				"pass --docker-network %s for one run instead", n, n)
		}
		if !dockerNetworkRE.MatchString(n) {
			return fmt.Errorf("docker_networks: %q is not a Docker network name", n)
		}
	}
	return nil
}

// checkEnvFilePath keeps an env file inside the project: a committed file must
// not be able to point the CLI at ~/.aws/credentials or another repo's secrets.
func checkEnvFilePath(p string) error {
	if p == "" {
		return errors.New("is empty")
	}
	if filepath.IsAbs(p) {
		return errors.New("must be relative to scanmyapi.yml")
	}
	clean := filepath.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("must stay inside the project directory")
	}
	return nil
}

// SecretSourceEnv names every environment variable the file reads a secret
// from: identities' secret_env (token_env included) and the schema's
// password_env. Only these may be filled from env_file.
func (f *File) SecretSourceEnv() []string {
	seen := map[string]bool{}
	for _, id := range f.ExpandIdentities() {
		if id.SecretEnv != "" {
			seen[id.SecretEnv] = true
		}
	}
	if f.Schema != nil && f.Schema.PasswordEnv != "" {
		seen[f.Schema.PasswordEnv] = true
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// EnvFileValues reads the file's env_file entries, later files overriding
// earlier ones, and keeps only the variables SecretSourceEnv names: an env file
// can supply a secret the project file asks for, never SCANMYAPI_SERVER or
// anything else that steers the CLI. A listed file that does not exist is
// reported in missing, not an error, so CI that exports the variables needs no
// file. A file others can read, or one outside the project, is an error.
func (l *Loaded) EnvFileValues() (values map[string]string, missing []string, err error) {
	wanted := map[string]bool{}
	for _, name := range l.SecretSourceEnv() {
		wanted[name] = true
	}
	values = map[string]string{}
	root, err := filepath.EvalSymlinks(l.Dir)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range l.EnvFile {
		path := l.Resolve(p)
		real, err := filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, p)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("env_file %s: %w", p, err)
		}
		if rel, err := filepath.Rel(root, real); err != nil || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, nil, fmt.Errorf("env_file %s resolves outside the project directory", p)
		}
		parsed, err := readEnvFile(real)
		if err != nil {
			return nil, nil, fmt.Errorf("env_file %s: %w", p, err)
		}
		for k, v := range parsed {
			if wanted[k] {
				values[k] = v
			}
		}
	}
	return values, missing, nil
}

// readEnvFile parses KEY=VALUE lines: blank lines and # comments are skipped,
// an `export ` prefix is allowed, and one pair of matching quotes around a
// value is removed. Nothing is expanded or executed.
func readEnvFile(path string) (map[string]string, error) {
	if err := checkPrivate(path); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEnvFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEnvFileBytes {
		return nil, fmt.Errorf("is larger than %d KiB", maxEnvFileBytes>>10)
	}
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !envNameRE.MatchString(key) {
			// The line itself may be a secret: name the line, never echo it.
			return nil, fmt.Errorf("line %d is not KEY=VALUE", n)
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		out[key] = value
	}
	return out, sc.Err()
}

// checkPrivate refuses a secrets file anyone but its owner can open, as the
// CLI's own config does. Windows has no unix modes, so it is skipped there.
func checkPrivate(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("is readable by others (mode %#o); run: chmod 600 %s", info.Mode().Perm(), path)
	}
	return nil
}

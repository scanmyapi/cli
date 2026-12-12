// Package config stores the server the CLI talks to and the API key it uses.
//
// The file holds one login: {server, api_key}. To talk to another server for a
// while, set SCANMYAPI_SERVER (and SCANMYAPI_API_KEY) instead of logging in
// again; that is also how CI supplies them without anything touching disk.
//
// Earlier versions saved named profiles. Such a file still loads: the profile
// that was current, else "default", else the only one saved. The next login
// writes the flat form again.
//
// A key is a credential, so the file is written 0600 and refused on read if
// anyone else can open it — the same posture ssh takes with a private key.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Login is the saved connection: one server and its key.
type Login struct {
	Server string `json:"server"`
	APIKey string `json:"api_key,omitempty"`
}

// Config is the connection Load resolved, with the environment applied.
type Config struct {
	Server        string
	APIKey        string
	ServerFromEnv bool
}

// RetiredProfileEnv is the variable that used to pick a saved profile. It is
// refused rather than ignored: a CI job that relied on it would otherwise send
// its scan to whatever server happens to be saved.
const RetiredProfileEnv = "SCANMYAPI_PROFILE"

// Path is where the config lives: override, else the user config dir.
func Path(override string) (string, error) {
	if override != "" {
		return override, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no user config directory: %w", err)
	}
	return filepath.Join(dir, "scanmyapi", "config.json"), nil
}

// ReadLogin reads the saved login without applying the environment. A missing
// file is an empty login, not an error.
func ReadLogin(path string) (Login, error) {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		return Login{}, nil
	default:
		return Login{}, err
	}
	if err := checkMode(path); err != nil {
		return Login{}, err
	}
	var raw struct {
		Server   string           `json:"server"`
		APIKey   string           `json:"api_key"`
		Current  string           `json:"current"`
		Profiles map[string]Login `json:"profiles"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return Login{}, fmt.Errorf("config %s is not valid JSON: %w", path, err)
	}
	if raw.Profiles == nil {
		return Login{Server: raw.Server, APIKey: raw.APIKey}, nil
	}
	return fromProfiles(path, raw.Current, raw.Profiles)
}

// fromProfiles picks the login an earlier version's profiles file meant: the
// current profile, else "default", else the only one. With several and no way
// to tell, it says so rather than guess which server the next scan goes to.
func fromProfiles(path, current string, profiles map[string]Login) (Login, error) {
	if p, ok := profiles[current]; ok && current != "" {
		return p, nil
	}
	if p, ok := profiles["default"]; ok {
		return p, nil
	}
	if len(profiles) == 1 {
		for _, p := range profiles {
			return p, nil
		}
	}
	if len(profiles) == 0 {
		return Login{}, nil
	}
	names := make([]string, 0, len(profiles))
	for name := range profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return Login{}, fmt.Errorf("config %s holds several saved profiles (%s) from an earlier "+
		"version and none is current; run `scanmyapi login --server URL` to save the one to use",
		path, strings.Join(names, ", "))
}

// Load reads the saved login and applies the environment. A missing file is
// not an error: CI runs with the environment alone.
func Load(path string, getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if getenv(RetiredProfileEnv) != "" {
		return Config{}, fmt.Errorf("%s is no longer read: the CLI saves one login. Set "+
			"SCANMYAPI_SERVER and SCANMYAPI_API_KEY to use another server, "+
			"and unset %s", RetiredProfileEnv, RetiredProfileEnv)
	}
	saved, err := ReadLogin(path)
	if err != nil {
		return Config{}, err
	}
	c := Config{Server: saved.Server, APIKey: saved.APIKey}
	if v := getenv("SCANMYAPI_SERVER"); v != "" {
		// A saved key belongs to its saved server. When the environment
		// points somewhere else, sending that key there would hand it to a
		// host it was never issued for, so it needs SCANMYAPI_API_KEY too.
		if !sameServer(v, c.Server) {
			c.APIKey = ""
		}
		c.Server, c.ServerFromEnv = v, true
	}
	if v := getenv("SCANMYAPI_API_KEY"); v != "" {
		c.APIKey = v
	}
	return c, nil
}

// sameServer compares two server URLs as typed: case and a trailing slash
// do not matter. Anything else counts as a different server.
func sameServer(a, b string) bool {
	norm := func(s string) string { return strings.TrimRight(strings.ToLower(strings.TrimSpace(s)), "/") }
	return norm(a) == norm(b)
}

// CheckPrivateFile refuses a file (a saved key, a secrets file) that anyone but
// its owner can open.
func CheckPrivateFile(path string) error { return checkMode(path) }

// checkMode refuses a config another user could read. Windows has no unix
// modes, so the check is skipped there.
func checkMode(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("config %s is readable by others (mode %#o); run: chmod 600 %s",
			path, info.Mode().Perm(), path)
	}
	return nil
}

// Save writes the login 0600, creating its directory 0700. It replaces the
// whole file, so an earlier version's other profiles (and their keys) go too.
func Save(path string, l Login) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	// WriteFile does not tighten an existing file's mode, so remove first.
	_ = os.Remove(path)
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// Clear deletes the saved config. Deleting nothing is fine.
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// NormalizeServer validates a server URL and returns it without a trailing
// slash. The API key travels in a header, so plain http is only accepted for a
// loopback host unless the caller explicitly allows it.
func NormalizeServer(raw string, allowInsecureHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a server URL (expected https://host[:port])", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowInsecureHTTP && !isLoopback(u.Hostname()) {
			return "", fmt.Errorf("refusing http://%s: the API key would cross the network in "+
				"clear text; use https, or pass --insecure-http", u.Host)
		}
	default:
		return "", fmt.Errorf("unsupported scheme %q (use https)", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// DefaultServer is the hosted service. `login` uses it when --server is not
// given, and a client with no server configured talks to it.
const DefaultServer = "https://scanmyapi.com"

// IsLoopback reports whether a host name or address is this machine.
func IsLoopback(host string) bool { return isLoopback(host) }

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

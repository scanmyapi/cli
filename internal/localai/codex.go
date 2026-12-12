package localai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var ErrCodexSetup = errors.New("Codex setup required")

const codexCredentialStore = `cli_auth_credentials_store="auto"`
const chatGPTLogin = `forced_login_method="chatgpt"`
const apiKeyLogin = `forced_login_method="api"`

const APIKeyEnv = "CODEX_API_KEY"

// Codex uses a dedicated profile for native authentication and a fresh working
// directory and home for each invocation. The regular Codex home is never used.
type Codex struct {
	ProfileDir string
	// APIKey selects API authentication for this review in a temporary profile.
	APIKey string
}

func (c Codex) Login(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, deviceAuth bool) error {
	if err := os.MkdirAll(c.ProfileDir, 0o700); err != nil {
		return err
	}
	session, err := c.session()
	if err != nil {
		return err
	}
	defer os.RemoveAll(session.dir)
	args := []string{"login", "-c", codexCredentialStore, "-c", chatGPTLogin}
	if deviceAuth {
		args = append(args, "--device-auth")
	}
	cmd := session.command(ctx, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Run(); ctx.Err() != nil {
		return ctx.Err()
	} else if err != nil {
		return fmt.Errorf("Codex sign-in failed: %w", err)
	}
	return nil
}

// CheckReview checks provider setup without making a model request.
func (c Codex) CheckReview(ctx context.Context) error {
	session, err := c.session()
	if err != nil {
		return err
	}
	defer os.RemoveAll(session.dir)
	return c.checkReviewSetup(ctx, session)
}

func (c Codex) checkReviewSetup(ctx context.Context, session codexSession) error {
	if c.APIKey == "" {
		if err := session.checkLogin(ctx); err != nil {
			return err
		}
	}
	return session.checkMCP(ctx)
}

// Review sends the prompt on stdin and reads only the final structured reply.
func (c Codex) Review(ctx context.Context, prompt []byte) ([]byte, error) {
	session, err := c.session()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(session.dir)
	if err := c.checkReviewSetup(ctx, session); err != nil {
		return nil, err
	}
	schemaPath := filepath.Join(session.dir, "schema.json")
	if err := os.WriteFile(schemaPath, reviewSchema, 0o600); err != nil {
		return nil, err
	}
	responsePath := filepath.Join(session.dir, "response.json")
	loginMethod := chatGPTLogin
	if c.APIKey != "" {
		loginMethod = apiKeyLogin
	}
	cmd := session.command(ctx, "exec", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check", "--ephemeral",
		"--sandbox", "read-only", "--color", "never", "-c", `approval_policy="never"`,
		"-c", codexCredentialStore, "-c", loginMethod, "-c", `web_search="disabled"`,
		"-c", `model_provider="openai"`, "-c", "project_doc_max_bytes=0",
		"--disable", "shell_tool", "--disable", "hooks", "--disable", "plugins",
		"--disable", "remote_plugin", "--disable", "apps", "--disable", "multi_agent_v2",
		"--disable", "computer_use", "--disable", "browser_use", "--disable", "in_app_browser",
		"--enable", "skip_host_skill_discovery", "--disable", "skill_mcp_dependency_install", "--disable", "memories",
		"--output-schema", schemaPath, "--output-last-message", responsePath, "-")
	if c.APIKey != "" {
		cmd.Env = append(cmd.Env, APIKeyEnv+"="+c.APIKey)
	}
	cmd.Stdin = bytes.NewReader(prompt)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if c.APIKey != "" {
			return nil, errors.New("Codex review failed; confirm the API key is valid and has usage available")
		}
		return nil, fmt.Errorf("Codex review failed (%v); confirm Codex is current and your ChatGPT account has review usage available", err)
	}
	f, err := os.Open(responsePath)
	if err != nil {
		return nil, errors.New("Codex returned no review")
	}
	defer f.Close()
	const maxResponseBytes = 512 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("Codex review exceeds 512 KiB")
	}
	return data, nil
}

type codexSession struct {
	bin        string
	dir        string
	profileDir string
}

func (c Codex) session() (codexSession, error) {
	bin, err := exec.LookPath("codex")
	if err != nil {
		return codexSession{}, fmt.Errorf("%w: install Codex CLI", ErrCodexSetup)
	}
	var profileDir string
	if c.APIKey == "" {
		profileDir, err = c.reviewProfile()
		if err != nil {
			return codexSession{}, err
		}
	}
	dir, err := os.MkdirTemp("", "scanmyapi-review-*")
	if err != nil {
		return codexSession{}, err
	}
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return codexSession{}, err
	}
	if c.APIKey != "" {
		profileDir = home
	}
	return codexSession{bin: bin, dir: dir, profileDir: profileDir}, nil
}

func (c Codex) reviewProfile() (string, error) {
	profileDir, err := filepath.Abs(c.ProfileDir)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(profileDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: run `scanmyapi ai login`", ErrCodexSetup)
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return "", fmt.Errorf("%w: use a private review profile directory at %s", ErrCodexSetup, profileDir)
	}
	// Native Codex loads these files independently of --ignore-user-config.
	for _, name := range []string{"AGENTS.md", "AGENTS.override.md"} {
		if _, err := os.Lstat(filepath.Join(profileDir, name)); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: the isolated review profile requires %s to be absent", ErrCodexSetup, name)
		}
	}
	return profileDir, nil
}

func (s codexSession) checkLogin(ctx context.Context) error {
	statusCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := s.command(statusCtx, "login", "status", "-c", codexCredentialStore)
	status, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.TrimSpace(line) == "Logged in using ChatGPT" {
				return nil
			}
		}
	}
	// The native command can print account or key metadata. Return a fixed
	// diagnostic in its place.
	return fmt.Errorf("%w: run `scanmyapi ai login` and sign in using ChatGPT", ErrCodexSetup)
}

func (s codexSession) checkMCP(ctx context.Context) error {
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// This local listing reads config without starting the configured servers.
	// Managed MCP settings can survive --ignore-user-config.
	data, err := s.command(checkCtx, "mcp", "list", "--json").Output()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var servers []struct {
		Enabled *bool `json:"enabled"`
	}
	if err != nil || json.Unmarshal(data, &servers) != nil || servers == nil {
		return errors.New("could not verify Codex MCP configuration for an isolated review")
	}
	for _, server := range servers {
		if server.Enabled == nil || *server.Enabled {
			return errors.New("configured Codex MCP servers prevent an isolated review")
		}
	}
	return nil
}

func (s codexSession) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Dir = s.dir
	cmd.WaitDelay = time.Second
	// Ambient profiles and user-scoped runtime paths may load additional context.
	home := filepath.Join(s.dir, "home")
	cmd.Env = []string{"CODEX_HOME=" + s.profileDir, "HOME=" + home, "USERPROFILE=" + home,
		"APPDATA=" + home, "LOCALAPPDATA=" + home, "XDG_CONFIG_HOME=" + home,
		"XDG_CACHE_HOME=" + home, "XDG_DATA_HOME=" + home, "XDG_STATE_HOME=" + home}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "PATH", "SYSTEMROOT", "WINDIR", "PROGRAMDATA", "COMSPEC", "PATHEXT",
			"TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "XDG_RUNTIME_DIR",
			"DBUS_SESSION_BUS_ADDRESS", "SSL_CERT_FILE", "SSL_CERT_DIR":
			cmd.Env = append(cmd.Env, entry)
		}
	}
	return cmd
}

package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"scanmyapi/cli/internal/config"
	"scanmyapi/cli/internal/localai"
)

const (
	aiProviderCodex = "codex"
	aiProviderKey   = "openai-api-key"
)

func aiProviderName(provider string) string {
	switch provider {
	case aiProviderCodex:
		return "ChatGPT (Codex)"
	case aiProviderKey:
		return "OpenAI API (Codex)"
	default:
		return ""
	}
}

func cmdAI(ctx context.Context, e *Env, args []string) int {
	if len(args) == 0 || wantsHelp(args) {
		return e.printCommandHelp("ai", nil)
	}
	switch args[0] {
	case "login":
		return cmdAILogin(ctx, e, args[1:])
	case "review":
		return cmdAIReview(ctx, e, args[1:])
	default:
		return e.unknownSub("ai", args[0])
	}
}

func codexForReview(e *Env) (localai.Codex, error) {
	path, err := config.Path(e.ConfigPath)
	if err != nil {
		return localai.Codex{}, err
	}
	return localai.Codex{ProfileDir: filepath.Join(filepath.Dir(path), "codex-review")}, nil
}

func codexForProvider(e *Env, provider string) (localai.Codex, error) {
	if provider == aiProviderKey {
		key := strings.TrimSpace(e.Getenv(localai.APIKeyEnv))
		if key == "" {
			return localai.Codex{}, fmt.Errorf("%w: set %s for API-key reviews", localai.ErrCodexSetup, localai.APIKeyEnv)
		}
		return localai.Codex{APIKey: key}, nil
	}
	return codexForReview(e)
}

func cmdAILogin(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("ai login")
	deviceAuth := fs.Bool("device-auth", false, "use Codex device-code sign-in")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("ai", fs, err)
	}
	if len(pos) != 0 {
		return e.usage("ai login takes no positional arguments")
	}
	codex, err := codexForReview(e)
	if err != nil {
		return e.exitFor(err)
	}
	if err := codex.Login(ctx, e.Stdin, e.Stdout, e.Stderr, *deviceAuth); err != nil {
		if errors.Is(err, localai.ErrCodexSetup) {
			return e.usage("%v", err)
		}
		return e.exitFor(err)
	}
	return ExitOK
}

func cmdAIReview(ctx context.Context, e *Env, args []string) int {
	fs := e.newFlagSet("ai review")
	out := fs.String("o", "-", "write to a new file or - for stdout")
	preview := fs.Bool("preview", false, "show the review instructions and finding data supplied by ScanMyAPI")
	limit := fs.Int("limit", 20, "maximum findings to review (1–50)")
	provider := fs.String("provider", aiProviderCodex, "review provider: codex or openai-api-key")
	pos, err := parse(fs, args)
	if err != nil {
		return e.parseFailed("ai", fs, err)
	}
	if len(pos) != 1 || *limit < 1 || *limit > 50 {
		return e.usage("ai review needs one JSON report (or - for stdin) and a --limit between 1 and 50")
	}
	if aiProviderName(*provider) == "" {
		return e.usage("unknown AI provider %q (choose codex or openai-api-key)", *provider)
	}
	if *out != "-" {
		if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return e.exitFor(err)
			}
			return e.usage("output file %q already exists", *out)
		}
	}
	input := e.Stdin
	if pos[0] != "-" {
		f, err := os.Open(pos[0])
		if err != nil {
			return e.usage("%v", err)
		}
		defer f.Close()
		input = f
	}
	findings, err := localai.ReadFindings(input)
	if err != nil {
		return e.usage("%v", err)
	}
	if len(findings) == 0 {
		return writeAIReview(e, *out, []byte("No open findings to review.\n"))
	}
	if len(findings) > *limit {
		e.errorf("Reviewing the %d highest-priority findings of %d.\n", *limit, len(findings))
		findings = findings[:*limit]
	}
	prompt, err := localai.Prompt(findings)
	if err != nil {
		return e.exitFor(err)
	}
	if *preview {
		return writeAIReview(e, *out, prompt)
	}
	codex, err := codexForProvider(e, *provider)
	if err != nil {
		if errors.Is(err, localai.ErrCodexSetup) {
			return e.usage("%v", err)
		}
		return e.exitFor(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	e.errorf("Reviewing %d finding(s) with %s…\n", len(findings), aiProviderName(*provider))
	data, err := codex.Review(ctx, prompt)
	switch {
	case errors.Is(err, localai.ErrCodexSetup):
		return e.usage("%v", err)
	case errors.Is(err, context.DeadlineExceeded):
		e.errorf("error: Codex review timed out\n")
		return ExitTimeout
	case err != nil:
		return e.exitFor(err)
	}
	recommendations, err := localai.ParseRecommendations(data, findings)
	if err != nil {
		return e.exitFor(err)
	}
	return writeAIReview(e, *out, renderAIReview(findings, recommendations))
}

func writeAIReview(e *Env, path string, data []byte) int {
	if path == "-" {
		if _, err := e.Stdout.Write(data); err != nil {
			return e.exitFor(err)
		}
		return ExitOK
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return e.exitFor(err)
	}
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		_ = os.Remove(path)
		return e.exitFor(err)
	}
	e.errorf("Wrote %s\n", path)
	return ExitOK
}

var reviewMarkdownText = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "\\", `\\`, "[", `\[`, "]", `\]`,
	"*", `\*`, "_", `\_`, "`", "\\`",
)

func renderAIReview(findings []localai.Finding, recommendations []localai.Recommendation) []byte {
	byID := make(map[string]localai.Finding, len(findings))
	for _, f := range findings {
		byID[f.ID] = f
	}
	var b strings.Builder
	b.WriteString("# ScanMyAPI findings review\n\n")
	if len(recommendations) < len(findings) {
		b.WriteString("**Partial review.** ")
	}
	fmt.Fprintf(&b, "Reviewed %d of %d selected findings.\n\n", len(recommendations), len(findings))
	for i, r := range recommendations {
		f := byID[r.FindingID]
		delete(byID, r.FindingID)
		fmt.Fprintf(&b, "## %d. `%s` · %s · %s\n\nFinding `%s`\n\n", i+1, f.Check, f.Severity, f.Confidence, f.ID)
		fmt.Fprintf(&b, "- **Why it matters** — %s\n- **Suggested fix** — %s\n- **Regression test** — %s\n- **Expected result** — %s\n",
			reviewMarkdownText.Replace(r.Why), reviewMarkdownText.Replace(r.Fix),
			reviewMarkdownText.Replace(r.RegressionTest), reviewMarkdownText.Replace(r.ExpectedResult))
		if r.OpenQuestion != "" {
			fmt.Fprintf(&b, "- **What to inspect** — %s\n", reviewMarkdownText.Replace(r.OpenQuestion))
		}
		b.WriteByte('\n')
	}
	if len(byID) != 0 {
		b.WriteString("## Findings without recommendations\n\n")
		for _, f := range findings {
			if _, omitted := byID[f.ID]; omitted {
				fmt.Fprintf(&b, "- `%s` · `%s` · %s · %s\n", f.ID, f.Check, f.Severity, f.Confidence)
			}
		}
	}
	return []byte(b.String())
}

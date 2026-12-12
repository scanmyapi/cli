// Package localai prepares and validates defensive reviews of saved scan results.
package localai

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

//go:embed review-prompt.md
var reviewPrompt string

//go:embed review-schema.json
var reviewSchema []byte

const maxInputBytes = 16 * 1024 * 1024
const maxFieldBytes = 2000

// Finding is the entire projection sent to the model. Keep it free of raw
// evidence, arbitrary report prose, target URLs and credentials.
type Finding struct {
	ID         string          `json:"finding_id"`
	Check      string          `json:"check"`
	Severity   string          `json:"severity"`
	Confidence string          `json:"confidence"`
	Verdict    string          `json:"verdict"`
	Method     string          `json:"method,omitempty"`
	OWASP      string          `json:"owasp_id,omitempty"`
	Signals    *FindingSignals `json:"signals,omitempty"`
}

// FindingSignals contains scanner-defined categories and header names. Source
// evidence can contain target-controlled keys and values, including secrets.
type FindingSignals struct {
	Issue          string   `json:"issue,omitempty"`
	MissingHeaders []string `json:"missing_headers,omitempty"`
	WeakHeaders    []string `json:"weak_headers,omitempty"`
}

var reviewableHeaders = []string{
	"access-control-allow-origin", "content-security-policy", "cross-origin-embedder-policy",
	"cross-origin-opener-policy", "cross-origin-resource-policy", "document-policy", "integrity-policy",
	"origin-agent-cluster", "permissions-policy", "referrer-policy", "set-cookie", "strict-transport-security",
	"x-content-type-options", "x-dns-prefetch-control", "x-download-options", "x-frame-options",
	"x-permitted-cross-domain-policies",
}

func knownHeaderNames(raw json.RawMessage) []string {
	var values map[string]json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return nil
	}
	var names []string
	for _, name := range reviewableHeaders {
		if _, ok := values[name]; ok {
			names = append(names, name)
		}
	}
	return names
}

var (
	findingID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	checkName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	owaspID   = regexp.MustCompile(`^API(?:[1-9]|10)(?::20[0-9]{2})?$`)
	severity  = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
)

// ReadFindings accepts both report --format json and findings --json.
func ReadFindings(r io.Reader) ([]Finding, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, errors.New("report exceeds 16 MiB; use a filtered `scanmyapi findings --json` export")
	}
	data = bytes.TrimSpace(data)
	invalid := errors.New("expected JSON from `scanmyapi report --format json` or `scanmyapi findings --json`")
	if len(data) > 0 && data[0] == '{' {
		var report struct {
			Findings json.RawMessage `json:"findings"`
		}
		if err := json.Unmarshal(data, &report); err != nil || report.Findings == nil {
			return nil, invalid
		}
		data = report.Findings
	}
	var rows []struct {
		ID         string `json:"id"`
		Check      string `json:"check"`
		Severity   string `json:"severity"`
		Confidence string `json:"confidence"`
		Verdict    string `json:"verdict"`
		OWASP      string `json:"owasp_id"`
		Evidence   struct {
			Method  string          `json:"method"`
			Issue   json.RawMessage `json:"issue"`
			Missing json.RawMessage `json:"missing"`
			Weak    json.RawMessage `json:"weak"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, invalid
	}
	findings := make([]Finding, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for i, row := range rows {
		if row.Verdict == "dismissed" {
			continue
		}
		if _, ok := severity[row.Severity]; !ok || !checkName.MatchString(row.Check) {
			return nil, fmt.Errorf("finding row %d needs a valid check and severity", i+1)
		}
		id := strings.ToLower(row.ID)
		if !findingID.MatchString(id) || seen[id] {
			id = fmt.Sprintf("row-%d", i+1)
		}
		seen[id] = true
		confidence := row.Confidence
		if confidence != "verified" && confidence != "heuristic" {
			confidence = "unknown"
		}
		verdict := row.Verdict
		if verdict != "confirmed" && verdict != "unreviewed" {
			verdict = "unknown"
		}
		f := Finding{ID: id, Check: row.Check, Severity: row.Severity, Confidence: confidence, Verdict: verdict}
		switch row.Evidence.Method {
		case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE":
			f.Method = row.Evidence.Method
		}
		if owaspID.MatchString(row.OWASP) {
			f.OWASP = row.OWASP
		}
		switch row.Check {
		case "security_headers":
			missing, weak := knownHeaderNames(row.Evidence.Missing), knownHeaderNames(row.Evidence.Weak)
			if len(missing)+len(weak) > 0 {
				f.Signals = &FindingSignals{MissingHeaders: missing, WeakHeaders: weak}
			}
		case "data_exposure":
			var issue string
			if json.Unmarshal(row.Evidence.Issue, &issue) == nil {
				switch issue {
				case "credential", "token", "payment", "government_id", "internal", "undeclared":
					f.Signals = &FindingSignals{Issue: issue}
				}
			}
		}
		findings = append(findings, f)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity != b.Severity {
			return severity[a.Severity] > severity[b.Severity]
		}
		return a.Confidence == "verified" && b.Confidence != "verified"
	})
	return findings, nil
}

// Prompt returns the review input ScanMyAPI supplies to Codex.
func Prompt(findings []Finding) ([]byte, error) {
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return nil, err
	}
	return []byte(reviewPrompt + "\nFindings JSON:\n" + string(data) + "\n"), nil
}

type Recommendation struct {
	FindingID      string `json:"finding_id"`
	Why            string `json:"why"`
	Fix            string `json:"fix"`
	RegressionTest string `json:"regression_test"`
	ExpectedResult string `json:"expected_result"`
	OpenQuestion   string `json:"open_question"`
}

// ParseRecommendations accepts only references from this review's input.
func ParseRecommendations(data []byte, findings []Finding) ([]Recommendation, error) {
	var review struct {
		Recommendations []Recommendation `json:"recommendations"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&review); err != nil || decoder.Decode(new(any)) != io.EOF ||
		len(review.Recommendations) == 0 || len(review.Recommendations) > len(findings) {
		return nil, errors.New("provider returned an invalid review")
	}
	allowed := make(map[string]bool, len(findings))
	for _, f := range findings {
		allowed[f.ID] = true
	}
	for i := range review.Recommendations {
		r := &review.Recommendations[i]
		if !allowed[r.FindingID] {
			return nil, errors.New("provider returned an unknown or duplicate finding ID")
		}
		delete(allowed, r.FindingID)
		for _, value := range []*string{&r.Why, &r.Fix, &r.RegressionTest, &r.ExpectedResult, &r.OpenQuestion} {
			*value = cleanResponseText(*value)
			if len(*value) > maxFieldBytes {
				return nil, errors.New("provider returned an oversized recommendation field")
			}
		}
		if r.Why == "" || r.Fix == "" || r.RegressionTest == "" || r.ExpectedResult == "" {
			return nil, errors.New("provider returned an incomplete recommendation")
		}
	}
	return review.Recommendations, nil
}

func cleanResponseText(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
}

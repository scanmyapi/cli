package api

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

var APITestRoutes = map[string]Route{
	"generate":   {"POST", "/api-tests/generations"},
	"suggest":    {"POST", "/api-tests/suggestion-jobs"},
	"suggestion": {"GET", "/api-tests/suggestion-jobs/{job_id}"},
	"list":       {"GET", "/api-tests/suites"},
	"create":     {"POST", "/api-tests/suites"},
	"show":       {"GET", "/api-tests/suites/{suite_id}"},
	"revise":     {"POST", "/api-tests/suites/{suite_id}/revisions"},
	"claim":      {"POST", "/api-tests/local-runs"},
	"runs":       {"GET", "/api-tests/runs"},
	"run":        {"GET", "/api-tests/runs/{run_id}"},
	"results":    {"GET", "/api-tests/runs/{run_id}/results"},
	"coverage":   {"GET", "/api-tests/runs/{run_id}/coverage"},
	"cancel":     {"POST", "/api-tests/runs/{run_id}/cancel"},
	"report":     {"GET", "/api-tests/runs/{run_id}/report"},
	"fail":       {"POST", "/api-tests/runner/{run_id}/fail"},
}

func init() {
	for _, route := range APITestRoutes {
		UsedRoutes = append(UsedRoutes, route)
	}
}

// APITests keeps feature routes in the same verified contract as the existing client.
func (c *Client) APITests(ctx context.Context, action, id string, query url.Values, body any) ([]byte, error) {
	route, ok := APITestRoutes[action]
	if !ok {
		return nil, fmt.Errorf("unknown API test action %q", action)
	}
	for _, key := range []string{"suite_id", "run_id", "job_id"} {
		route.Path = strings.ReplaceAll(route.Path, "{"+key+"}", url.PathEscape(id))
	}
	return c.do(ctx, route, "", query, body, nil)
}

func (c *Client) FailAPITest(ctx context.Context, id, token string) error {
	route := APITestRoutes["fail"]
	u := c.base + strings.ReplaceAll(route.Path, "{run_id}", url.PathEscape(id))
	_, err := c.send(ctx, route, u, map[string]string{"X-Run-Token": token}, nil, nil)
	return err
}

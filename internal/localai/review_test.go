package localai

import (
	"reflect"
	"strings"
	"testing"
)

func TestReviewSignalsPreserveOnlyKnownHeaderNamesAndIssueCategories(t *testing.T) {
	source := `[
		{"check":"security_headers","severity":"medium","confidence":"verified","evidence":{
			"missing":{"strict-transport-security":"private-value","private-header":"private-value"},
			"weak":{"set-cookie":{"observed":"private-cookie","problem":"private-value"}},
			"present":["private-value"]}},
		{"check":"data_exposure","severity":"medium","confidence":"heuristic","evidence":{"issue":"undeclared","fields":["private-field"]}},
		{"check":"data_exposure","severity":"medium","confidence":"heuristic","evidence":{"issue":"private-field"}},
		{"check":"some_other_check","severity":"medium","evidence":{"missing":["private-value"]}}
	]`
	findings, err := ReadFindings(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	want := &FindingSignals{MissingHeaders: []string{"strict-transport-security"}, WeakHeaders: []string{"set-cookie"}}
	if len(findings) != 4 || !reflect.DeepEqual(findings[0].Signals, want) ||
		findings[1].Signals == nil || findings[1].Signals.Issue != "undeclared" ||
		findings[2].Signals != nil || findings[3].Signals != nil {
		t.Fatalf("unexpected signals: %#v", findings)
	}
	prompt, err := Prompt(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(prompt), "private-") {
		t.Fatal("target-supplied evidence leaked into the prompt")
	}
}

func TestRejectRecommendationsThatInventOrRepeatFindingIDs(t *testing.T) {
	findings := []Finding{{ID: "row-1"}, {ID: "row-2"}}
	const first = `{"finding_id":"row-1","why":"why","fix":"fix","regression_test":"test","expected_result":"result","open_question":""}`
	const invented = `{"finding_id":"row-3","why":"why","fix":"fix","regression_test":"test","expected_result":"result","open_question":""}`
	for _, entries := range []string{first + "," + first, first + "," + invented} {
		if _, err := ParseRecommendations([]byte(`{"recommendations":[`+entries+`]}`), findings); err == nil {
			t.Fatalf("accepted invalid finding references: %s", entries)
		}
	}
}

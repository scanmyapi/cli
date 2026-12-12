package commands

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newHelpHarness(t *testing.T) *harness {
	t.Helper()
	srv := httptest.NewServer((&fake{}).handler())
	t.Cleanup(srv.Close)
	return newHarness(t, srv, "", false)
}

func TestRunHelpListsThePassesAndExitsZero(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("run", "-h"); got != ExitOK {
		t.Fatalf("exit = %d, want %d; stderr = %q", got, ExitOK, h.errOut.String())
	}
	out := h.out.String()
	if !strings.Contains(out, "--writes") || !strings.Contains(out, "change target data") {
		t.Fatalf("help should describe --writes:\n%s", out)
	}
	if !strings.Contains(out, "Changes can persist") || !strings.Contains(out, "staging") {
		t.Errorf("help should warn about persistent writes and recommend staging:\n%s", out)
	}
	if !strings.Contains(out, "--llm") || !strings.Contains(out, "no prompt checks") ||
		!strings.Contains(out, "separate cap") || !strings.Contains(out, "target owner's model account") {
		t.Errorf("help should explain LLM availability and billing:\n%s", out)
	}
	if !strings.Contains(out, "advanced passes (also enabled by levels where applicable):") {
		t.Errorf("the passes should have their own group:\n%s", out)
	}
	if h.errOut.Len() != 0 {
		t.Errorf("help must go to stdout, stderr = %q", h.errOut.String())
	}
}

func TestHelpForACommandPrintsItsFlags(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("help", "findings"); got != ExitOK {
		t.Fatalf("exit = %d, want %d; stderr = %q", got, ExitOK, h.errOut.String())
	}
	if out := h.out.String(); !strings.Contains(out, "--min-severity") {
		t.Fatalf("help findings should list --min-severity:\n%s", out)
	}
}

func TestSubcommandHelp(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("scans", "-h"); got != ExitOK {
		t.Fatalf("scans -h: exit = %d, want %d", got, ExitOK)
	}
	h = newHelpHarness(t)
	if got := h.run("scans", "list", "-h"); got != ExitOK {
		t.Fatalf("scans list -h: exit = %d, want %d", got, ExitOK)
	}
	if out := h.out.String(); !strings.Contains(out, "--json") {
		t.Fatalf("scans list -h should list --json:\n%s", out)
	}
}

func TestNestedHelpMatchesDirectHelpWithoutServerRequests(t *testing.T) {
	for _, root := range completionRoots {
		for _, sub := range root.subs {
			t.Run(root.name+"/"+sub, func(t *testing.T) {
				f := &fake{}
				srv := httptest.NewServer(f.handler())
				defer srv.Close()
				h := newHarness(t, srv, "", false)
				if got := h.run("help", root.name, sub); got != ExitOK {
					t.Fatalf("nested help: exit = %d; stderr = %q", got, h.errOut.String())
				}
				nested := h.out.String()
				name := root.name
				if canonical, ok := commandAliases[name]; ok {
					name = canonical // an alias shows the documented spelling
				}
				if !strings.HasPrefix(nested, "scanmyapi "+name+" "+sub+" ") {
					t.Fatalf("help should name the requested subcommand:\n%s", nested)
				}
				h.out.Reset()
				h.errOut.Reset()
				if got := h.run(root.name, sub, "--help"); got != ExitOK {
					t.Fatalf("direct help: exit = %d; stderr = %q", got, h.errOut.String())
				}
				if direct := h.out.String(); direct != nested {
					t.Fatalf("help forms differ:\nnested:\n%s\ndirect:\n%s", nested, direct)
				}
				if len(f.requests) != 0 {
					t.Fatalf("help must not call the server: %v", f.requests)
				}
			})
		}
	}
}

func TestNestedHelpRejectsUnknownOrExtraArguments(t *testing.T) {
	for _, args := range [][]string{
		{"help", "scans", "nope"},
		{"help", "scans", "list", "extra"},
		{"help", "target", "extra"},
		{"help", "login", "--no-key"},
	} {
		h := newHelpHarness(t)
		if got := h.run(args...); got != ExitUsage {
			t.Fatalf("%v: exit = %d; stderr = %q", args, got, h.errOut.String())
		}
	}
}

func TestSubcommandFlagErrorPointsToItsOwnHelp(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("scans", "list", "--bogus"); got != ExitUsage {
		t.Fatalf("exit = %d; stderr = %q", got, h.errOut.String())
	}
	if !strings.Contains(h.errOut.String(), "scanmyapi help scans list") {
		t.Fatalf("error should link to the subcommand's flags: %q", h.errOut.String())
	}
}

func TestHelpForAnUnknownCommandIsAUsageError(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("help", "nope"); got != ExitUsage {
		t.Fatalf("exit = %d, want %d", got, ExitUsage)
	}
}

func TestVersionIsPrintedByEverySpelling(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		h := newHelpHarness(t)
		if got := h.run(args...); got != ExitOK {
			t.Fatalf("%v: exit = %d, want %d", args, got, ExitOK)
		}
		if out := h.out.String(); !strings.Contains(out, "scanmyapi dev") {
			t.Fatalf("%v: out = %q, want the version", args, out)
		}
	}
}

func TestStatusPrintsTheCLIVersionFirst(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("status"); got != ExitOK {
		t.Fatalf("exit = %d, want %d; stderr = %q", got, ExitOK, h.errOut.String())
	}
	if out := h.out.String(); !strings.HasPrefix(out, "cli: "+Version+"\n") {
		t.Fatalf("status should print the CLI version first, out = %q", out)
	}
}

func TestAnUnknownFlagIsAUsageErrorWithoutTheFlagList(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("run", "--bogus", "s1"); got != ExitUsage {
		t.Fatalf("exit = %d, want %d", got, ExitUsage)
	}
	errOut := h.errOut.String()
	if strings.Contains(errOut, "--writes") {
		t.Fatalf("an unknown flag must not dump the flag list:\n%s", errOut)
	}
	if !strings.Contains(errOut, "flag provided but not defined") ||
		!strings.Contains(errOut, "scanmyapi help run") {
		t.Fatalf("stderr should name the error and where the usage is:\n%s", errOut)
	}
}

func TestEveryPassHasHelpTextAndNoStaleEntry(t *testing.T) {
	for name := range RunFlags {
		if PassHelp[name] == "" {
			t.Errorf("pass %q has no PassHelp entry", name)
		}
	}
	for name := range PassHelp {
		if _, ok := RunFlags[name]; !ok {
			t.Errorf("PassHelp has an entry for %q, which is not a pass flag", name)
		}
	}
}

// The top-level command list is generated from commandDocs in helpGroups
// order; every line it names must be a real command (it once kept advertising
// `schedule` after the command was gone), and every command must be listed.
func TestTopLevelHelpNamesOnlyRealCommands(t *testing.T) {
	text := fullHelpText()
	start := strings.Index(text, "\ncommands:\n")
	end := strings.Index(text, "\nenvironment:")
	if start < 0 || end < start {
		t.Fatal("the full help should have a commands: block followed by environment:")
	}
	var names []string
	for _, line := range strings.Split(text[start+len("\ncommands:\n"):end], "\n") {
		// A command line is indented two spaces; synopses are deeper and group
		// headings are not indented.
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		names = append(names, strings.Fields(line)[0])
	}
	listed := map[string]bool{}
	for _, name := range names {
		listed[name] = true
		h := newHelpHarness(t)
		if got := h.run("help", name); got != ExitOK {
			t.Errorf("the help lists %q, but `scanmyapi help %s` exits %d: %s",
				name, name, got, h.errOut.String())
		}
	}
	for _, root := range completionRoots {
		if !listed[root.name] {
			t.Errorf("command %q is missing from the help's command list", root.name)
		}
	}
	if len(names) != len(completionRoots) {
		t.Errorf("the help lists %d commands, completion knows %d: %v", len(names), len(completionRoots), names)
	}
}

func TestHelpPrintsTheFullGroupedList(t *testing.T) {
	h := newHelpHarness(t)
	if got := h.run("help"); got != ExitOK {
		t.Fatalf("exit = %d", got)
	}
	out := h.out.String()
	for _, want := range []string{"set up:\n", "results:\n", "more:\n", "  findings [ID]", "  retest [SCAN] FINDING"} {
		if !strings.Contains(out, want) {
			t.Errorf("help is missing %q:\n%s", want, out)
		}
	}
	h = newHelpHarness(t)
	if got := h.run("-h"); got != ExitOK || h.out.String() != out {
		t.Errorf("-h should print the same full help (exit %d)", got)
	}
}

func TestAnUnknownCommandSuggestsTheNearestOne(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string // "" means no suggestion
	}{
		{[]string{"findngs"}, `did you mean "findings"?`},
		{[]string{"doctr"}, `did you mean "doctor"?`},
		{[]string{"help", "covrage"}, `did you mean "coverage"?`},
		{[]string{"scans", "lst"}, `did you mean "list"?`},
		{[]string{"domains", "verfy", "x"}, `did you mean "verify"?`},
		{[]string{"cred", "ad"}, `did you mean "add"?`},
		{[]string{"help", "runs", "trce"}, `did you mean "trace"?`},
		{[]string{"frobnicate"}, ""},
		{[]string{"qx"}, ""},
	} {
		h := newHelpHarness(t)
		if got := h.run(tc.args...); got != ExitUsage {
			t.Errorf("%v: exit = %d, want %d", tc.args, got, ExitUsage)
			continue
		}
		errOut := h.errOut.String()
		if tc.want == "" {
			if strings.Contains(errOut, "did you mean") {
				t.Errorf("%v: a far miss must not suggest: %s", tc.args, errOut)
			}
			continue
		}
		if !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: want %s, got %s", tc.args, tc.want, errOut)
		}
	}
}

func TestEditDistance(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{{"", "abc", 3}, {"findngs", "findings", 1}, {"kitten", "sitting", 3}, {"run", "run", 0}} {
		if got := editDistance(tc.a, tc.b); got != tc.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// The README's Commands table is a hand-written mirror of the CLI: every
// command must have a row there.
func TestReadmeCommandsTableListsEveryCommand(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)
	start := strings.Index(readme, "\n## Commands\n")
	if start < 0 {
		t.Fatal("README.md has no ## Commands section")
	}
	section := readme[start+1:]
	if end := strings.Index(section[3:], "\n## "); end >= 0 {
		section = section[:end+3]
	}
	var cells []string
	for _, line := range strings.Split(section, "\n") {
		if strings.HasPrefix(line, "| `") {
			cells = append(cells, strings.SplitN(line[1:], " | ", 2)[0])
		}
	}
	first := strings.Join(cells, "\n")
	for _, root := range completionRoots {
		if !strings.Contains(first, "`"+root.name+" ") && !strings.Contains(first, "`"+root.name+"`") {
			t.Errorf("README.md's Commands table has no row for %q", root.name)
		}
	}
}

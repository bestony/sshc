package manpages

import "testing"

func TestLintRoffCatchesDefects(t *testing.T) {
	bad := []byte(".nh\n.TH \"sshc\" \"1\" \"Dec 2026\" \"sshc\" \"Manual\"\n\n.SH NAME\nsshc - demo.\n.PP\n.SH DESCRIPTION\nFirst sentence. Second sentence.\n")
	issues := LintRoff(bad)
	if len(issues) < 4 {
		t.Fatalf("expected multiple lint issues, got %v", issues)
	}
}

package hosts

import (
	"errors"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindPhysicalDefinitions(t *testing.T) {
	dir := t.TempDir()
	for p, s := range map[string]string{"config": "Include child\nInclude child\nHost shared\n", "child": "Host unique\nHost shared\n"} {
		if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tree, e := sc.LoadFile(filepath.Join(dir, "config"), sc.WithSSHDir(dir))
	if e != nil {
		t.Fatal(e)
	}
	c := Index(tree)
	if _, err := c.Find("unique"); err != nil {
		t.Fatal(err)
	}
	for alias, code := range map[string]string{"missing": "host_not_found", "shared": "ambiguous_host"} {
		_, err := c.Find(alias)
		var he *Error
		if !errors.As(err, &he) || he.Code != code {
			t.Fatal(err)
		}
		if alias == "shared" && (!strings.Contains(he.Detail, "config:3") || !strings.Contains(he.Detail, "child:2")) {
			t.Fatal(he)
		}
	}
}

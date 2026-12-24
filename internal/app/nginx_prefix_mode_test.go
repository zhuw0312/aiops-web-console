package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNginxInstallSetsOnlyPrefixMode(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "nginx")
	run := func(path string) ([]byte, error) {
		return exec.Command("bash", "-c", "set -eu\numask 077\n"+nginxPrefixMode(path)).CombinedOutput()
	}
	checkMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Fatalf("%s mode %04o, want %04o", path, got, want)
		}
	}
	if out, err := run(prefix); err != nil {
		t.Fatalf("new prefix: %v: %s", err, out)
	}
	checkMode(prefix, 0755)
	if err := os.Chmod(prefix, 0700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(prefix, "conf")
	if err := os.Mkdir(conf, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(conf, "test.key")
	if err := os.WriteFile(key, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(prefix); err != nil {
		t.Fatalf("existing prefix: %v: %s", err, out)
	}
	checkMode(prefix, 0755)
	checkMode(conf, 0700)
	checkMode(key, 0600)
	link := prefix + "-link"
	if err := os.Symlink(conf, link); err != nil {
		t.Fatal(err)
	}
	if out, err := run(link); err == nil {
		t.Fatalf("must reject symlink: %s", out)
	}
	checkMode(conf, 0700)
	if got := nginxInstallOnlyScript(Task{}); strings.Count(got, "chmod 0755 -- '/usr/local/nginx'") != 2 {
		t.Fatal("expected the deployment to set the top-level mode before and after the build")
	}
	parse := exec.Command("bash", "-n")
	parse.Stdin = strings.NewReader(nginxInstallOnlyScript(Task{}))
	if out, err := parse.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

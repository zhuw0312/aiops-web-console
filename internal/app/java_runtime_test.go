package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJavaRuntimeSelection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		minimum int
		want    string
	}{
		{"reuse-java8-for-zookeeper", "1.8.0_371", 8, "reuse"},
		{"reuse-java17-for-nacos", "17.0.21.1", 17, "reuse"},
		{"reject-java8-for-nacos", "1.8.0_371", 17, "install"},
		{"reject-broken-runtime", "invalid", 17, "install"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.ToSlash(t.TempDir())
			if err := os.Mkdir(filepath.Join(home, "bin"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "bin", "java"), []byte("#!/bin/sh\nprintf '%s\\n' 'openjdk version \""+tc.version+"\"' >&2\n"), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("JAVA_HOME", home)
			probe := bashSyntaxCommand(t)
			cmd := exec.Command(probe.Path, "-c", "command() { return 1; }\n"+javaRuntimeCheck("/nonexistent", tc.minimum)+"\nif [ -n \"$selected_java_home\" ]; then printf reuse; else printf install; fi")
			output, err := cmd.CombinedOutput()
			if err != nil || string(output) != tc.want {
				t.Fatalf("selection=%q, want %q; error=%v", output, tc.want, err)
			}
		})
	}
}

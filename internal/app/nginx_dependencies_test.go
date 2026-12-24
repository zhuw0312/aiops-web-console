package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNginxDependenciesRequireConfirmationAndManagedExecution(t *testing.T) {
	if err := validateActionParams("nginx_dependencies_install", TaskParams{}); err == nil {
		t.Fatal("unconfirmed dependency installation accepted")
	}
	if err := validateActionParams("nginx_dependencies_install", TaskParams{DeployConfirmed: true}); err != nil {
		t.Fatal(err)
	}
	spec, err := webTerminalAction(Task{Action: "nginx_dependencies_install"}, Target{}, "dependency-test")
	if err != nil || !spec.Managed {
		t.Fatalf("dependency install must be managed: %v", err)
	}
	if strings.Contains(nginxPreflightScript(), "install -y") || strings.Contains(nginxPreflightScript(), "epel-release") || strings.Contains(spec.Command, "systemctl") {
		t.Fatal("preflight installs packages or dependency action changes services")
	}
}

func TestNginxDependenciesInstallOnlyMissingAndRecheck(t *testing.T) {
	for _, scenario := range []string{"missing", "installed", "failure", "epel-missing", "epel-failure"} {
		t.Run(scenario, func(t *testing.T) {
			root := filepath.ToSlash(t.TempDir())
			t.Setenv("DEPENDENCY_TEST_DIR", root)
			t.Setenv("DEPENDENCY_SCENARIO", scenario)
			for name, source := range map[string]string{
				"id":  "#!/bin/sh\necho 0\n",
				"rpm": "#!/bin/sh\ncase \"$DEPENDENCY_SCENARIO\" in\nepel-*) if [ \"$2\" = epel-release ]; then test -f \"$DEPENDENCY_TEST_DIR/epel\"; exit $?; fi;;\nesac\nif [ \"$2\" = pcre-devel ] && [ \"$DEPENDENCY_SCENARIO\" != installed ] && [ ! -f \"$DEPENDENCY_TEST_DIR/installed\" ]; then exit 1; fi\nexit 0\n",
				"dnf": "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$DEPENDENCY_TEST_DIR/arguments\"\nif [ \"$2\" = epel-release ]; then [ \"$DEPENDENCY_SCENARIO\" != epel-failure ] || exit 1; touch \"$DEPENDENCY_TEST_DIR/epel\"; exit 0; fi\nif [ \"$DEPENDENCY_SCENARIO\" = epel-missing ] && [ ! -f \"$DEPENDENCY_TEST_DIR/epel\" ]; then exit 1; fi\nif [ \"$DEPENDENCY_SCENARIO\" = failure ]; then exit 1; fi\ntouch \"$DEPENDENCY_TEST_DIR/installed\"\n",
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0755); err != nil {
					t.Fatal(err)
				}
			}
			probe := bashSyntaxCommand(t)
			cmd := exec.Command(probe.Path, "-c", "export PATH="+shellQuote(root)+":$PATH\n"+nginxDependencyInstallScript())
			output, err := cmd.CombinedOutput()
			if (err != nil) != (scenario == "failure" || scenario == "epel-failure") {
				t.Fatalf("unexpected installation result: %v\n%s", err, output)
			}
			args, readErr := os.ReadFile(filepath.Join(root, "arguments"))
			if scenario == "installed" {
				if !os.IsNotExist(readErr) {
					t.Fatal("package manager called despite installed dependencies")
				}
			} else if strings.HasPrefix(scenario, "epel-") {
				want := "install\nepel-release\n-y\n"
				if scenario == "epel-missing" {
					want += "install\n-y\npcre-devel\n"
				} else if !strings.Contains(string(output), "unable to install epel-release") {
					t.Fatalf("missing repository-specific error: %s", output)
				}
				if readErr != nil || string(args) != want {
					t.Fatalf("incorrect EPEL/install ordering: %q %v", args, readErr)
				}
			} else if readErr != nil || string(args) != "install\n-y\npcre-devel\n" {
				t.Fatalf("wrong package manager arguments: %q %v", args, readErr)
			}
		})
	}
}

func TestNginxUnconfiguredGeoIPIsNotProbedOrInstalled(t *testing.T) {
	for _, script := range []string{nginxDependencyCheckScript(), nginxDependencyInstallScript()} {
		if strings.Contains(strings.ToLower(script), "geoip") {
			t.Fatal("GeoIP is not enabled by our Tengine build and must not be probed or installed")
		}
	}
}

func TestNginxPCREPackageSelectionAndInstall(t *testing.T) {
	for _, tc := range []struct{ name, macro, osRelease, runtime, development, zlib string }{
		{"rocky10", "10", "ID=rocky\nVERSION_ID=\"10.2\"\n", "pcre2", "pcre2-devel", "zlib-ng-compat-devel"},
		{"rocky10-without-rpm-macro", "", "ID=rocky\nVERSION_ID=\"10.2\"\n", "pcre2", "pcre2-devel", "zlib-ng-compat-devel"},
		{"rocky9", "9", "ID=rocky\nVERSION_ID=\"9.7\"\n", "pcre", "pcre-devel", "zlib-devel"},
		{"legacy-el", "7", "ID=centos\nVERSION_ID=\"7\"\n", "pcre", "pcre-devel", "zlib-devel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			osRelease := filepath.Join(root, "os-release")
			if err := os.WriteFile(osRelease, []byte(tc.osRelease), 0644); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PCRE_TEST_ROOT", root)
			t.Setenv("PCRE_TEST_MAJOR", tc.macro)
			t.Setenv("PCRE_TEST_RUNTIME", tc.runtime)
			t.Setenv("PCRE_TEST_DEVELOPMENT", tc.development)
			t.Setenv("NGINX_TEST_ZLIB", tc.zlib)
			for name, body := range map[string]string{
				"id": "#!/bin/sh\nprintf '0\\n'\n",
				"rpm": `#!/bin/sh
if [ "$1" = --eval ]; then printf '%s\n' "$PCRE_TEST_MAJOR"; exit 0; fi
case "$2" in
  pcre|pcre-devel|pcre2|pcre2-devel|zlib-devel|zlib-ng-compat-devel)
    [ "$2" = "$PCRE_TEST_RUNTIME" ] || [ "$2" = "$PCRE_TEST_DEVELOPMENT" ] || [ "$2" = "$NGINX_TEST_ZLIB" ] || exit 1
    test -f "$PCRE_TEST_ROOT/installed"; exit $? ;;
esac
exit 0
`,
				"dnf": `#!/bin/sh
printf '%s\n' "$@" > "$PCRE_TEST_ROOT/arguments"
[ "$1" = install ] && [ "$2" = -y ] && [ "$3" = "$PCRE_TEST_RUNTIME" ] && [ "$4" = "$PCRE_TEST_DEVELOPMENT" ] && [ "$5" = "$NGINX_TEST_ZLIB" ] || exit 1
touch "$PCRE_TEST_ROOT/installed"
`,
			} {
				if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0755); err != nil {
					t.Fatal(err)
				}
			}
			run := func(text string) ([]byte, error) {
				text = strings.ReplaceAll(text, "/etc/os-release", shellQuote(osRelease))
				return exec.Command(bashSyntaxCommand(t).Path, "-c", "export PATH="+shellQuote(root)+":$PATH\n"+text).CombinedOutput()
			}
			pre, err := run(nginxDependencyCheckScript())
			if err != nil || (!strings.Contains(string(pre), "rpm package: "+tc.development+" ") || !strings.Contains(string(pre), "rpm package: "+tc.zlib+" ")) {
				t.Fatalf("wrong preflight: %v %s", err, pre)
			}
			if _, err := os.Stat(filepath.Join(root, "arguments")); !os.IsNotExist(err) {
				t.Fatal("preflight installed packages")
			}
			out, err := run(nginxDependencyInstallScript())
			if err != nil || !strings.Contains(string(out), "installed and verified") {
				t.Fatalf("install: %v %s", err, out)
			}
			args, err := os.ReadFile(filepath.Join(root, "arguments"))
			if err != nil || string(args) != "install\n-y\n"+tc.runtime+"\n"+tc.development+"\n"+tc.zlib+"\n" {
				t.Fatalf("bad DNF call: %v %q", err, args)
			}
			// Simulate the next run after the canonical release-specific packages are installed.
			if err := os.Remove(filepath.Join(root, "arguments")); err != nil {
				t.Fatal(err)
			}
			if again, err := run(nginxDependencyInstallScript()); err != nil || !strings.Contains(string(again), "already installed") {
				t.Fatalf("second install should be a no-op: %v %s", err, again)
			}
			if _, err := os.Stat(filepath.Join(root, "arguments")); !os.IsNotExist(err) {
				t.Fatal("DNF called despite canonical packages already being installed")
			}
			formal := nginxInstallOnlyScript(Task{})
			if !strings.Contains(formal, nginxBuildLibraryPackagesScript()) || !strings.Contains(formal, "for required_pkg in openssl-devel \"${nginx_pcre_packages[1]}\" \"$nginx_zlib_devel\"") {
				t.Fatal("formal install does not use the shared selection")
			}
			syntax := exec.Command(bashSyntaxCommand(t).Path, "-n")
			syntax.Stdin = strings.NewReader(formal)
			if out, err := syntax.CombinedOutput(); err != nil {
				t.Fatalf("formal script syntax: %v %s", err, out)
			}
		})
	}
}

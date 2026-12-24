package app

import (
	"os/exec"
	"testing"
)

// Parse deployment scripts with native Linux Bash. Never skip script validation.
func bashSyntaxCommand(t *testing.T) *exec.Cmd {
	t.Helper()
	path, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal("Bash is required to validate deployment scripts on Linux")
	}
	return exec.Command(path, "-n")
}

package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestZooKeeperLoginJavaProfileInFreshShell(t *testing.T) {
	base := t.TempDir()
	profileDir := filepath.Join(base, "profiles")
	home := filepath.Join(base, "jdk")
	other := filepath.Join(base, "existing-jdk")
	for path, version := range map[string]string{home: "selected-java", other: "existing-java"} {
		bin := filepath.Join(path, "bin")
		if err := os.MkdirAll(bin, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, "java"), []byte("#!/bin/sh\necho "+version+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	install := exec.Command("bash", "-c", "set -eu\n"+javaLoginEnvironment(profileDir))
	install.Env = []string{"PATH=/usr/bin:/bin", "JAVA_HOME=" + home}
	// Write and replace our own profile without appending duplicate entries.
	for i := 0; i < 2; i++ {
		cmd := exec.Command(install.Path, install.Args[1:]...)
		cmd.Env = install.Env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	profile := filepath.Join(profileDir, "aiops-zookeeper-java.sh")
	for _, variant := range []struct{ injected, wantHome, wantVersion string }{
		{"", home, "selected-java"},
		{other, other, "existing-java"},
	} {
		cmd := exec.Command("bash", "-c", `set -eu; . "$1"; . "$1"; printf '%s\n' "$JAVA_HOME" "$PATH"; java -version`, "_", profile)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "JAVA_HOME=" + variant.injected}
		out, err := cmd.CombinedOutput()
		want := variant.wantHome + "\n" + variant.wantHome + "/bin:/usr/bin:/bin\n" + variant.wantVersion + "\n"
		if err != nil || string(out) != want {
			t.Fatalf("fresh shell output %q, want %q (err=%v)", out, want, err)
		}
	}
	if got := zookeeperDeployScript(Task{}, Target{}); !strings.Contains(got, "aiops-zookeeper-java.sh") || !strings.Contains(got, "/etc/sysconfig/aiops-zookeeper-java") {
		t.Fatal("ZooKeeper deployment must configure both login shell and systemd environments")
	}
}

func TestRedisManagedLayoutAcrossPlanDeployAndApply(t *testing.T) {
	target := Target{TargetIP: "192.0.2.10", Ordinal: 1}
	task := Task{Action: "redis_plan", Targets: []Target{target}}
	plan := renderDeploymentPlan(task)
	for _, sample := range []struct{ name, text string }{
		{"plan", plan},
		{"deploy", scriptWithDecodedTemplates(t, redisDeployScript(task, target))},
		{"apply", scriptWithDecodedTemplates(t, configApplyScript(task, target, "redis"))},
	} {
		if !strings.Contains(sample.text, "/data/redis/redis.conf") || strings.Contains(sample.text, "/etc/redis/redis.conf") {
			t.Fatalf("%s does not use the new Redis config path", sample.name)
		}
	}
	defaults := defaultTemplateDefinitions()
	conf := templateKey("redis", "redis.conf")
	service := templateKey("redis", "redis.service")
	oldUnit := strings.ReplaceAll(defaults[service].Default, "/data/redis/redis.conf", "/etc/redis/redis.conf")
	task.Templates = map[string]string{service: oldUnit}
	_, rendered, err := renderedMiddlewareFiles(task, target, "redis")
	if err != nil || !strings.Contains(rendered[service], "/data/redis/redis.conf") || strings.Contains(rendered[service], "/etc/redis/redis.conf") {
		t.Fatalf("legacy unit not normalized: %v", err)
	}
	for _, override := range []string{
		strings.ReplaceAll(defaults[conf].Default, "dir /data/redis", "dir /var/lib/redis"),
		defaults[conf].Default + "\ndir /data/redis",
		defaults[conf].Default + "\ninclude /tmp/other.conf",
	} {
		task.Templates[conf] = override
		if _, _, err := renderedMiddlewareFiles(task, target, "redis"); err == nil {
			t.Fatal("unsafe Redis data directory override accepted")
		}
	}
}

func TestZooKeeperAndRedisDeploymentScriptsParse(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.10", Ordinal: 1}, {TargetIP: "192.0.2.11", Ordinal: 2}, {TargetIP: "192.0.2.12", Ordinal: 3}}
	task := Task{Targets: targets}
	for name, script := range map[string]string{
		"zookeeper deployment": zookeeperDeployScript(task, targets[0]),
		"redis deployment":     redisDeployScript(task, targets[0]),
		"redis config apply":   configApplyScript(task, targets[0], "redis"),
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

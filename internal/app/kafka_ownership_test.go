package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const kafkaConsoleUnit = "[Unit]\nDescription=Release system Kafka broker\n\n[Service]\nExecStart=" + kafkaManagedExecStart + "server.properties\n"

func kafkaLayoutFor(dir string) kafkaHostLayout {
	return kafkaHostLayout{
		unitFiles: []string{filepath.ToSlash(filepath.Join(dir, "kafka.service"))},
		marker:    filepath.ToSlash(filepath.Join(dir, "kafka", ".aiops-managed-install")),
		owned:     []string{filepath.ToSlash(filepath.Join(dir, "kafka")), filepath.ToSlash(filepath.Join(dir, "kafka-logs"))},
	}
}

func runKafkaHostScript(t *testing.T, script string, env map[string]string) (string, error) {
	t.Helper()
	probe := bashSyntaxCommand(t)
	cmd := exec.Command(probe.Path, "-c", "systemctl() { return 1; }\n"+script)
	cmd.Env = append(os.Environ(), "KAFKA_TEST_BLOCKED_ZK=", "KAFKA_TEST_OCCUPIED=")
	for name, value := range env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestKafkaOwnershipCheckClassifiesExistingInstallations(t *testing.T) {
	write := func(path, content string, dir bool) func(string) {
		return func(root string) {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, path)), 0755); err != nil {
				t.Fatal(err)
			}
			if dir {
				if err := os.MkdirAll(filepath.Join(root, path), 0755); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := os.WriteFile(filepath.Join(root, path), []byte(content), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		prepare func(string)
		want    string
	}{
		{"absent", func(string) {}, "absent"},
		{"console marker", write("kafka/.aiops-managed-install", "installing\n", false), "ours"},
		{"console unit", write("kafka.service", kafkaConsoleUnit, false), "ours"},
		{"foreign unit", write("kafka.service", "[Service]\nExecStart=/opt/kafka/bin/kafka-server-start.sh /opt/kafka/config/server.properties\n", false), "foreign"},
		{"foreign data", write("kafka-logs", "", true), "foreign"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.prepare(root)
			output, err := runKafkaHostScript(t, kafkaOwnershipCheck(kafkaLayoutFor(root))+`printf 'ownership=%s\n' "$kafka_ownership"`, nil)
			if err != nil || !strings.Contains(output, "ownership="+tc.want) {
				t.Fatalf("ownership = %q (%v), want %s", strings.TrimSpace(output), err, tc.want)
			}
		})
	}
}

func TestKafkaPreflightOnlyAcceptsAnInstallationMadeByThisConsole(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.21"}, {TargetIP: "192.0.2.22"}, {TargetIP: "192.0.2.23"}}
	stubs := `id() { echo 0; }
flock() { echo 'unexpected flock' >&2; return 99; }
systemctl() { [ "$1" = cat ] || exit 99; return 1; }
ss() { echo LISTEN; return 0; }
timeout() { true; }
`
	for _, tc := range []struct {
		name, unit, want string
		fails            bool
	}{
		{"console-installed", kafkaConsoleUnit, "[info] TCP 9092 is used by the Kafka broker installed by this console", false},
		{"foreign", "[Service]\nExecStart=/opt/kafka/bin/kafka-server-start.sh /opt/kafka/config/server.properties\n", "[error] existing Kafka installation or data at", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "kafka.service"), []byte(tc.unit), 0644); err != nil {
				t.Fatal(err)
			}
			probe := bashSyntaxCommand(t)
			cmd := exec.Command(probe.Path, "-c", stubs+kafkaPreflightScriptForLayout(targets, kafkaLayoutFor(root)))
			output, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails || !strings.Contains(string(output), tc.want) {
				t.Fatalf("preflight error=%v, output=%s, want %s", err, output, tc.want)
			}
		})
	}
}

func TestKafkaDeploymentKeepsConsoleInstalledNodesAndRefusesForeignOnes(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.21", Ordinal: 1}, {TargetIP: "192.0.2.22", Ordinal: 2}, {TargetIP: "192.0.2.23", Ordinal: 3}}
	script := kafkaDeployScript(Task{Action: "kafka_deploy", Targets: targets, RetryOfTaskID: "earlier"}, targets[0])
	keep := strings.Index(script, `if [ "$kafka_ownership" = ours ]; then`)
	download := strings.Index(script, "download_file "+kafkaArchive)
	move := strings.Index(script, "mv -T \"$stage\" /usr/local/kafka")
	for _, forbidden := range []string{"rm -rf -- /usr/local/kafka", "systemctl stop kafka"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("deployment must never remove an existing installation: %q", forbidden)
		}
	}
	if keep < 0 || download < keep || move < keep || !strings.Contains(script, "keeping the existing installation and data") {
		t.Fatal("a console-installed node must skip download and installation")
	}
	if !strings.Contains(script, "refusing to overwrite it") {
		t.Fatal("a foreign installation must still be refused")
	}
	if !strings.Contains(script, "printf '%s\\n' 'installing' > \"$stage/.aiops-managed-install\"") {
		t.Fatal("a fresh installation must be marked before it becomes visible")
	}
}

func TestKafkaOwnershipFingerprintMatchesTheServiceTemplate(t *testing.T) {
	service := defaultTemplateDefinitions()[templateKey("kafka", "kafka.service")].Default
	if !strings.Contains(service, "ExecStart="+kafkaManagedExecStart) {
		t.Fatalf("the Kafka service template no longer starts with %q", kafkaManagedExecStart)
	}
}

package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestKafkaDeploymentTargetsRequireExactlyThreeDistinctHosts(t *testing.T) {
	release := []string{"192.0.2.21", "192.0.2.22", "192.0.2.23"}
	for _, tc := range []struct {
		name  string
		hosts []string
		allow bool
	}{
		{"release", release, true},
		{"another-release-cluster", []string{"192.0.2.31", "192.0.2.32", "192.0.2.33"}, true},
		{"loopback", []string{"127.0.0.1", release[1], release[2]}, false},
		{"missing", release[:2], false},
		{"too-many", []string{release[0], release[1], release[2], "192.0.2.24"}, false},
		{"duplicate", []string{release[0], release[0], release[2]}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var targets []Target
			for _, host := range tc.hosts {
				targets = append(targets, Target{TargetIP: host})
			}
			for _, action := range []string{"kafka_plan", "kafka_preflight", "kafka_deploy"} {
				allowed := validateActionTargets(action, targets) == nil
				if allowed != tc.allow {
					t.Fatalf("%s allowed = %v, want %v", action, allowed, tc.allow)
				}
			}
		})
	}
}

func TestKafkaDeploymentUsesReleaseEnsembleInZooKeeperMode(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.21", Ordinal: 1}, {TargetIP: "192.0.2.22", Ordinal: 2}, {TargetIP: "192.0.2.23", Ordinal: 3}}
	task := Task{Action: "kafka_deploy", Targets: targets, Params: TaskParams{PackageURLs: map[string][]string{"kafka": {"https://mirror.example/kafka.tar.gz?source=mirror&version=3.9.2"}}}}
	spec, err := webTerminalAction(task, targets[1], "kafka-test")
	if err != nil || !spec.Managed {
		t.Fatalf("managed deployment unavailable: %v", err)
	}
	script := scriptWithDecodedTemplates(t, spec.Command)
	for _, want := range []string{
		"broker.id=2", "advertised.listeners=PLAINTEXT://192.0.2.22:9092",
		"zookeeper.connect=192.0.2.21:2181,192.0.2.22:2181,192.0.2.23:2181",
		"'https://mirror.example/kafka.tar.gz?source=mirror&version=3.9.2'",
		"log.dirs=/data/kafka-logs", "num.partitions=3", "log.retention.hours=168",
		"offsets.topic.replication.factor=3", "transaction.state.log.min.isr=2",
		"User=root", "Group=root", "/usr/local/kafka/config/server.properties",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
	for _, forbidden := range []string{"kafka-storage.sh", "systemctl enable --now kafka", "mkfs.xfs", "/data/zookeeper", "aiops-server.properties", "User=kafka", "useradd "} {
		if strings.Contains(script, forbidden) {
			t.Errorf("unexpected action in install-only script: %q", forbidden)
		}
	}
	if validateActionParams("kafka_deploy", TaskParams{}) == nil {
		t.Fatal("unconfirmed deployment was accepted")
	}
	task.Params.StartService = true
	spec, err = webTerminalAction(task, targets[1], "kafka-test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(spec.Command, "systemctl enable --now kafka") || !strings.Contains(spec.Command, "kafka-broker-api-versions.sh") {
		t.Fatal("start_service did not enable Kafka and check the local broker")
	}
	cmd := bashSyntaxCommand(t)
	cmd.Stdin = strings.NewReader(spec.Command)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("invalid Kafka deployment script: %v\n%s", err, output)
	}
}

func TestKafkaTemplatesAreListedAndDriveDeployment(t *testing.T) {
	store, err := NewTemplateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if names := strings.Join(store.List()["kafka"], ","); names != "kafka.service,server.properties" {
		t.Fatalf("unexpected Kafka templates: %s", names)
	}
	if actionMiddleware("kafka_deploy") != "kafka" {
		t.Fatal("Kafka deployment would ignore customized templates")
	}
	service := defaultTemplateDefinitions()[templateKey("kafka", "kafka.service")].Default
	if _, err := store.Save("kafka", "kafka.service", strings.Replace(service, "User=root", "User=kafka", 1)); err == nil {
		t.Fatal("Kafka service user must stay locked to root")
	}
	if _, err := store.Save("kafka", "server.properties", "broker.id={{KAFKA_BROKER_ID}}\n{{UNKNOWN}}\n"); err == nil {
		t.Fatal("unknown Kafka placeholder accepted")
	}
	properties := defaultTemplateDefinitions()[templateKey("kafka", "server.properties")].Default
	if _, err := store.Save("kafka", "server.properties", strings.Replace(properties, "num.partitions=3", "num.partitions=9", 1)); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.Bundle("kafka")
	if err != nil {
		t.Fatal(err)
	}
	targets := []Target{{TargetIP: "192.0.2.21", Ordinal: 1}, {TargetIP: "192.0.2.22", Ordinal: 2}, {TargetIP: "192.0.2.23", Ordinal: 3}}
	spec, err := webTerminalAction(Task{Action: "kafka_deploy", Targets: targets, Templates: bundle}, targets[1], "kafka-template-test")
	if err != nil {
		t.Fatal(err)
	}
	script := scriptWithDecodedTemplates(t, spec.Command)
	for _, want := range []string{"num.partitions=9", "broker.id=2", "advertised.listeners=PLAINTEXT://192.0.2.22:9092", "User=root"} {
		if !strings.Contains(script, want) {
			t.Errorf("customized Kafka template not rendered, missing %q", want)
		}
	}
}

func TestKafkaPreflightChecksConnectivityPortAndExistingFiles(t *testing.T) {
	targets := []Target{{TargetIP: "192.0.2.21"}, {TargetIP: "192.0.2.22"}, {TargetIP: "192.0.2.23"}}
	for _, tc := range []struct {
		name, blockedPeer, occupied, existing, want string
	}{
		{"ready", "", "", "", "[ok] ZooKeeper TCP 192.0.2.23:2181 is reachable"},
		{"peer-unreachable", "192.0.2.22", "", "", "[error] ZooKeeper TCP 192.0.2.22:2181 is unreachable"},
		{"port-occupied", "", "yes", "", "[error] TCP 9092 is already in use"},
		{"existing-data", "", "", "yes", "[error] existing Kafka installation or data at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KAFKA_TEST_BLOCKED_ZK", tc.blockedPeer)
			t.Setenv("KAFKA_TEST_OCCUPIED", tc.occupied)
			path := filepath.Join(t.TempDir(), "kafka-data")
			if tc.existing != "" {
				if err := os.Mkdir(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			// Stub all host interactions; preflight must not invoke an installer
			// or contact a real ZooKeeper service during this test.
			prefix := `id() { echo 0; }
useradd() { echo 'unexpected useradd' >&2; return 99; }
flock() { echo 'unexpected flock' >&2; return 99; }
systemctl() { [ "$1" = cat ] || exit 99; return 1; }
ss() { if [ "$KAFKA_TEST_OCCUPIED" = yes ]; then echo LISTEN; fi; return 0; }
timeout() { [ "$6" != "$KAFKA_TEST_BLOCKED_ZK" ]; }
`
			probe := bashSyntaxCommand(t)
			cmd := exec.Command(probe.Path, "-c", prefix+kafkaPreflightScriptForPaths(targets, []string{filepath.ToSlash(path)}))
			output, err := cmd.CombinedOutput()
			if (err != nil) != (tc.name != "ready") || !strings.Contains(string(output), tc.want) {
				t.Fatalf("preflight error=%v, output=%s, want %s", err, output, tc.want)
			}
			if count := strings.Count(string(output), "ZooKeeper TCP "); count != 3 {
				t.Fatalf("expected all three ZooKeeper probes, got %d: %s", count, output)
			}
		})
	}
}

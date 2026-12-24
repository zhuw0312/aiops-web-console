package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackageURLsUseDefaultsAndConfiguredMirrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"browser_extension_enabled":true,"web_admin_token":"test-admin","jumpserver_base_url":"https://jump.example.test","package_urls":{"zookeeper":["https://mirror.example/zookeeper.tar.gz"],"redis":["https://mirror.example/redis.tar.gz","https://backup.example/redis.tar.gz"]}}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PackageURLs["zookeeper"]) != 1 || cfg.PackageURLs["zookeeper"][0] != "https://mirror.example/zookeeper.tar.gz" {
		t.Fatalf("configured ZooKeeper URL missing: %#v", cfg.PackageURLs["zookeeper"])
	}
	if len(cfg.PackageURLs["redis"]) != 2 || cfg.PackageURLs["redis"][1] != "https://backup.example/redis.tar.gz" {
		t.Fatalf("configured Redis mirrors missing: %#v", cfg.PackageURLs["redis"])
	}
	if len(cfg.PackageURLs["nacos"]) != 1 {
		t.Fatalf("default package URL missing: %#v", cfg.PackageURLs["nacos"])
	}
}

func TestPackageURLsRejectNonHTTPURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"browser_extension_enabled":true,"web_admin_token":"test-admin","jumpserver_base_url":"https://jump.example.test","package_urls":{"nacos":["file:///tmp/nacos.zip"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigFile(path); err == nil {
		t.Fatal("non-HTTP package URL accepted")
	}
}

func TestRenderPackageURLsReplacesAllConfiguredDownloadSources(t *testing.T) {
	script := "download_file redis-6.2.7.tar.gz \\\n    https://download.redis.io/releases/redis-6.2.7.tar.gz \\\n    https://github.com/redis/redis/archive/refs/tags/6.2.7.tar.gz"
	for _, tc := range []struct {
		name    string
		mirrors []string
		wanted  string
	}{
		{"two-mirrors", []string{"https://mirror.example/redis.tar.gz", "https://backup.example/redis.tar.gz"},
			"download_file redis-6.2.7.tar.gz \\\n    https://mirror.example/redis.tar.gz \\\n    https://backup.example/redis.tar.gz"},
		{"one-mirror", []string{"https://mirror.example/redis.tar.gz"},
			"download_file redis-6.2.7.tar.gz \\\n    https://mirror.example/redis.tar.gz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rendered := renderPackageURLs(script, map[string][]string{"redis": tc.mirrors})
			if !strings.Contains(rendered, tc.wanted) || strings.Contains(rendered, "download.redis.io") || strings.Contains(rendered, "github.com/redis") {
				t.Fatalf("unexpected rendered download sources: %q", rendered)
			}
		})
	}
}

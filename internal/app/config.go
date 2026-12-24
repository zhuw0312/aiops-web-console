package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	PackageURLs                  map[string][]string `json:"package_urls"`
	BrowserExtensionEnabled      bool                `json:"browser_extension_enabled"`
	RemoteLoginEnabled           bool                `json:"remote_login_enabled"`
	RemoteLoginAllowInsecureHTTP bool                `json:"remote_login_allow_insecure_http"`
	RemoteTemplatesWritable      bool                `json:"remote_templates_writable"`
	WebAddr                      string              `json:"web_addr"`
	WebAdminToken                string              `json:"web_admin_token"`
	ConsolePath                  string              `json:"console_path"`
	AllowedCIDRs                 []string            `json:"allowed_cidrs"`
	DataDir                      string              `json:"data_dir"`
	OpsHost                      string              `json:"ops_host"`
	OpsSSHPort                   int                 `json:"ops_ssh_port"`
	OpsSSHUser                   string              `json:"ops_ssh_user"`
	OpsSSHPass                   string              `json:"ops_ssh_password"`
	OpsDeployDir                 string              `json:"ops_deploy_dir"`
	TargetSSHPort                int                 `json:"target_ssh_port"`
	TargetSSHUser                string              `json:"target_ssh_user"`

	JumpServerBaseURL       string `json:"jumpserver_base_url"`
	JumpServerKeyID         string `json:"jumpserver_key_id"`
	JumpServerSecret        string `json:"jumpserver_secret"`
	JumpServerOrgID         string `json:"jumpserver_org_id"`
	JumpServerWebUser       string `json:"jumpserver_web_user"`
	JumpServerWebPass       string `json:"jumpserver_web_password"`
	JumpServerWebCookie     string `json:"jumpserver_web_cookie"`
	BridgeEnabled           bool   `json:"bridge_enabled"`
	BridgeAllowInsecureHTTP bool   `json:"bridge_allow_insecure_http"`
}

func defaultPackageURLs() map[string][]string {
	return map[string][]string{
		"jdk8":              {"https://packages.example.com/jdk-8u371-linux-x64.tar.gz"},
		"zookeeper":         {"https://packages.example.com/apache-zookeeper-3.9.7-bin.tar.gz"},
		"kafka":             {kafkaDefaultURL},
		"jdk17":             {"https://packages.example.com/jdk-17.0.21.1_linux-x64_bin.tar.gz"},
		"nacos":             {"https://github.com/alibaba/nacos/releases/download/3.0.2/nacos-server-3.0.2.zip"},
		"elasticsearch":     {"https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.2.3-linux-x86_64.tar.gz"},
		"logstash":          {"https://artifacts.elastic.co/downloads/logstash/logstash-8.2.3-linux-x86_64.tar.gz"},
		"kibana":            {"https://artifacts.elastic.co/downloads/kibana/kibana-8.2.3-linux-x86_64.tar.gz"},
		"redis":             {"https://download.redis.io/releases/redis-6.2.7.tar.gz", "https://github.com/redis/redis/archive/refs/tags/6.2.7.tar.gz"},
		"consul":            {"https://releases.hashicorp.com/consul/${CONSUL_VERSION}/${CONSUL_ARCHIVE}"},
		"victoria_metrics":  {"https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/${VM_VERSION}/${VM_SERVER_ARCHIVE}"},
		"victoria_utils":    {"https://github.com/VictoriaMetrics/VictoriaMetrics/releases/download/${VM_VERSION}/${VM_UTILS_ARCHIVE}"},
		"blackbox_exporter": {"https://github.com/prometheus/blackbox_exporter/releases/download/v${BLACKBOX_VERSION}/${BLACKBOX_ARCHIVE}"},
		"alertmanager":      {"https://github.com/prometheus/alertmanager/releases/download/v${ALERTMANAGER_VERSION}/${ALERTMANAGER_ARCHIVE}"},
		"tengine":           {"http://tengine.taobao.org/download/tengine-3.1.0.tar.gz"},
	}
}

func mergePackageURLs(configured map[string][]string) map[string][]string {
	merged := defaultPackageURLs()
	for key, values := range configured {
		if len(values) > 0 {
			merged[key] = append([]string(nil), values...)
		}
	}
	return merged
}

func validatePackageURLs(values map[string][]string) error {
	for key, urls := range values {
		if len(urls) == 0 {
			return fmt.Errorf("package_urls.%s must contain at least one URL", key)
		}
		for _, raw := range urls {
			parsed, err := url.Parse(strings.TrimSpace(raw))
			if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				return fmt.Errorf("package_urls.%s contains an invalid URL", key)
			}
		}
	}
	return nil
}

func LoadConfig() (Config, error) {
	return LoadConfigFile("")
}

func LoadConfigFile(path string) (Config, error) {
	cfg := Config{
		WebAddr:       env("AIOPS_WEB_ADDR", "0.0.0.0:18081"),
		WebAdminToken: os.Getenv("AIOPS_WEB_ADMIN_TOKEN"),
		ConsolePath:   os.Getenv("AIOPS_CONSOLE_PATH"),
		AllowedCIDRs:  splitEnvCSV("AIOPS_ALLOWED_CIDRS"),
		DataDir:       env("AIOPS_DATA_DIR", "data"),
		OpsHost:       env("OPS_HOST", "192.0.2.20"),
		OpsSSHPort:    envInt("OPS_SSH_PORT", 22),
		OpsSSHUser:    env("OPS_SSH_USER", "root"),
		OpsSSHPass:    os.Getenv("OPS_SSH_PASSWORD"),
		OpsDeployDir:  env("OPS_DEPLOY_DIR", "/opt/ops-deploy"),
		TargetSSHPort: envInt("TARGET_SSH_PORT", 22),
		TargetSSHUser: env("TARGET_SSH_USER", "root"),

		JumpServerBaseURL:       env("JUMPSERVER_BASE_URL", "https://jumpserver.example.com"),
		JumpServerKeyID:         os.Getenv("JUMPSERVER_KEY_ID"),
		JumpServerSecret:        os.Getenv("JUMPSERVER_SECRET"),
		JumpServerOrgID:         env("JUMPSERVER_ORG_ID", "00000000-0000-0000-0000-000000000002"),
		JumpServerWebUser:       os.Getenv("JUMPSERVER_WEB_USER"),
		JumpServerWebPass:       os.Getenv("JUMPSERVER_WEB_PASSWORD"),
		JumpServerWebCookie:     os.Getenv("JUMPSERVER_WEB_COOKIE"),
		BridgeEnabled:           false,
		BridgeAllowInsecureHTTP: false,
		PackageURLs:             defaultPackageURLs(),
	}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, err
		}
	}
	cfg.PackageURLs = mergePackageURLs(cfg.PackageURLs)
	if err := validatePackageURLs(cfg.PackageURLs); err != nil {
		return cfg, err
	}
	overrideFromEnv(&cfg)
	normalizedPath, err := normalizeConsolePath(cfg.ConsolePath)
	if err != nil {
		return cfg, err
	}
	cfg.ConsolePath = normalizedPath
	if _, err := parseAllowedCIDRs(cfg.AllowedCIDRs); err != nil {
		return cfg, err
	}
	if cfg.RemoteLoginEnabled && cfg.BrowserExtensionEnabled {
		return cfg, errors.New("choose either browser_extension_enabled or remote_login_enabled")
	}
	if cfg.userSessionRequired() {
		if strings.TrimSpace(cfg.WebAdminToken) == "" {
			return cfg, errors.New("web_admin_token is required for remote login, including behind a loopback proxy")
		}
		cfg.JumpServerKeyID, cfg.JumpServerSecret, cfg.JumpServerOrgID = "", "", ""
		cfg.JumpServerWebUser, cfg.JumpServerWebPass, cfg.JumpServerWebCookie = "", "", ""
		cfg.BridgeEnabled = cfg.BrowserExtensionEnabled
	}
	if !cfg.userSessionRequired() && (strings.TrimSpace(cfg.JumpServerKeyID) == "" || strings.TrimSpace(cfg.JumpServerSecret) == "") {
		return cfg, errors.New("JUMPSERVER_KEY_ID and JUMPSERVER_SECRET are required")
	}
	if err := validateJumpServerBaseURL(cfg.JumpServerBaseURL); err != nil {
		return cfg, err
	}
	if adminTokenRequired(cfg.WebAddr) && strings.TrimSpace(cfg.WebAdminToken) == "" {
		return cfg, fmt.Errorf("web_admin_token or AIOPS_WEB_ADMIN_TOKEN is required when web_addr is not loopback: %s", cfg.WebAddr)
	}
	return cfg, nil
}

func (cfg Config) userSessionRequired() bool {
	return cfg.RemoteLoginEnabled || cfg.BrowserExtensionEnabled
}

func (cfg Config) templatesWritable() bool {
	return !cfg.userSessionRequired() || cfg.RemoteTemplatesWritable
}

func validateJumpServerBaseURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return errors.New("jumpserver_base_url must be an absolute URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return errors.New("jumpserver_base_url must not contain userinfo, query, fragment, or a path")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" && isLoopbackHostname(parsed.Hostname()) {
		return nil
	}
	return errors.New("jumpserver_base_url must use https unless it targets loopback")
}

func isLoopbackHostname(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func overrideFromEnv(cfg *Config) {
	if value := os.Getenv("AIOPS_WEB_ADMIN_TOKEN"); value != "" {
		cfg.WebAdminToken = value
	}
	if value := os.Getenv("AIOPS_CONSOLE_PATH"); value != "" {
		cfg.ConsolePath = value
	}
	if values := splitEnvCSV("AIOPS_ALLOWED_CIDRS"); len(values) > 0 {
		cfg.AllowedCIDRs = values
	}
	if value := os.Getenv("JUMPSERVER_WEB_USER"); value != "" {
		cfg.JumpServerWebUser = value
	}
	if value := os.Getenv("JUMPSERVER_WEB_PASSWORD"); value != "" {
		cfg.JumpServerWebPass = value
	}
	if value := os.Getenv("JUMPSERVER_WEB_COOKIE"); value != "" {
		cfg.JumpServerWebCookie = value
	}
}

func env(key, fallback string) string {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	return value
}

func envInt(key string, fallback int) int {
	value := os.Getenv(key)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func adminTokenRequired(webAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(webAddr))
	if err != nil {
		return true
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return true
	}
	return !ip.IsLoopback()
}

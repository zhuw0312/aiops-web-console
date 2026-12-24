package app

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

var allowedActions = map[string]string{
	"nginx_preflight":                 "Nginx 预检",
	"nginx_dependencies_install":      "安装 Nginx 基础依赖",
	"nginx_install_only":              "部署 Nginx",
	"nginx_config_test":               "测试 Nginx 配置",
	"nginx_start":                     "启动 Nginx",
	"nginx_stop":                      "停止 Nginx",
	"nginx_reload":                    "重载 Nginx",
	"nginx_status":                    "查看 Nginx 状态",
	"nginx_config_apply":              "应用 Nginx 配置",
	"cluster_preflight":               "中间件集群预检",
	"zk_plan":                         "生成 Zookeeper 部署计划",
	"zk_deploy":                       "部署 Zookeeper 集群",
	"kafka_plan":                      "生成发布系统 Kafka 部署计划",
	"kafka_preflight":                 "Kafka 集群预检",
	"kafka_deploy":                    "部署发布系统 Kafka 集群",
	"kafka_config_apply":              "应用 Kafka 配置",
	"kafka_status":                    "查看 Kafka 状态",
	"kafka_inspect":                   "检查 Kafka 安装现状",
	"kafka_start":                     "启动 Kafka",
	"kafka_stop":                      "停止 Kafka",
	"kafka_restart":                   "重启 Kafka",
	"zk_config_apply":                 "应用 Zookeeper 配置",
	"nacos_plan":                      "生成 Nacos 部署计划",
	"nacos_deploy":                    "部署 Nacos 集群",
	"nacos_config_apply":              "应用 Nacos 配置",
	"elk_plan":                        "生成 ELK 部署计划",
	"es_deploy":                       "部署 Elasticsearch 集群",
	"es_config_apply":                 "应用 Elasticsearch 配置",
	"logstash_plan":                   "生成 Logstash 和 Redis 部署计划",
	"logstash_deploy":                 "部署 Logstash",
	"logstash_config_apply":           "应用 Logstash 配置",
	"redis_plan":                      "生成 Redis 单点部署计划",
	"redis_deploy":                    "部署 Redis 单点服务",
	"redis_config_apply":              "应用 Redis 配置",
	"consul_plan":                     "生成 Consul 单节点部署计划",
	"consul_deploy":                   "部署 Consul 单节点服务",
	"consul_config_apply":             "应用 Consul 配置",
	"consul_start":                    "启动 Consul",
	"consul_stop":                     "停止 Consul",
	"consul_restart":                  "重启 Consul",
	"consul_status":                   "查看 Consul 状态",
	"consul_inspect":                  "检查 Consul 安装现状",
	"consul_register_middleware":      "注册中间件端点到 Consul",
	"kibana_deploy":                   "部署 Kibana",
	"kibana_config_apply":             "应用 Kibana 配置",
	"victoriametrics_plan":            "生成 VictoriaMetrics 监控部署计划",
	"victoriametrics_deploy":          "部署 VictoriaMetrics 监控",
	"victoriametrics_config_apply":    "应用 VictoriaMetrics 配置",
	"victoriametrics_status":          "查看 VictoriaMetrics 状态",
	"victoriametrics_inspect":         "检查 VictoriaMetrics 安装现状",
	"victoriametrics_test_alert":      "测试 VictoriaMetrics 企业微信告警",
	"victoriametrics_test_consul":     "测试 VictoriaMetrics Consul 动态端口发现",
	"victoriametrics_test_port_alert": "测试 VictoriaMetrics 端口故障告警",
}

var vmAlertSitePattern = regexp.MustCompile(`^[\p{L}\p{N}._-]{1,32}$`)

type Server struct {
	remoteMu       sync.Mutex
	remoteBrowsers map[string]*remoteBrowser

	cfg                       Config
	store                     *TaskStore
	webTerm                   *WebTerminalExecutor
	login                     *JumpServerLoginAssistant
	localLogin                localLoginAssistant
	jumpserver                *JumpServerClient
	templates                 *TemplateStore
	audit                     *AuditLogger
	actor                     string
	staticDir                 string
	browserMu                 sync.Mutex
	browserRuns               map[string]*browserExecution
	browserPrepared           map[string]Task
	consulRegistrationMu      sync.Mutex
	activeConsulRegistrations map[string]string
	consulPlanRunner          func(Task, Target, string) (string, error)
	consulItemRunner          func(Task, Target, ConsulRegistrationItem) (string, string, int, error)
	taskLease                 *remoteSession
	stopMu                    sync.Mutex
	taskCancels               map[string]context.CancelFunc
	stoppedTasks              map[string]bool
	taskRunner                func(context.Context, Task, Target, func(string)) (string, string, int, error)
	remoteStopper             func(Task, Target) error
	bridgeMu                  sync.Mutex
	bridgeChallenges          map[string]*bridgeChallenge
	bridgeSessions            map[string]*bridgeSession
	authLimiter               *authRateLimiter
	allowedNets               []*net.IPNet
}

type localLoginAssistant interface {
	Start() (LoginAssistantStatus, error)
	Sync() (LoginAssistantStatus, error)
}

type localLoginResponse struct {
	Started       bool   `json:"started"`
	Authenticated bool   `json:"authenticated"`
	Mode          string `json:"mode"`
	Message       string `json:"message"`
	LastError     string `json:"last_error,omitempty"`
}

func NewServer(cfg Config) (*Server, error) {
	store, err := NewTaskStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	templates, err := NewTemplateStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	audit, err := NewAuditLogger(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	jumpserver := NewJumpServerClient(cfg)
	webTerm, _ := NewWebTerminalExecutor(cfg, jumpserver)
	login := NewJumpServerLoginAssistant(cfg, webTerm)
	staticDir := resolveStaticDir(env("AIOPS_STATIC_DIR", "web"))
	allowedNets, err := parseAllowedCIDRs(cfg.AllowedCIDRs)
	if err != nil {
		return nil, err
	}
	server := &Server{
		cfg:                       cfg,
		store:                     store,
		webTerm:                   webTerm,
		login:                     login,
		localLogin:                login,
		jumpserver:                jumpserver,
		templates:                 templates,
		audit:                     audit,
		staticDir:                 staticDir,
		browserRuns:               make(map[string]*browserExecution),
		browserPrepared:           make(map[string]Task),
		activeConsulRegistrations: make(map[string]string),
		bridgeChallenges:          make(map[string]*bridgeChallenge),
		bridgeSessions:            make(map[string]*bridgeSession),
		authLimiter:               newAuthRateLimiter(),
		allowedNets:               allowedNets,
	}
	if err := server.recoverBrowserTasks(); err != nil {
		return nil, err
	}
	recoverInterruptedTasks(cfg.DataDir)
	go server.browserWatchdog()
	go server.bridgeSessionCleaner()
	return server, nil
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", s.handleRobots)
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/session", s.handleUserSession)
	mux.HandleFunc("/api/remote-login/", s.handleRemoteLogin)
	mux.HandleFunc("/api/jumpserver-login/bridge/sessions", s.handleBridgeChallenge)
	mux.HandleFunc("/api/jumpserver-login/bridge/sessions/", s.handleBridgeUpload)
	mux.Handle("/api/", s.dispatchBusiness())
	return logRequests(s.withAllowedCIDRs(s.withSecurityHeaders(rejectDisallowedMethods(s.requireAPIToken(mux)))))
}

func (s *Server) businessMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/assets/search", s.handleAssetSearch)
	mux.HandleFunc("/api/assets/accounts", s.handleAssetAccounts)
	mux.HandleFunc("/api/jumpserver-login/url", s.handleJumpServerLoginURL)
	mux.HandleFunc("/api/jumpserver-login/local/start", s.handleLocalJumpServerLoginStart)
	mux.HandleFunc("/api/jumpserver-login/local/sync", s.handleLocalJumpServerLoginSync)
	mux.HandleFunc("/api/actions", s.handleActions)
	mux.HandleFunc("/api/templates", s.handleTemplates)
	mux.HandleFunc("/api/templates/", s.handleTemplate)
	mux.HandleFunc("/api/tasks", s.handleCreateTask)
	mux.HandleFunc("/api/tasks/", s.handleGetTask)
	mux.HandleFunc("/api/audit", s.handleAuditLog)
	mux.HandleFunc("/api/consul-registration/candidates", s.handleDeploymentCandidates)
	mux.HandleFunc("/api/consul-registration/plan", s.handleIndependentConsulPlan)
	return mux
}

func (s *Server) dispatchBusiness() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token := strings.TrimSpace(r.Header.Get("X-AIOPS-Session")); token != "" {
			if session := s.bridgeSession(token); session != nil {
				if s.cfg.userSessionRequired() {
					forceLive := r.Method != http.MethodGet
					if _, err := session.verifyProfile(forceLive); err != nil {
						writeError(w, http.StatusUnauthorized, "JumpServer session expired; log in again")
						return
					}
				}
				if s.cfg.userSessionRequired() && (strings.HasPrefix(r.URL.Path, "/api/jumpserver-login/") || (!s.cfg.RemoteTemplatesWritable && strings.HasPrefix(r.URL.Path, "/api/templates") && r.Method != http.MethodGet)) {
					writeError(w, http.StatusForbidden, "remote session operation is not allowed")
					return
				}
				session.server.businessMux().ServeHTTP(w, r)
				return
			}
			writeError(w, http.StatusUnauthorized, "bridge session is invalid or expired")
			return
		}
		if s.cfg.userSessionRequired() {
			writeError(w, http.StatusUnauthorized, "JumpServer login required")
			return
		}
		s.businessMux().ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	entryPath := strings.TrimSpace(s.cfg.ConsolePath)
	if entryPath == "" {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
	} else {
		if r.URL.Path != entryPath && r.URL.Path != entryPath+"/" {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	http.ServeFile(w, r, filepath.Join(s.staticDir, "index.html"))
}

func (s *Server) handleAssetSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "ip is invalid")
		return
	}
	assets, err := s.jumpserver.SearchAssetsExact(ip)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":     ip,
		"assets": assets,
	})
}

func (s *Server) handleAssetAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	assetID := strings.TrimSpace(r.URL.Query().Get("asset_id"))
	if assetID == "" {
		writeError(w, http.StatusBadRequest, "asset_id is required")
		return
	}
	accounts, err := s.jumpserver.ListAccounts(assetID)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"asset_id": assetID,
		"accounts": accounts,
	})
}

func (s *Server) handleJumpServerLoginURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	base := strings.TrimRight(strings.TrimSpace(s.cfg.JumpServerBaseURL), "/")
	if base == "" {
		writeError(w, http.StatusServiceUnavailable, "JumpServer URL is not configured")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"login_url": base + "/core/auth/login/"})
}

func (s *Server) handleLocalJumpServerLoginStart(w http.ResponseWriter, r *http.Request) {
	s.handleLocalJumpServerLogin(w, r, true)
}

func (s *Server) handleLocalJumpServerLoginSync(w http.ResponseWriter, r *http.Request) {
	s.handleLocalJumpServerLogin(w, r, false)
}

func (s *Server) handleLocalJumpServerLogin(w http.ResponseWriter, r *http.Request, start bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeLocalLoginResponse(w, http.StatusMethodNotAllowed, LoginAssistantStatus{}, "method not allowed")
		return
	}
	if !constantTimeTokenEqual(strings.TrimSpace(s.cfg.WebAdminToken), requestAPIToken(r)) {
		writeLocalLoginResponse(w, http.StatusUnauthorized, LoginAssistantStatus{}, "admin token is required")
		return
	}
	if !localLoginRequestAllowed(r) {
		writeLocalLoginResponse(w, http.StatusForbidden, LoginAssistantStatus{}, "local login must use a browser on the console host with its LAN URL, or http://127.0.0.1:18081")
		return
	}
	if s.localLogin == nil {
		writeLocalLoginResponse(w, http.StatusServiceUnavailable, LoginAssistantStatus{}, "local login assistant is unavailable")
		return
	}
	var status LoginAssistantStatus
	var err error
	if start {
		status, err = s.localLogin.Start()
	} else {
		status, err = s.localLogin.Sync()
	}
	if err != nil {
		code := http.StatusUnprocessableEntity
		message := "请完成 JumpServer 登录或 MFA，停留在 JumpServer 页面后重试同步"
		if start {
			message = "无法打开专用浏览器；请确认已安装 Edge/Chrome，完全关闭此前的专用 Edge/Chrome 窗口后重试"
		} else if errors.Is(err, errWebSessionBusy) {
			code = http.StatusConflict
			message = "当前有 JumpServer 任务正在运行，请等待当前任务执行完成后重试同步"
		}
		writeLocalLoginError(w, code, message)
		return
	}
	writeLocalLoginResponse(w, http.StatusOK, status, "")
}

func writeLocalLoginResponse(w http.ResponseWriter, code int, status LoginAssistantStatus, safeError string) {
	w.Header().Set("Cache-Control", "no-store")
	if code >= http.StatusBadRequest {
		writeLocalLoginError(w, code, safeError)
		return
	}
	writeJSON(w, code, localLoginResponse{Started: status.Started, Authenticated: status.Authenticated, Mode: status.Mode, Message: status.Message, LastError: safeError})
}

func writeLocalLoginError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	writeError(w, code, message)
}

func localLoginRequestAllowed(r *http.Request) bool {
	remoteHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return false
	}
	remoteIP := net.ParseIP(remoteHost)
	if remoteIP == nil {
		return false
	}
	hostname, hostPort, err := net.SplitHostPort(strings.TrimSpace(r.Host))
	if err != nil {
		return false
	}
	ip := net.ParseIP(hostname)
	if remoteIP.IsLoopback() {
		if !(strings.EqualFold(hostname, "localhost") || ip != nil && ip.IsLoopback()) {
			return false
		}
		return requestOriginMatchesHost(r, false)
	}
	if ip == nil || ip.IsUnspecified() || !remoteIP.Equal(ip) {
		return false
	}
	localAddr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || localAddr == nil {
		return false
	}
	localHost, localPort, err := net.SplitHostPort(strings.TrimSpace(localAddr.String()))
	if err != nil {
		return false
	}
	localIP := net.ParseIP(localHost)
	if localIP == nil || localIP.IsUnspecified() || !remoteIP.Equal(localIP) || hostPort != localPort {
		return false
	}
	return requestOriginMatchesHost(r, true)
}

func requestOriginMatchesHost(r *http.Request, required bool) bool {
	if strings.TrimSpace(r.Header.Get("Origin")) == "" {
		if required {
			return false
		}
		return true
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	want, err := canonicalRequestOrigin(scheme + "://" + r.Host)
	if err != nil {
		return false
	}
	got, err := canonicalRequestOrigin(r.Header.Get("Origin"))
	return err == nil && got == want
}

func (s *Server) handleActions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, allowedActions)
}

func (s *Server) handleTemplates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"middlewares": s.templates.List()})
}

func (s *Server) handleTemplate(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/templates/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeError(w, http.StatusBadRequest, "template path must be middleware/name")
		return
	}
	middleware, name := parts[0], parts[1]
	switch r.Method {
	case http.MethodGet:
		info, err := s.templates.Get(middleware, name)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, info)
	case http.MethodPut:
		var req struct {
			Content string `json:"content"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTemplateBytes+4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "template body is invalid")
			return
		}
		info, err := s.templates.Save(middleware, name, req.Content)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.recordTemplateAudit("template_saved", middleware, name)
		writeJSON(w, http.StatusOK, info)
	case http.MethodPost:
		var req struct {
			Source string `json:"source"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "restore body is invalid")
			return
		}
		info, err := s.templates.Restore(middleware, name, strings.TrimSpace(req.Source))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.recordTemplateAudit("template_restored", middleware, name)
		writeJSON(w, http.StatusOK, info)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *Server) requireAPIToken(next http.Handler) http.Handler {
	token := strings.TrimSpace(s.cfg.WebAdminToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || token == "" {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/jumpserver-login/bridge/sessions/") && strings.HasSuffix(r.URL.Path, "/cookie") {
			next.ServeHTTP(w, r)
			return
		}
		clientIP := clientIPFromRemoteAddr(r.RemoteAddr)
		if s.authLimiter != nil && !s.authLimiter.allow(clientIP) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many authentication failures; retry later")
			return
		}
		if !constantTimeTokenEqual(token, requestAPIToken(r)) {
			if s.authLimiter != nil {
				s.authLimiter.recordFailure(clientIP)
			}
			writeError(w, http.StatusUnauthorized, "api token is required")
			return
		}
		if s.authLimiter != nil {
			s.authLimiter.reset(clientIP)
		}
		next.ServeHTTP(w, r)
	})
}

func requestAPIToken(r *http.Request) string {
	if token := strings.TrimSpace(r.Header.Get("X-AIOPS-Token")); token != "" {
		return token
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if strings.HasPrefix(auth, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(auth, prefix))
	}
	return ""
}

func constantTimeTokenEqual(want, got string) bool {
	if want == "" || got == "" || len(want) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		h.Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
			h.Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

func resolveStaticDir(value string) string {
	if hasIndexHTML(value) {
		return value
	}
	candidates := []string{}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, value),
			filepath.Join(wd, "web"),
		)
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, value),
			filepath.Join(exeDir, "web"),
			filepath.Join(exeDir, "..", "web"),
		)
	}
	for _, candidate := range candidates {
		if hasIndexHTML(candidate) {
			return candidate
		}
	}
	return value
}

func hasIndexHTML(dir string) bool {
	if dir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, "index.html"))
	return err == nil && !info.IsDir()
}

func assetIDExists(assets []AssetSummary, assetID string) bool {
	for _, asset := range assets {
		if asset.ID == assetID {
			return true
		}
	}
	return false
}

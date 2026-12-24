package app

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	authRateLimitMaxFailures = 15
	authRateLimitWindow      = 60 * time.Second
	authRateLimitMaxIPs      = 4096
)

type authFailureWindow struct {
	count   int
	resetAt time.Time
}

type authRateLimiter struct {
	mu          sync.Mutex
	entries     map[string]authFailureWindow
	maxFailures int
	window      time.Duration
	now         func() time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		entries:     make(map[string]authFailureWindow),
		maxFailures: authRateLimitMaxFailures,
		window:      authRateLimitWindow,
		now:         time.Now,
	}
}

func (l *authRateLimiter) allow(ip string) bool {
	if l == nil || ip == "" {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.entries[ip]
	if !ok {
		return true
	}
	if !now.Before(entry.resetAt) {
		delete(l.entries, ip)
		return true
	}
	return entry.count < l.maxFailures
}

func (l *authRateLimiter) recordFailure(ip string) {
	if l == nil || ip == "" {
		return
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= authRateLimitMaxIPs {
		for k, v := range l.entries {
			if !now.Before(v.resetAt) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= authRateLimitMaxIPs {
			l.entries = make(map[string]authFailureWindow)
		}
	}
	entry, ok := l.entries[ip]
	if !ok || !now.Before(entry.resetAt) {
		l.entries[ip] = authFailureWindow{count: 1, resetAt: now.Add(l.window)}
		return
	}
	entry.count++
	l.entries[ip] = entry
}

func (l *authRateLimiter) reset(ip string) {
	if l == nil || ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

func normalizeConsolePath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "/" {
		return "", nil
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("console_path must start with '/'")
	}
	if strings.ContainsAny(trimmed, " \t\r\n?#\\") || strings.Contains(trimmed, "..") || strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("console_path contains invalid characters")
	}
	normalized := strings.TrimRight(trimmed, "/")
	if normalized == "" {
		return "", nil
	}
	lower := strings.ToLower(normalized)
	if lower == "/api" || strings.HasPrefix(lower, "/api/") || lower == "/robots.txt" {
		return "", fmt.Errorf("console_path cannot use reserved prefix: %s", normalized)
	}
	return normalized, nil
}

func parseAllowedCIDRs(values []string) ([]*net.IPNet, error) {
	if len(values) == 0 {
		return nil, nil
	}
	nets := make([]*net.IPNet, 0, len(values))
	for _, raw := range values {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			_, cidr, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("allowed_cidrs contains invalid CIDR: %s", item)
			}
			nets = append(nets, cidr)
			continue
		}
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("allowed_cidrs contains invalid IP: %s", item)
		}
		if v4 := ip.To4(); v4 != nil {
			nets = append(nets, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else {
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
		}
	}
	return nets, nil
}

func splitEnvCSV(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func rejectDisallowedMethods(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete:
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE")
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
}

func (s *Server) withAllowedCIDRs(next http.Handler) http.Handler {
	nets := s.allowedNets
	if len(nets) == 0 && len(s.cfg.AllowedCIDRs) > 0 {
		if parsed, err := parseAllowedCIDRs(s.cfg.AllowedCIDRs); err == nil {
			nets = parsed
		}
	}
	if len(nets) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(clientIPFromRemoteAddr(r.RemoteAddr))
		if ip != nil {
			for _, network := range nets {
				if network.Contains(ip) {
					next.ServeHTTP(w, r)
					return
				}
			}
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	})
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
	}
}

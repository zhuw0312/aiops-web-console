package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type AssetSummary struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Platform string `json:"platform,omitempty"`
	Raw      any    `json:"raw,omitempty"`
}

type AccountSummary struct {
	ID       string `json:"id"`
	Alias    string `json:"alias,omitempty"`
	Name     string `json:"name"`
	Username string `json:"username"`
	Raw      any    `json:"raw,omitempty"`
}

type AccountMetadata struct {
	ID       string
	Source   string
	Template any
}

type jumpServerHTTPError struct {
	StatusCode int
	Body       string
}

func (e *jumpServerHTTPError) Error() string {
	return fmt.Sprintf("jumpserver returned HTTP %d: %s", e.StatusCode, e.Body)
}

type ConnectionTokenRequest struct {
	Asset          string         `json:"asset"`
	Account        string         `json:"account"`
	ConnectMethod  string         `json:"connect_method"`
	Protocol       string         `json:"protocol"`
	ConnectOptions map[string]any `json:"connect_options"`
	IsReusable     bool           `json:"is_reusable"`
}

type ConnectionTokenResult struct {
	ID            string         `json:"id,omitempty"`
	Value         string         `json:"value,omitempty"`
	Asset         string         `json:"asset,omitempty"`
	Account       string         `json:"account,omitempty"`
	Protocol      string         `json:"protocol,omitempty"`
	ConnectMethod string         `json:"connect_method,omitempty"`
	ClientURL     string         `json:"client_url,omitempty"`
	Raw           map[string]any `json:"raw,omitempty"`
}

type JumpServerClient struct {
	baseURL        string
	keyID          string
	secret         string
	orgID          string
	client         *http.Client
	sessionAuth    bool
	expectedUserID string
}

func (c *JumpServerClient) CreateConnectionToken(assetID, accountAlias, connectMethod string) (ConnectionTokenResult, error) {
	if assetID == "" {
		return ConnectionTokenResult{}, fmt.Errorf("asset id is required")
	}
	if accountAlias == "" {
		return ConnectionTokenResult{}, fmt.Errorf("account alias is required")
	}
	if connectMethod == "" {
		connectMethod = "web_cli"
	}
	if connectMethod != "web_cli" {
		return ConnectionTokenResult{}, fmt.Errorf("connect method is not allowed: %s", connectMethod)
	}
	req := ConnectionTokenRequest{
		Asset:          assetID,
		Account:        accountAlias,
		ConnectMethod:  connectMethod,
		Protocol:       "ssh",
		ConnectOptions: map[string]any{},
		IsReusable:     false,
	}
	raw, err := c.postJSON("/api/v1/authentication/connection-token/", req)
	if err != nil {
		return ConnectionTokenResult{}, err
	}
	var item map[string]any
	if err := json.Unmarshal([]byte(raw), &item); err != nil {
		return ConnectionTokenResult{}, err
	}
	result := ConnectionTokenResult{
		ID:            firstString(item, "id"),
		Value:         firstString(item, "value"),
		Asset:         nestedName(item["asset"]),
		Account:       firstString(item, "account"),
		Protocol:      firstString(item, "protocol"),
		ConnectMethod: firstString(item, "connect_method"),
		Raw:           item,
	}
	if c.sessionAuth {
		userID := firstString(item, "user")
		if nested, ok := item["user"].(map[string]any); ok {
			userID = firstString(nested, "id")
		}
		if userID == "" || userID != c.expectedUserID {
			return ConnectionTokenResult{}, errors.New("JumpServer connection token identity could not be verified")
		}
	}
	if result.ID != "" && !c.sessionAuth {
		if clientURL, err := c.getConnectionTokenClientURL(result.ID); err == nil {
			result.ClientURL = clientURL
		}
	}
	return result, nil
}

type JumpServerUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	IsActive *bool  `json:"is_active,omitempty"`
}

func NewSessionJumpServerClient(cfg Config, jar http.CookieJar, expectedUserID string) *JumpServerClient {
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &JumpServerClient{baseURL: strings.TrimRight(cfg.JumpServerBaseURL, "/"), client: client, sessionAuth: true, expectedUserID: expectedUserID}
}

func NewSessionCookieJar(baseURL string, cookies []*http.Cookie) (http.CookieJar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	jar.SetCookies(base, cookies)
	return jar, nil
}

func (c *JumpServerClient) Profile() (JumpServerUser, error) {
	raw, err := c.get("/api/v1/users/profile/", nil)
	if err != nil {
		return JumpServerUser{}, err
	}
	var user JumpServerUser
	if json.Unmarshal([]byte(raw), &user) != nil || strings.TrimSpace(user.ID) == "" {
		return JumpServerUser{}, errors.New("JumpServer profile is invalid")
	}
	if user.IsActive != nil && !*user.IsActive {
		return JumpServerUser{}, errors.New("JumpServer user is inactive")
	}
	if c.expectedUserID != "" && c.expectedUserID != user.ID {
		return JumpServerUser{}, errors.New("JumpServer session identity changed")
	}
	return user, nil
}

func (c *JumpServerClient) getConnectionTokenClientURL(tokenID string) (string, error) {
	raw, err := c.get("/api/v1/authentication/connection-token/"+url.PathEscape(tokenID)+"/client-url/", nil)
	if err != nil {
		return "", err
	}
	var item any
	if err := json.Unmarshal([]byte(raw), &item); err != nil {
		return strings.TrimSpace(raw), nil
	}
	switch typed := item.(type) {
	case string:
		return typed, nil
	case map[string]any:
		return firstString(typed, "url", "client_url", "redirect_url", "data"), nil
	default:
		return strings.TrimSpace(raw), nil
	}
}

func NewJumpServerClient(cfg Config) *JumpServerClient {
	return &JumpServerClient{
		baseURL: strings.TrimRight(cfg.JumpServerBaseURL, "/"),
		keyID:   cfg.JumpServerKeyID,
		secret:  cfg.JumpServerSecret,
		orgID:   cfg.JumpServerOrgID,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *JumpServerClient) SearchAssets(ip string) ([]AssetSummary, error) {
	if !c.sessionAuth && (c.keyID == "" || c.secret == "") {
		return nil, fmt.Errorf("JUMPSERVER_KEY_ID or JUMPSERVER_SECRET is not configured")
	}
	var lastErr error
	queries := []map[string]string{
		{"address": ip},
		{"ips": ip},
	}
	if c.sessionAuth {
		queries = []map[string]string{{"address": ip, "limit": "2", "offset": "0"}}
	}
	for _, query := range queries {
		path := "/api/v1/assets/hosts/"
		if c.sessionAuth {
			path = "/api/v1/perms/users/self/assets/"
		}
		raw, err := c.get(path, query)
		if err != nil {
			lastErr = err
			continue
		}
		items, err := decodeItems(raw)
		if err != nil {
			lastErr = err
			continue
		}
		if c.sessionAuth {
			var page map[string]any
			_ = json.Unmarshal([]byte(raw), &page)
			if firstInt(page, "count") > 1 || len(items) > 1 {
				return nil, errors.New("JumpServer returned multiple assets for an exact address")
			}
		}
		assets := make([]AssetSummary, 0, len(items))
		for _, item := range items {
			asset := AssetSummary{
				ID:      firstString(item, "id"),
				Name:    firstString(item, "name", "hostname"),
				Address: firstString(item, "address", "ip", "hostname"),
				Raw:     item,
			}
			asset.Platform = nestedName(item["platform"])
			if asset.Address == "" && !c.sessionAuth {
				asset.Address = ip
			}
			assets = append(assets, asset)
		}
		if len(assets) > 0 {
			return assets, nil
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return []AssetSummary{}, nil
}

func (c *JumpServerClient) SearchAssetsExact(ip string) ([]AssetSummary, error) {
	assets, err := c.SearchAssets(ip)
	if err != nil {
		return nil, err
	}
	exact := make([]AssetSummary, 0, len(assets))
	for _, asset := range assets {
		if asset.Address == ip {
			exact = append(exact, asset)
		}
	}
	return exact, nil
}

func (c *JumpServerClient) ListAccounts(assetID string) ([]AccountSummary, error) {
	if assetID == "" {
		return nil, fmt.Errorf("asset id is required")
	}
	path := "/api/v1/perms/users/my/assets/" + url.PathEscape(assetID) + "/"
	if c.sessionAuth {
		path = "/api/v1/perms/users/self/assets/" + url.PathEscape(assetID) + "/"
	}
	raw, err := c.get(path, nil)
	if err != nil {
		return nil, err
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(raw), &detail); err != nil {
		return nil, err
	}
	items, _ := detail["permed_accounts"].([]any)
	accounts := make([]AccountSummary, 0, len(items))
	for _, value := range items {
		item, ok := value.(map[string]any)
		if !ok {
			continue
		}
		account := AccountSummary{
			ID:       firstString(item, "id"),
			Alias:    firstString(item, "alias"),
			Name:     firstString(item, "name"),
			Username: firstString(item, "username", "name"),
			Raw:      item,
		}
		accounts = append(accounts, account)
	}
	return accounts, nil
}

// ListAccountMetadata reads regular account detail records for the permitted
// account IDs. Normal users may not have account-management permission; 403 or
// 404 therefore means metadata is unavailable, not that an account is absent.
func (c *JumpServerClient) ListAccountMetadata(accountIDs []string) ([]AccountMetadata, bool, error) {
	if c.sessionAuth {
		return nil, false, nil
	}
	metadata := make([]AccountMetadata, 0, len(accountIDs))
	for _, accountID := range accountIDs {
		if accountID == "" {
			continue
		}
		raw, err := c.get("/api/v1/accounts/accounts/"+url.PathEscape(accountID)+"/", nil)
		if err != nil {
			var httpErr *jumpServerHTTPError
			if errors.As(err, &httpErr) && (httpErr.StatusCode == http.StatusForbidden || httpErr.StatusCode == http.StatusNotFound) {
				return nil, false, nil
			}
			return nil, false, err
		}
		var item map[string]any
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			return nil, false, err
		}
		metadata = append(metadata, AccountMetadata{
			ID:       firstNonEmpty(firstString(item, "id"), accountID),
			Source:   firstString(item, "source"),
			Template: item["template"],
		})
	}
	return metadata, true, nil
}

func (c *JumpServerClient) get(path string, query map[string]string) (string, error) {
	endpoint, err := url.Parse(c.baseURL + path)
	if err != nil {
		return "", err
	}
	q := endpoint.Query()
	for key, value := range query {
		q.Set(key, value)
	}
	endpoint.RawQuery = q.Encode()
	return c.do(http.MethodGet, endpoint)
}

func (c *JumpServerClient) postJSON(path string, value any) (string, error) {
	endpoint, err := url.Parse(c.baseURL + path)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return c.doWithBody(http.MethodPost, endpoint, data)
}

func (c *JumpServerClient) do(method string, endpoint *url.URL) (string, error) {
	return c.doWithBody(method, endpoint, nil)
}

func (c *JumpServerClient) doWithBody(method string, endpoint *url.URL, body []byte) (string, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, endpoint.String(), reader)
	if err != nil {
		return "", err
	}
	date := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.sessionAuth {
		if method != http.MethodGet && method != http.MethodHead {
			csrf := ""
			for _, cookie := range c.client.Jar.Cookies(endpoint) {
				if cookie.Name == "jms_csrftoken" || cookie.Name == "csrftoken" || strings.HasSuffix(cookie.Name, "csrftoken") {
					if csrf != "" && csrf != cookie.Value {
						return "", errors.New("ambiguous JumpServer CSRF cookie")
					}
					csrf = cookie.Value
				}
			}
			if csrf == "" {
				return "", errors.New("JumpServer CSRF token is unavailable")
			}
			req.Header.Set("X-CSRFToken", csrf)
			req.Header.Set("Origin", c.baseURL)
			req.Header.Set("Referer", c.baseURL+"/")
		}
	} else {
		req.Header.Set("Date", date)
	}
	if !c.sessionAuth && c.orgID != "" {
		req.Header.Set("X-JMS-ORG", c.orgID)
	}
	if !c.sessionAuth {
		req.Header.Set("Authorization", c.signature(method, endpoint, date))
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024+1))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &jumpServerHTTPError{StatusCode: resp.StatusCode, Body: http.StatusText(resp.StatusCode)}
	}
	return string(data), nil
}

func (c *JumpServerClient) signature(method string, endpoint *url.URL, date string) string {
	path := endpoint.EscapedPath()
	if endpoint.RawQuery != "" {
		path += "?" + endpoint.RawQuery
	}
	requestTarget := strings.ToLower(method) + " " + path
	signing := "(request-target): " + requestTarget + "\n" +
		"accept: application/json\n" +
		"date: " + date
	mac := hmac.New(sha256.New, []byte(c.secret))
	mac.Write([]byte(signing))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf(`Signature keyId="%s",algorithm="hmac-sha256",headers="(request-target) accept date",signature="%s"`, c.keyID, sig)
}

func decodeItems(raw string) ([]map[string]any, error) {
	var decoded any
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return nil, err
	}
	switch value := decoded.(type) {
	case []any:
		return mapsFromSlice(value), nil
	case map[string]any:
		for _, key := range []string{"results", "data", "items"} {
			if list, ok := value[key].([]any); ok {
				return mapsFromSlice(list), nil
			}
		}
		return []map[string]any{value}, nil
	default:
		return nil, fmt.Errorf("unsupported jumpserver response type")
	}
}

func mapsFromSlice(values []any) []map[string]any {
	items := make([]map[string]any, 0, len(values))
	for _, value := range values {
		if item, ok := value.(map[string]any); ok {
			items = append(items, item)
		}
	}
	return items
}

func firstString(item map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := item[key]; ok {
			switch typed := value.(type) {
			case string:
				if typed != "" {
					return typed
				}
			case map[string]any:
				if name := nestedName(typed); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func firstInt(item map[string]any, keys ...string) int {
	for _, key := range keys {
		if value, ok := item[key]; ok {
			switch typed := value.(type) {
			case float64:
				return int(typed)
			case int:
				return typed
			case string:
				if parsed, err := strconv.Atoi(typed); err == nil {
					return parsed
				}
			}
		}
	}
	return 0
}

func nestedName(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case map[string]any:
		for _, key := range []string{"name", "display_name", "label"} {
			if text, ok := typed[key].(string); ok && text != "" {
				return text
			}
		}
	}
	return ""
}

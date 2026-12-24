package app

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func (e *WebTerminalExecutor) prepareWebSession() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.prepareWebSessionLocked()
}

func (e *WebTerminalExecutor) prepareWebSessionLocked() error {
	if e.sessionAuth {
		_, err := e.jumpserver.Profile()
		return err
	}
	if e.cfg.JumpServerWebCookie != "" {
		e.setCookieHeader(e.cfg.JumpServerWebCookie)
		return e.validateWebSession()
	}
	if e.cfg.JumpServerWebUser != "" && e.cfg.JumpServerWebPass != "" {
		return e.loginWithPassword()
	}
	return errors.New("jumpserver web session is required for Luna/KoKo terminal; configure jumpserver_web_cookie or JUMPSERVER_WEB_USER/JUMPSERVER_WEB_PASSWORD")
}

func (e *WebTerminalExecutor) SetWebCookie(cookieHeader string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.setWebCookieLocked(cookieHeader)
}

func (e *WebTerminalExecutor) SetWebCookieIfIdle(cookieHeader string) error {
	if !e.mu.TryLock() {
		return errWebSessionBusy
	}
	defer e.mu.Unlock()
	return e.setWebCookieLocked(cookieHeader)
}

var errWebSessionBusy = errors.New("a JumpServer task is running; wait for it to finish before replacing the shared session")

func (e *WebTerminalExecutor) setWebCookieLocked(cookieHeader string) error {
	cookieHeader = strings.TrimSpace(cookieHeader)
	if !validCookieHeader(cookieHeader) {
		return errors.New("jumpserver web cookie is invalid")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	candidate := sessionValidationClient(jar, e.client.Timeout)
	e.setCookieHeaderForClient(candidate, cookieHeader)
	if err := e.validateWebSessionForClient(candidate); err != nil {
		return err
	}
	e.client = &http.Client{Jar: jar, Timeout: e.client.Timeout}
	e.cfg.JumpServerWebCookie = cookieHeader
	return nil
}

func (e *WebTerminalExecutor) BackendSessionStatus() (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.cookieHeader() != "" {
		if err := e.validateWebSession(); err != nil {
			return false, err
		}
		return true, nil
	}
	if e.cfg.JumpServerWebCookie == "" && (e.cfg.JumpServerWebUser == "" || e.cfg.JumpServerWebPass == "") {
		return false, nil
	}
	if err := e.prepareWebSessionLocked(); err != nil {
		return false, err
	}
	return true, nil
}

func (e *WebTerminalExecutor) loginWithPassword() error {
	loginURL := e.cfg.JumpServerBaseURL + "/core/auth/login/"
	resp, err := e.client.Get(loginURL)
	if err != nil {
		return err
	}
	body, err := readAndClose(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jumpserver login page returned HTTP %d", resp.StatusCode)
	}
	csrf := regexp.MustCompile(`name="csrfmiddlewaretoken" value="([^"]+)"`).FindStringSubmatch(string(body))
	if len(csrf) != 2 {
		return errors.New("jumpserver login csrf token not found")
	}
	publicKey := e.cookieValue("jms_public_key")
	encryptedPassword, err := encryptJumpServerPassword(e.cfg.JumpServerWebPass, publicKey)
	if err != nil {
		return err
	}
	form := url.Values{}
	form.Set("csrfmiddlewaretoken", csrf[1])
	form.Set("username", e.cfg.JumpServerWebUser)
	form.Set("password", encryptedPassword)
	form.Set("auto_login", "False")

	req, err := http.NewRequest(http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Referer", loginURL)
	req.Header.Set("X-CSRFToken", csrf[1])
	resp, err = e.client.Do(req)
	if err != nil {
		return err
	}
	loginBody, _ := readAndClose(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("jumpserver login returned HTTP %d", resp.StatusCode)
	}
	if err := e.validateWebSession(); err != nil {
		return fmt.Errorf("jumpserver login did not create authenticated session: %w; login_response=%s", err, summarizeLoginResponse(loginBody))
	}
	return nil
}

func (e *WebTerminalExecutor) validateWebSession() error {
	return e.validateWebSessionForClient(e.client)
}

func (e *WebTerminalExecutor) validateWebSessionForClient(client *http.Client) error {
	profileURL := e.cfg.JumpServerBaseURL + "/api/v1/users/profile/"
	validator := sessionValidationClient(client.Jar, client.Timeout)
	resp, err := validator.Get(profileURL)
	if err != nil {
		return err
	}
	data, _ := readAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jumpserver web session is not authenticated, HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
}

func sessionValidationClient(jar http.CookieJar, timeout time.Duration) *http.Client {
	return &http.Client{
		Jar:     jar,
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (e *WebTerminalExecutor) setCookieHeader(cookieHeader string) {
	e.setCookieHeaderForClient(e.client, cookieHeader)
}

func (e *WebTerminalExecutor) setCookieHeaderForClient(client *http.Client, cookieHeader string) {
	base, _ := url.Parse(e.cfg.JumpServerBaseURL)
	cookies := make([]*http.Cookie, 0)
	for _, part := range strings.Split(cookieHeader, ";") {
		part = strings.TrimSpace(part)
		if part == "" || !strings.Contains(part, "=") {
			continue
		}
		pair := strings.SplitN(part, "=", 2)
		cookies = append(cookies, &http.Cookie{Name: pair[0], Value: pair[1], Path: "/"})
	}
	client.Jar.SetCookies(base, cookies)
}

func validCookieHeader(cookieHeader string) bool {
	if len(cookieHeader) == 0 || len(cookieHeader) > 48*1024 || strings.ContainsAny(cookieHeader, "\r\n\x00") {
		return false
	}
	parts := strings.Split(cookieHeader, ";")
	if len(parts) > 128 {
		return false
	}
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		pair := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(pair) != 2 || !validCookieName(pair[0]) || pair[1] == "" || strings.ContainsAny(pair[1], "\r\n\x00") {
			return false
		}
		if _, exists := seen[pair[0]]; exists {
			return false
		}
		seen[pair[0]] = struct{}{}
	}
	return true
}

func validCookieName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}

func encryptJumpServerPassword(password, publicKeyCookie string) (string, error) {
	if publicKeyCookie == "" {
		return password, nil
	}
	publicKeyCookie = strings.Trim(publicKeyCookie, `"`)
	publicKeyPEM, err := base64.StdEncoding.DecodeString(publicKeyCookie)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(publicKeyPEM)
	if block == nil {
		return "", errors.New("jumpserver public key pem decode failed")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if cert, certErr := x509.ParseCertificate(block.Bytes); certErr == nil {
			parsed = cert.PublicKey
		} else {
			return "", err
		}
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return "", errors.New("jumpserver public key is not rsa")
	}
	aesKey, err := randomAlphaNum(12)
	if err != nil {
		return "", err
	}
	keyCipher, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(aesKey))
	if err != nil {
		return "", err
	}
	passCipher, err := aesECBZeroEncrypt([]byte(password), fillAESKey(aesKey))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(keyCipher) + ":" + base64.StdEncoding.EncodeToString(passCipher), nil
}

func aesECBZeroEncrypt(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	padded := make([]byte, len(plain))
	copy(padded, plain)
	if rem := len(padded) % size; rem != 0 {
		padded = append(padded, bytes.Repeat([]byte{0}, size-rem)...)
	}
	if len(padded) == 0 {
		padded = bytes.Repeat([]byte{0}, size)
	}
	out := make([]byte, len(padded))
	for start := 0; start < len(padded); start += size {
		block.Encrypt(out[start:start+size], padded[start:start+size])
	}
	return out, nil
}

func fillAESKey(key string) []byte {
	out := make([]byte, 16)
	copy(out, []byte(key))
	return out
}

func randomAlphaNum(length int) (string, error) {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	var out strings.Builder
	for out.Len() < length {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(letters))))
		if err != nil {
			return "", err
		}
		out.WriteByte(letters[n.Int64()])
	}
	return out.String(), nil
}

func readAndClose(r io.ReadCloser) ([]byte, error) {
	defer r.Close()
	return io.ReadAll(r)
}

func summarizeLoginResponse(data []byte) string {
	text := string(data)
	text = regexp.MustCompile(`(?is)<script.*?</script>`).ReplaceAllString(text, " ")
	text = regexp.MustCompile(`(?is)<style.*?</style>`).ReplaceAllString(text, " ")
	text = regexp.MustCompile(`(?is)<[^>]+>`).ReplaceAllString(text, " ")
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "<empty>"
	}
	const limit = 240
	if len([]rune(text)) > limit {
		runes := []rune(text)
		text = string(runes[:limit])
	}
	return text
}

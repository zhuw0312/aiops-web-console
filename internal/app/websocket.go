package app

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	wsTextMessage   = 1
	wsBinaryMessage = 2
	wsCloseMessage  = 8
	wsPingMessage   = 9
	wsPongMessage   = 10
)

type simpleWebSocket struct {
	conn net.Conn
	r    *bufio.Reader
}

const simpleWebSocketReadTimeout = 10 * time.Minute

func dialAnySimpleWebSocket(rawURLs []string, header http.Header) (*simpleWebSocket, error) {
	var failures []string
	for _, rawURL := range rawURLs {
		conn, err := dialSimpleWebSocket(rawURL, header)
		if err == nil {
			return conn, nil
		}
		failures = append(failures, redactWebSocketURL(rawURL)+": "+err.Error())
	}
	return nil, errors.New(strings.Join(failures, "; "))
}

func redactWebSocketURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	q := parsed.Query()
	for _, key := range []string{"token", "target_id"} {
		if q.Get(key) != "" {
			q.Set(key, "<redacted>")
		}
	}
	parsed.RawQuery = q.Encode()
	return parsed.String()
}

func dialSimpleWebSocket(rawURL string, header http.Header) (*simpleWebSocket, error) {
	return dialSimpleWebSocketWithProtocols(rawURL, header, []string{"JMS-KOKO"})
}

func dialSimpleWebSocketWithProtocols(rawURL string, header http.Header, protocols []string) (*simpleWebSocket, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := parsed.Host
	dialHost := host
	if !strings.Contains(dialHost, ":") {
		if parsed.Scheme == "wss" {
			dialHost += ":443"
		} else {
			dialHost += ":80"
		}
	}
	var conn net.Conn
	if parsed.Scheme == "wss" {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", dialHost, &tls.Config{ServerName: parsed.Hostname()})
	} else {
		conn, err = net.DialTimeout("tcp", dialHost, 15*time.Second)
	}
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := parsed.RequestURI()
	if path == "" {
		path = "/"
	}
	var req bytes.Buffer
	req.WriteString("GET " + path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + host + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + key + "\r\n")
	if len(protocols) > 0 {
		req.WriteString("Sec-WebSocket-Protocol: " + strings.Join(protocols, ", ") + "\r\n")
	}
	for name, values := range header {
		for _, value := range values {
			req.WriteString(name + ": " + value + "\r\n")
		}
	}
	req.WriteString("\r\n")
	if _, err := conn.Write(req.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("jumpserver websocket upgrade returned HTTP %d", resp.StatusCode)
	}
	expected := computeWebSocketAccept(key)
	if resp.Header.Get("Sec-WebSocket-Accept") != expected {
		_ = conn.Close()
		return nil, errors.New("jumpserver websocket accept key mismatch")
	}
	return &simpleWebSocket{conn: conn, r: reader}, nil
}

func computeWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (ws *simpleWebSocket) Close() error {
	return ws.conn.Close()
}

func (ws *simpleWebSocket) WriteText(payload []byte) error {
	return ws.writeFrame(wsTextMessage, payload)
}

func (ws *simpleWebSocket) writeFrame(opcode int, payload []byte) error {
	var frame bytes.Buffer
	frame.WriteByte(0x80 | byte(opcode))
	maskBit := byte(0x80)
	length := len(payload)
	switch {
	case length < 126:
		frame.WriteByte(maskBit | byte(length))
	case length <= 65535:
		frame.WriteByte(maskBit | 126)
		_ = binary.Write(&frame, binary.BigEndian, uint16(length))
	default:
		frame.WriteByte(maskBit | 127)
		_ = binary.Write(&frame, binary.BigEndian, uint64(length))
	}
	mask := make([]byte, 4)
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	frame.Write(mask)
	masked := make([]byte, length)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	frame.Write(masked)
	_ = ws.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := ws.conn.Write(frame.Bytes())
	return err
}

func (ws *simpleWebSocket) ReadMessage(actionDeadline time.Time) (int, []byte, error) {
	for {
		opcode, payload, err := ws.readFrame(actionDeadline)
		if err != nil {
			return 0, nil, err
		}
		switch opcode {
		case wsPingMessage:
			_ = ws.writeFrame(wsPongMessage, payload)
			continue
		case wsPongMessage:
			continue
		case wsCloseMessage:
			return opcode, payload, io.EOF
		default:
			return opcode, payload, nil
		}
	}
}

func (ws *simpleWebSocket) readFrame(actionDeadline time.Time) (int, []byte, error) {
	readDeadline := time.Now().Add(simpleWebSocketReadTimeout)
	if !actionDeadline.IsZero() && actionDeadline.Before(readDeadline) {
		readDeadline = actionDeadline
	}
	_ = ws.conn.SetReadDeadline(readDeadline)
	head := make([]byte, 2)
	if _, err := io.ReadFull(ws.r, head); err != nil {
		return 0, nil, err
	}
	opcode := int(head[0] & 0x0f)
	masked := head[1]&0x80 != 0
	length := uint64(head[1] & 0x7f)
	switch length {
	case 126:
		var value uint16
		if err := binary.Read(ws.r, binary.BigEndian, &value); err != nil {
			return 0, nil, err
		}
		length = uint64(value)
	case 127:
		if err := binary.Read(ws.r, binary.BigEndian, &length); err != nil {
			return 0, nil, err
		}
	}
	var mask []byte
	if masked {
		mask = make([]byte, 4)
		if _, err := io.ReadFull(ws.r, mask); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(ws.r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return opcode, payload, nil
}

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func cleanTerminalText(value string) string {
	value = ansiPattern.ReplaceAllString(value, "")
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	for strings.Contains(value, "\b") {
		value = removeBackspace(value)
	}
	return value
}

func removeBackspace(value string) string {
	runes := []rune(value)
	out := make([]rune, 0, len(runes))
	for _, r := range runes {
		if r == '\b' {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func stripCommandMarkers(value, marker string) string {
	begin := "__" + marker + "_BEGIN__"
	end := "__" + marker + "_END__:"
	if idx := strings.LastIndex(value, begin); idx >= 0 {
		value = value[idx+len(begin):]
	}
	if idx := strings.LastIndex(value, end); idx >= 0 {
		value = value[:idx]
	}
	return strings.TrimSpace(value)
}

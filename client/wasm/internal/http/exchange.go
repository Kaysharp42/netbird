package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/netbirdio/netbird/util/embeddedroots"
)

const (
	maxUpload  = 4 << 20
	maxBody    = 64 << 20
	maxChunk   = 64 << 10
	maxHeaders = 32 << 10
	maxPairs   = 100
	maxName    = 128
	maxValue   = 8192
)

type code string
type phase string

const (
	invalid     code = "invalid_argument"
	large       code = "too_large"
	blocked     code = "blocked"
	protocol    code = "protocol"
	unsupported code = "unsupported"
	network     code = "network"
	tlsCode     code = "tls"
	offline     code = "not_connected"
	busy        code = "busy"
	timeout     code = "timeout"
	aborted     code = "aborted"
	closed      code = "closed"

	validate phase = "validate"
	dial     phase = "dial"
	headers  phase = "headers"
	body     phase = "body"
)

type failure struct {
	code  code
	phase phase
}

func (f failure) Error() string { return string(f.code) }

type field [2]string

func printable(s string) bool {
	for i := range len(s) {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			return false
		}
	}
	return true
}

func newRequest(method, raw string, fields []field, data []byte) (*http.Request, code) {
	if len(raw) > maxValue || len(data) > maxUpload || len(fields) > maxPairs {
		return nil, large
	}
	switch method {
	case "GET", "HEAD":
		if data != nil {
			return nil, invalid
		}
	case "POST", "PUT", "PATCH", "DELETE":
	default:
		return nil, invalid
	}
	u, ok := destination(raw)
	if !ok {
		return nil, blocked
	}
	var reader io.Reader
	if data != nil {
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, raw, reader)
	if err != nil {
		return nil, invalid
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "")
	req.Close = true
	size := len("Host: \r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n") + len(u.Host)
	if len(data) != 0 || method == "POST" || method == "PUT" || method == "PATCH" {
		size += len("Content-Length: \r\n") + len(strconv.Itoa(len(data)))
	}
	seen := make(map[string]bool, len(fields))
	for _, pair := range fields {
		k, v := pair[0], pair[1]
		size += len(k) + len(v) + 4
		if len(k) > maxName || len(v) > maxValue || size > maxHeaders {
			return nil, large
		}
		if !printable(v) || strings.TrimSpace(v) != v {
			return nil, invalid
		}
		switch k {
		case "accept", "content-type":
			if seen[k] {
				return nil, invalid
			}
			seen[k] = true
		case "cookie":
		case "origin":
			if seen[k] {
				return nil, invalid
			}
			if method == "GET" || method == "HEAD" || v != originOf(u) {
				return nil, blocked
			}
			seen[k] = true
		default:
			return nil, blocked
		}
		req.Header.Add(k, v)
	}
	return req, ""
}

// Inspect framing before net/http normalizes duplicate lengths and strips
// transfer encoding. Never retain body bytes in the header buffer.
type wireConn struct {
	net.Conn
	head   []byte
	ready  bool
	noBody bool
}

func (c *wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.ready {
		return n, err
	}
	for _, b := range p[:n] {
		if len(c.head) == maxHeaders {
			return 0, failure{large, headers}
		}
		if b == '\n' && (len(c.head) == 0 || c.head[len(c.head)-1] != '\r') {
			return 0, failure{protocol, headers}
		}
		c.head = append(c.head, b)
		if !bytes.HasSuffix(c.head, []byte("\r\n\r\n")) {
			continue
		}
		status, fields, _ := strings.Cut(string(c.head), "\r\n")
		if !printable(status) {
			return 0, failure{protocol, headers}
		}
		version, rest, ok := strings.Cut(status, " ")
		if !ok || (version != "HTTP/1.1" && version != "HTTP/1.0") || strings.HasPrefix(rest, " ") {
			return 0, failure{protocol, headers}
		}
		codePart := rest
		if len(rest) > 3 {
			if rest[3] != ' ' {
				return 0, failure{protocol, headers}
			}
			codePart = rest[:3]
		}
		if len(codePart) != 3 || !digits(codePart) {
			return 0, failure{protocol, headers}
		}
		noBody := c.noBody || codePart == "204" || codePart == "205" || codePart == "304"
		if reason := checkFields(fields, noBody); reason != "" {
			return 0, failure{reason, headers}
		}
		c.head = nil
		if codePart[0] == '1' && codePart != "101" {
			continue
		}
		c.ready = true
		break
	}
	if !c.ready && err == io.EOF && len(c.head) > 0 {
		return 0, failure{protocol, headers}
	}
	return n, err
}

func checkFields(raw string, noBody bool) code {
	var length, transfer bool
	count := 0
	for line := range strings.SplitSeq(raw, "\r\n") {
		if line == "" {
			break
		}
		count++
		k, v, ok := strings.Cut(line, ":")
		v = strings.TrimPrefix(v, " ")
		if count > maxPairs || len(k) > maxName || len(v) > maxValue {
			return large
		}
		if !ok || !token(k) || !printable(v) || strings.TrimSpace(v) != v {
			return protocol
		}
		switch strings.ToLower(k) {
		case "content-length":
			if length || transfer || !digits(v) {
				return protocol
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return protocol
			}
			if !noBody && n > maxBody {
				return large
			}
			length = true
		case "transfer-encoding":
			if length || transfer || !strings.EqualFold(v, "chunked") {
				return protocol
			}
			transfer = true
		case "trailer", "upgrade":
			return unsupported
		}
	}
	return ""
}

type dialFunc func(context.Context, string) (net.Conn, error)

// portalRootCAs is the WASM trust store. WASM has no system root store, so
// only the embedded ISRG (Let's Encrypt) roots are trusted. Certificates from
// other public CAs or internal/private CAs fail closed with tlsCode;
// supporting a private CA needs a separately reviewed explicit opt-in.
var portalRootCAs = embeddedroots.Get

func isFramingError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, part := range []string{
		"malformed http",
		"invalid header",
		"bad header",
		"invalid content-length",
		"bad content-length",
		"too many transfer encodings",
		"malformed chunk",
		"invalid chunk",
		"chunked encoding",
		"unexpected eof",
	} {
		if strings.Contains(msg, part) {
			return true
		}
	}
	return false
}

func exchangeError(err error) failure {
	var f failure
	if errors.As(err, &f) {
		return f
	}
	if strings.Contains(err.Error(), "response headers exceeded") {
		return failure{large, headers}
	}
	if isFramingError(err) {
		return failure{protocol, headers}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return failure{timeout, headers}
	}
	return failure{network, headers}
}

func exchange(ctx context.Context, due time.Time, t *http.Transport, connect dialFunc, req *http.Request, report func(phase)) (*http.Response, failure) {
	// Transport detaches dial cancellation from the request for connection
	// pooling. This single-use dial must follow the operation, including TLS.
	open := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialCtx, cancel := context.WithDeadline(ctx, due)
		defer cancel()
		conn, err := connect(dialCtx, addr)
		if err != nil {
			var f failure
			if errors.As(err, &f) {
				return nil, f
			}
			switch {
			case errors.Is(err, errBlocked):
				return nil, failure{blocked, dial}
			case errors.Is(err, errOffline):
				return nil, failure{offline, dial}
			default:
				return nil, failure{network, dial}
			}
		}
		if req.URL.Scheme == "https" {
			secure := tls.Client(conn, &tls.Config{
				ServerName: req.URL.Hostname(),
				MinVersion: tls.VersionTLS12,
				RootCAs:    portalRootCAs(),
			})
			if err := secure.HandshakeContext(dialCtx); err != nil {
				closeQuietly(conn)
				return nil, failure{tlsCode, dial}
			}
			conn = secure
		}
		if report != nil {
			report(headers)
		}
		return &wireConn{Conn: conn, noBody: req.Method == "HEAD"}, nil
	}
	t.DialContext, t.DialTLSContext = open, open
	t.Proxy = nil
	t.DisableKeepAlives, t.DisableCompression = true, true
	t.MaxResponseHeaderBytes = maxHeaders
	resp, err := t.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return nil, exchangeError(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return resp, failure{protocol, headers}
	}
	for _, k := range []string{"Content-Type", "Content-Encoding", "Location", "Content-Disposition", "Last-Modified", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if len(resp.Header.Values(k)) > 1 {
			return resp, failure{protocol, headers}
		}
	}
	if values := resp.Header.Values("Content-Encoding"); len(values) != 0 && !strings.EqualFold(values[0], "identity") {
		return resp, failure{unsupported, headers}
	}
	if req.Method != "HEAD" && resp.StatusCode != 204 && resp.StatusCode != 205 && resp.StatusCode != 304 && resp.ContentLength > maxBody {
		return resp, failure{large, headers}
	}
	return resp, failure{}
}

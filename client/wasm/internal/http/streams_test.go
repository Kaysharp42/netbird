package http

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func fixture(t *testing.T, serve func(net.Conn, *http.Request)) *streams {
	t.Helper()
	s := &streams{transport: func() *http.Transport { return &http.Transport{} }}
	s.connect = func(ctx context.Context, address string) (net.Conn, error) {
		if address != "app.test:80" {
			t.Errorf("unexpected dial: %s", address)
			return nil, errBlocked
		}
		client, server := net.Pipe()
		t.Cleanup(func() { closeQuietly(server) })
		go func() {
			defer closeQuietly(server)
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				t.Errorf("read fixture request: %v", err)
				return
			}
			serve(server, req)
		}()
		return client, nil
	}
	t.Cleanup(s.stop)
	return s
}

func openTest(t *testing.T, s *streams, id requestID, method string, data []byte) (*http.Response, failure) {
	t.Helper()
	req, reason := newRequest(method, "http://app.test/", nil, data)
	require.Empty(t, reason)
	o, f := s.reserve(id, time.Now().Add(10*time.Second))
	require.Empty(t, f)
	return o.open(req)
}

func readTest(t *testing.T, s *streams, id requestID) (part, failure) {
	t.Helper()
	o, f := s.pull(id)
	require.Empty(t, f)
	return o.read()
}

func TestRequestValidation(t *testing.T) {
	req, reason := newRequest("POST", "http://app.test/", []field{
		{"accept", "text/html"},
		{"content-type", "application/json"},
		{"origin", "http://app.test"},
		{"cookie", "a=1"},
		{"cookie", "b=2"},
	}, []byte{})
	require.Empty(t, reason)
	require.Equal(t, []string{"a=1", "b=2"}, req.Header.Values("Cookie"))
	require.Equal(t, []string{"application/json"}, req.Header.Values("Content-Type"))

	for _, pair := range []field{{"accept", "a"}, {"content-type", "a"}, {"origin", "http://app.test"}} {
		_, reason := newRequest("POST", "http://app.test/", []field{pair, pair}, nil)
		require.Equal(t, invalid, reason, pair[0])
	}
	_, reason = newRequest("POST", "https://app.test:8443/", []field{{"origin", "https://app.test:8443"}}, []byte("x"))
	require.Empty(t, reason)

	for _, tc := range []struct {
		method string
		raw    string
		fields []field
		data   []byte
		want   code
	}{
		{"GET", "http://app.test/", []field{{"host", "app.test"}}, nil, blocked},
		{"GET", "http://app.test/", []field{{"authorization", "x"}}, nil, blocked},
		{"GET", "http://app.test/", []field{{"referer", "http://app.test/"}}, nil, blocked},
		{"GET", "http://app.test/", []field{{"origin", "http://app.test"}}, nil, blocked},
		{"POST", "http://app.test/", []field{{"origin", "http://app.test:80"}}, nil, blocked},
		{"POST", "http://app.test/", []field{{"origin", "https://app.test"}}, nil, blocked},
		{"GET", "http://app.test/", nil, []byte{}, invalid},
		{"HEAD", "http://app.test/", nil, []byte{}, invalid},
		{"get", "http://app.test/", nil, nil, invalid},
		{"GET", "http://app.test:80/", nil, nil, blocked},
		{"GET", "https://app.test:443/", nil, nil, blocked},
		{"GET", "http://app.test", nil, nil, blocked},
		{"GET", "http://app.test?x", nil, nil, blocked},
		{"GET", "http://app.test/?x#y", nil, nil, blocked},
		{"GET", "http://@app.test/", nil, nil, blocked},
		{"GET", "http://user@app.test/", nil, nil, blocked},
		{"GET", "http://app.test/", make([]field, 0), nil, ""},
		{"POST", "http://app.test/", nil, nil, ""},
		{"POST", "http://app.test/", nil, []byte{}, ""},
		{"GET", "http://10.0.0.1/", nil, nil, ""},
	} {
		_, reason := newRequest(tc.method, tc.raw, tc.fields, tc.data)
		require.Equal(t, tc.want, reason, tc.method+" "+tc.raw)
	}
}

func TestBinaryRedirect(t *testing.T) {
	payload := bytes.Repeat([]byte{0, 255, 1, 128}, maxUpload/4)
	s := fixture(t, func(conn net.Conn, req *http.Request) {
		got, err := io.ReadAll(req.Body)
		if err != nil || !bytes.Equal(got, payload) || req.Host != "app.test" || req.Header.Get("Accept-Encoding") != "identity" || !req.Close {
			t.Error("upload or request headers changed")
		}
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 307 Redirect\r\nLocation: %%zz\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: %d\r\n\r\n", len(got)); err != nil {
			t.Error(err)
		}
		if _, err := conn.Write(got); err != nil {
			t.Error(err)
		}
	})
	resp, f := openTest(t, s, 1, "POST", payload)
	require.Empty(t, f)
	require.Equal(t, 307, resp.StatusCode)
	require.Equal(t, "%zz", resp.Header.Get("Location"))
	require.Equal(t, []string{"a=1", "b=2"}, resp.Header.Values("Set-Cookie"))
	var got []byte
	for seq := 0; ; seq++ {
		p, f := readTest(t, s, 1)
		require.Empty(t, f)
		require.Equal(t, seq, p.seq)
		if len(p.data) == 0 {
			break
		}
		require.LessOrEqual(t, len(p.data), maxChunk)
		got = append(got, p.data...)
	}
	require.True(t, bytes.Equal(payload, got), "binary echo changed")
	_, f = s.pull(1)
	require.Equal(t, closed, f.code)
	_, f = s.reserve(1, time.Now())
	require.Equal(t, invalid, f.code)
}

func TestLiveEventAndCancellation(t *testing.T) {
	for _, action := range []string{"abort", "stop", "timeout"} {
		t.Run(action, func(t *testing.T) {
			done := make(chan error, 1)
			s := fixture(t, func(conn net.Conn, _ *http.Request) {
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: x\n\n"); err != nil {
					done <- err
					return
				}
				_, err := conn.Read(make([]byte, 1))
				done <- err
			})
			_, f := openTest(t, s, 1, "GET", nil)
			require.Empty(t, f)
			_, f = s.reserve(1, time.Now())
			require.Equal(t, invalid, f.code)
			p, f := readTest(t, s, 1)
			require.Empty(t, f)
			require.Equal(t, "data: x\n\n", string(p.data))
			if action == "timeout" {
				s.mu.Lock()
				s.active[1].arm(time.Millisecond)
				s.mu.Unlock()
			} else {
				o, f := s.pull(1)
				require.Empty(t, f)
				result := make(chan failure, 1)
				go func() { _, f := o.read(); result <- f }()
				_, f = s.pull(1)
				require.Equal(t, busy, f.code)
				if action == "abort" {
					s.abort(1)
					s.abort(1)
				} else {
					s.stop()
				}
				require.Equal(t, failure{aborted, body}, <-result)
			}
			select {
			case err := <-done:
				require.ErrorIs(t, err, io.EOF)
			case <-time.After(2 * time.Second):
				t.Fatal("connection not released")
			}
			if action == "timeout" {
				_, f = s.pull(1)
				require.Equal(t, failure{timeout, body}, f)
			}
			_, f = s.pull(1)
			require.Equal(t, closed, f.code)
		})
	}
}

func TestFraming(t *testing.T) {
	for _, tc := range []struct {
		response string
		want     failure
	}{
		{"Content-Length: 67108865\r\n\r\n", failure{large, headers}},
		{"Content-Length: 18446744073709551616\r\n\r\n", failure{protocol, headers}},
		{"Content-Length: 999999999999999999999999\r\n\r\n", failure{protocol, headers}},
		{"Content-Length: 1\r\nContent-Length: 1\r\n\r\nx", failure{protocol, headers}},
		{"Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", failure{protocol, headers}},
		{"Trailer: Foo\r\n\r\n", failure{unsupported, headers}},
		{"Content-Encoding: gzip\r\n\r\n", failure{unsupported, headers}},
		{"X: " + strings.Repeat("x", maxHeaders) + "\r\n\r\n", failure{large, headers}},
		{"Transfer-Encoding: chunked\r\n\r\n0\r\nFoo: x\r\n\r\n", failure{protocol, body}},
		{"Transfer-Encoding: chunked\r\n\r\nZ\r\nx\r\n", failure{protocol, body}},
		{"Content-Length: 2\r\n\r\nx", failure{protocol, body}},
		{"Content-Length: abc\r\n\r\n", failure{protocol, headers}},
		{"Content-Length: -1\r\n\r\n", failure{protocol, headers}},
		{": x\r\n\r\n", failure{protocol, headers}},
		{"Bad Name: x\r\n\r\n", failure{protocol, headers}},
	} {
		t.Run(tc.response[:min(14, len(tc.response))], func(t *testing.T) {
			s := fixture(t, func(conn net.Conn, _ *http.Request) {
				if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n"+tc.response); err != nil && err != io.ErrClosedPipe {
					t.Error(err)
				}
			})
			_, f := openTest(t, s, 1, "GET", nil)
			if tc.want.phase == body {
				require.Empty(t, f)
				p, got := readTest(t, s, 1)
				f = got
				if len(p.data) > 0 {
					require.Equal(t, "x", string(p.data))
					_, f = readTest(t, s, 1)
				}
			}
			require.Equal(t, tc.want, f)
			_, f = s.pull(1)
			require.Equal(t, closed, f.code)
		})
	}
}

func TestPinnedDestination(t *testing.T) {
	for _, host := range []string{"localhost", "a.localhost", "127.1", "2130706433", "0177.0.0.1", "0x7f000001", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::ffff:a9fe:a9fe]", "[::ffff:192.0.2.1]", "[::ffff:0a00:1]", "[0:0:0:0:0:ffff:c000:201]", "[::1]", "[::]", "[fe80::1]", "[ff02::1]", "0.0.0.0", "255.255.255.255", "224.0.0.1", "169.254.169.254", "100.100.100.200", "[fd00:ec2::254]", "app.test.", "@app.test", "app.test:0", "app.test:65536", "app.test\\@example.test", "app.test/%zz"} {
		_, reason := newRequest("GET", "http://"+host+"/", nil, nil)
		require.Equal(t, blocked, reason, host)
	}
	for _, host := range []string{"[::ffff:c000:201]", "[::ffff:a00:1]"} {
		_, reason := newRequest("GET", "http://"+host+"/", nil, nil)
		require.Empty(t, reason, host)
	}
	for _, ip := range []string{"10.0.0.1", "100.64.0.2", "192.168.1.1", "fd00::1", "::ffff:10.0.0.1", "::ffff:c000:201"} {
		require.True(t, allowedIP(netip.MustParseAddr(ip)), ip)
	}
	for _, ip := range []string{"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "100.100.100.200", "::", "::1", "fe80::1", "ff02::1", "fd00:ec2::254", "::ffff:7f00:1", "::ffff:a9fe:a9fe"} {
		require.False(t, allowedIP(netip.MustParseAddr(ip)), ip)
	}
	var dials []netip.AddrPort
	answers := map[string][]string{
		"control.test": {"192.0.2.2"},
		"alias.test":   {"192.0.2.2"},
		"app.test":     {"192.0.2.1", "::ffff:127.0.0.1"},
	}
	r := route{
		deny: map[string]bool{"control.test": true},
		lookup: func(_ context.Context, host string) ([]string, error) {
			return answers[host], nil
		},
		connect: func(_ context.Context, a netip.AddrPort) (net.Conn, error) {
			dials = append(dials, a)
			return nil, errOffline
		},
	}
	for _, addr := range []string{"control.test:80", "192.0.2.2:80", "alias.test:80", "app.test:80"} {
		_, err := r.dial(t.Context(), addr)
		require.ErrorIs(t, err, errBlocked, addr)
	}
	require.Empty(t, dials)
	answers["app.test"] = []string{"::ffff:192.0.2.1"}
	_, err := r.dial(t.Context(), "app.test:443")
	require.ErrorIs(t, err, errOffline)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, dials)
}

func TestProtectedResolutionFailClosed(t *testing.T) {
	var dials []netip.AddrPort
	r := route{
		deny:   map[string]bool{"control.test": true},
		lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("resolver unavailable") },
		connect: func(_ context.Context, a netip.AddrPort) (net.Conn, error) {
			dials = append(dials, a)
			return nil, errOffline
		},
	}
	_, err := r.dial(t.Context(), "app.test:80")
	require.ErrorIs(t, err, errBlocked)
	r.lookup = func(_ context.Context, host string) ([]string, error) {
		if host == "control.test" {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return []string{"192.0.2.1"}, nil
	}
	_, err = r.dial(t.Context(), "app.test:443")
	require.ErrorIs(t, err, errOffline)
	require.Equal(t, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, dials)
}

func TestExchangeErrorClassification(t *testing.T) {
	require.Equal(t, failure{protocol, headers}, exchangeError(io.ErrUnexpectedEOF))
	require.Equal(t, failure{protocol, headers}, exchangeError(errors.New("net/http: HTTP/1.x transport connection broken: malformed HTTP response \"x\"")))
	require.Equal(t, failure{protocol, headers}, exchangeError(errors.New("net/http: HTTP/1.x transport connection broken: invalid Content-Length")))
	require.Equal(t, failure{network, headers}, exchangeError(errors.New("connection reset by peer")))
}

func TestHeaderAndIdleTimeouts(t *testing.T) {
	t.Run("headers", func(t *testing.T) {
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		s := fixture(t, func(net.Conn, *http.Request) { <-block })
		s.headerWait = 25 * time.Millisecond
		_, f := openTest(t, s, 1, "GET", nil)
		require.Equal(t, failure{timeout, headers}, f)
	})
	t.Run("idle between pulls", func(t *testing.T) {
		block := make(chan struct{})
		t.Cleanup(func() { close(block) })
		s := fixture(t, func(conn net.Conn, _ *http.Request) {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc")
			<-block
		})
		s.idleWait = 25 * time.Millisecond
		_, f := openTest(t, s, 1, "GET", nil)
		require.Empty(t, f)
		p, f := readTest(t, s, 1)
		require.Empty(t, f)
		require.Equal(t, "abc", string(p.data))
		require.Eventually(t, func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			return len(s.active) == 0
		}, time.Second, time.Millisecond)
		_, f = s.pull(1)
		require.Equal(t, failure{timeout, body}, f)
	})
}

func TestTLSHostVerificationAndSNI(t *testing.T) {
	pool, cert := testCertificate(t, "app.test")
	old := portalRootCAs
	portalRootCAs = func() *x509.CertPool { return pool }
	t.Cleanup(func() { portalRootCAs = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { closeQuietly(ln) })
	seen := make(chan [2]string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer closeQuietly(raw)
		secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{*cert}})
		if err := secure.HandshakeContext(t.Context()); err != nil {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(secure))
		if err != nil {
			return
		}
		seen <- [2]string{secure.ConnectionState().ServerName, req.Host}
		_, _ = io.WriteString(secure, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}()
	s := &streams{transport: func() *http.Transport { return &http.Transport{} }}
	s.connect = func(_ context.Context, address string) (net.Conn, error) {
		if address != "app.test:443" {
			t.Errorf("unexpected dial: %s", address)
			return nil, errBlocked
		}
		return net.Dial("tcp", ln.Addr().String())
	}
	t.Cleanup(s.stop)
	req, reason := newRequest("GET", "https://app.test/", nil, nil)
	require.Empty(t, reason)
	o, f := s.reserve(1, time.Now().Add(time.Second))
	require.Empty(t, f)
	resp, f := o.open(req)
	require.Empty(t, f)
	require.Equal(t, 200, resp.StatusCode)
	require.Equal(t, [2]string{"app.test", "app.test"}, <-seen)
}

func testCertificate(t *testing.T, host string) (*x509.CertPool, *tls.Certificate) {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Portal test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	return pool, &tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func TestTLSRejectsWrongHostname(t *testing.T) {
	pool, cert := testCertificate(t, "app.test")
	old := portalRootCAs
	portalRootCAs = func() *x509.CertPool { return pool }
	t.Cleanup(func() { portalRootCAs = old })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { closeQuietly(ln) })
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer closeQuietly(raw)
		secure := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{*cert}})
		_ = secure.HandshakeContext(t.Context())
	}()
	s := &streams{transport: func() *http.Transport { return &http.Transport{} }}
	s.connect = func(_ context.Context, address string) (net.Conn, error) {
		if address != "other.test:443" {
			t.Errorf("unexpected dial: %s", address)
			return nil, errBlocked
		}
		return net.Dial("tcp", ln.Addr().String())
	}
	t.Cleanup(s.stop)
	req, reason := newRequest("GET", "https://other.test/", nil, nil)
	require.Empty(t, reason)
	o, f := s.reserve(1, time.Now().Add(time.Second))
	require.Empty(t, f)
	_, f = o.open(req)
	require.Equal(t, failure{tlsCode, dial}, f)
}

func TestResponseLimit(t *testing.T) {
	for _, extra := range []bool{false, true} {
		s := fixture(t, func(conn net.Conn, _ *http.Request) {
			if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
				t.Error(err)
				return
			}
			block := make([]byte, maxChunk)
			for range maxBody / maxChunk {
				if _, err := conn.Write(block); err != nil {
					t.Error(err)
					return
				}
			}
			if extra {
				if _, err := conn.Write(block[:1]); err != nil {
					t.Error(err)
				}
			}
		})
		_, f := openTest(t, s, 1, "GET", nil)
		require.Empty(t, f)
		total := 0
		for {
			p, f := readTest(t, s, 1)
			if len(p.data) == 0 {
				if extra {
					require.Equal(t, failure{large, body}, f)
				} else {
					require.Empty(t, f)
				}
				break
			}
			total += len(p.data)
		}
		require.Equal(t, maxBody, total, "exact number of bytes delivered")
	}
}

func TestTimeoutRetention(t *testing.T) {
	s := fixture(t, func(conn net.Conn, _ *http.Request) {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
			t.Error(err)
		}
	})
	for id := requestID(1); id <= maxLive+1; id++ {
		_, f := openTest(t, s, id, "GET", nil)
		require.Empty(t, f)
		s.mu.Lock()
		s.active[id].arm(0)
		s.mu.Unlock()
	}
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.active) == 0
	}, time.Second, time.Millisecond)
	for id := requestID(1); id <= maxLive+1; id++ {
		s.abort(id)
	}
	s.abort(999)
	expired := 0
	for id := requestID(1); id <= maxLive+1; id++ {
		_, f := s.pull(id)
		if f == (failure{timeout, body}) {
			expired++
		} else {
			require.Equal(t, closed, f.code, "abort must not mask an expired operation")
		}
		_, f = s.pull(id)
		require.Equal(t, closed, f.code)
	}
	require.Equal(t, maxLive, expired, "bounded one-shot timeout reporting")
}

func TestNoBodyStatus(t *testing.T) {
	for _, tc := range []struct {
		name     string
		method   string
		response string
	}{
		{"head", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"},
		{"head large", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n"},
		{"204", "GET", "HTTP/1.1 204 No Content\r\n\r\n"},
		{"205", "GET", "HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n"},
		{"304", "GET", "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t, func(conn net.Conn, _ *http.Request) {
				if _, err := io.WriteString(conn, tc.response); err != nil && err != io.ErrClosedPipe {
					t.Error(err)
				}
			})
			req, reason := newRequest(tc.method, "http://app.test/", nil, nil)
			require.Empty(t, reason)
			o, f := s.reserve(1, time.Now().Add(time.Second))
			require.Empty(t, f)
			_, f = o.open(req)
			require.Empty(t, f)
			p, f := readTest(t, s, 1)
			require.Empty(t, f)
			require.Equal(t, 0, p.seq)
			require.Empty(t, p.data)
			_, f = s.pull(1)
			require.Equal(t, closed, f.code)
		})
	}
}

func TestIdleAbortAndWireStatus(t *testing.T) {
	t.Run("abort between pulls", func(t *testing.T) {
		s := fixture(t, func(conn net.Conn, _ *http.Request) {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
		})
		_, f := openTest(t, s, 1, "GET", nil)
		require.Empty(t, f)
		p, f := readTest(t, s, 1)
		require.Empty(t, f)
		require.Equal(t, "abc", string(p.data))
		s.abort(1)
		s.abort(1)
		s.abort(12345)
		_, f = s.pull(1)
		require.Equal(t, closed, f.code)
	})
	for _, tc := range []struct {
		name, status string
	}{
		{"101", "HTTP/1.1 101 Switching Protocols\r\n\r\n"},
		{"bad code", "HTTP/1.1 abc OK\r\n\r\n"},
		{"no separator", "HTTP/1.1 200OK\r\n\r\n"},
		{"bad version", "HTTP/2.0 200 OK\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture(t, func(conn net.Conn, _ *http.Request) {
				_, _ = io.WriteString(conn, tc.status)
			})
			_, f := openTest(t, s, 1, "GET", nil)
			require.Equal(t, failure{protocol, headers}, f)
		})
	}
}

func TestTLSFailureIsStructured(t *testing.T) {
	s := &streams{transport: func() *http.Transport { return &http.Transport{} }}
	s.connect = func(_ context.Context, address string) (net.Conn, error) {
		if address != "app.test:443" {
			t.Errorf("unexpected dial: %s", address)
			return nil, errBlocked
		}
		client, server := net.Pipe()
		closeQuietly(server)
		return client, nil
	}
	t.Cleanup(s.stop)
	req, reason := newRequest("GET", "https://app.test/", nil, nil)
	require.Empty(t, reason)
	o, f := s.reserve(1, time.Now().Add(time.Second))
	require.Empty(t, f)
	_, f = o.open(req)
	require.Equal(t, failure{tlsCode, dial}, f)
}

func TestStopDuringStart(t *testing.T) {
	s := &streams{stopped: true}
	started := s.beginStart()
	s.stop()
	started()
	_, f := s.reserve(1, time.Now().Add(time.Second))
	require.Equal(t, offline, f.code)
	s.beginStart()()
	t.Cleanup(s.stop)
	for id := requestID(1); id <= maxLive; id++ {
		_, f = s.reserve(id, time.Now().Add(time.Second))
		require.Empty(t, f)
	}
	_, f = s.reserve(maxLive+1, time.Now().Add(time.Second))
	require.Equal(t, busy, f.code)
}

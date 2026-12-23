package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// hostileServer serves through newHTTPServer, the constructor main uses, with
// timeouts short enough to observe.
func hostileServer(t *testing.T) string {
	t.Helper()
	cfg := defaultConfig()
	cfg.ReadHeaderTimeout = 300 * time.Millisecond
	cfg.BodyReadTimeout = 300 * time.Millisecond
	cfg.ReadTimeout = time.Second
	cfg.IdleTimeout = 300 * time.Millisecond
	ts := httptest.NewUnstartedServer(nil)
	ts.Config = newHTTPServer(cfg, "", newServer(cfg).handler())
	ts.Start()
	t.Cleanup(ts.Close)
	return ts.Listener.Addr().String()
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func write(t *testing.T, conn net.Conn, data string) {
	t.Helper()
	if _, err := io.WriteString(conn, data); err != nil {
		t.Fatal(err)
	}
}

// drain reads until the server closes the connection, failing if it never does.
func drain(t *testing.T, conn net.Conn) string {
	t.Helper()
	data, err := io.ReadAll(conn)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("the server never closed the connection")
	}
	return string(data)
}

func assertHealthy(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Post("http://"+addr+"/verify", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("healthy request failed: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("healthy request status = %d, want the 400 for a missing entry", response.StatusCode)
	}
}

const postHead = "POST /verify HTTP/1.1\r\nHost: x\r\n"

func TestSlowClientsAreCutOffAndOthersStillServed(t *testing.T) {
	addr := hostileServer(t)
	var headers, bodies []net.Conn
	for i := 0; i < 16; i++ {
		header := dial(t, addr)
		write(t, header, postHead+"X-Slow: ")
		body := dial(t, addr)
		write(t, body, postHead+"Content-Length: 100\r\n\r\n{")
		headers, bodies = append(headers, header), append(bodies, body)
	}
	assertHealthy(t, addr)
	for _, conn := range headers {
		drain(t, conn)
	}
	for _, conn := range bodies {
		if got := drain(t, conn); !strings.Contains(got, " 408 ") {
			t.Fatalf("slow body response = %q, want 408", got)
		}
	}
	assertHealthy(t, addr)
}

func TestOversizedBodyIsRefusedBeforeItIsSent(t *testing.T) {
	addr := hostileServer(t)
	conn := dial(t, addr)
	// Only the headers are sent, so a 413 can only mean nothing was buffered.
	write(t, conn, postHead+"Content-Length: 1073741824\r\n\r\n")
	if got := drain(t, conn); !strings.Contains(got, " 413 ") {
		t.Fatalf("response = %q, want 413", got)
	}
	assertHealthy(t, addr)
}

func TestOversizedHeadersAreRefused(t *testing.T) {
	addr := hostileServer(t)
	conn := dial(t, addr)
	write(t, conn, postHead+"X-Big: "+strings.Repeat("a", defaultMaxHeaderBytes+8192)+"\r\n\r\n")
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(status, " 431 ") {
		t.Fatalf("status = %q (%v), want 431", status, err)
	}
	assertHealthy(t, addr)
}

func TestPipelinedRequestsAreEachAnswered(t *testing.T) {
	addr := hostileServer(t)
	conn := dial(t, addr)
	write(t, conn, strings.Repeat("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", 20))
	if got := strings.Count(drain(t, conn), "HTTP/1.1 200 OK"); got != 20 {
		t.Fatalf("answered %d pipelined requests, want 20", got)
	}
	assertHealthy(t, addr)
}

func TestMalformedFramingIsRefused(t *testing.T) {
	for name, request := range map[string]string{
		"not HTTP":                "\x00\x01\x02\r\n\r\n",
		"bad chunk size":          postHead + "Transfer-Encoding: chunked\r\n\r\nzz\r\nhi\r\n",
		"conflicting lengths":     postHead + "Content-Length: 4\r\nContent-Length: 9\r\n\r\nabcd",
		"negative length":         postHead + "Content-Length: -1\r\n\r\n",
		"unknown transfer coding": postHead + "Transfer-Encoding: gzip\r\n\r\n",
		"body never finished":     postHead + "Content-Length: 50\r\n\r\n{}",
	} {
		t.Run(name, func(t *testing.T) {
			addr := hostileServer(t)
			conn := dial(t, addr)
			write(t, conn, request)
			got := drain(t, conn)
			if !strings.HasPrefix(got, "HTTP/1.1 4") && !strings.HasPrefix(got, "HTTP/1.1 501") {
				t.Fatalf("response = %q, want a refusal", got)
			}
			assertHealthy(t, addr)
		})
	}
}

func TestZeroBoundsAreRefused(t *testing.T) {
	for _, key := range []string{
		"READ_TIMEOUT", "READ_HEADER_TIMEOUT", "WRITE_TIMEOUT", "IDLE_TIMEOUT",
		"BODY_READ_TIMEOUT", "READY_CHECK_INTERVAL", "MAX_HEADER_BYTES",
	} {
		_, err := loadConfig(func(name string) string {
			if name == key {
				return "0"
			}
			return ""
		})
		if err == nil {
			t.Errorf("%s=0 was accepted", key)
		}
	}
}

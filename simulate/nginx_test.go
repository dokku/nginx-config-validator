package simulate

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dokku/nginx-config-validator/rules"
)

// instrument returns the fixture with headers that report the matched server, location and $request_filename added
// right after the opening brace of every server and location block, on the same line, so line numbers stay the same
func instrument(t *testing.T, config *rules.Config, source []byte) string {
	t.Helper()
	lines := strings.Split(string(source), "\n")
	headers := func(location string, server int) string {
		return fmt.Sprintf(" add_header X-Sim-Location %s always; add_header X-Sim-Server %d always; add_header X-Sim-Path $request_filename always;", location, server)
	}

	var walk func(nodes []*rules.Node, server int)
	walk = func(nodes []*rules.Node, server int) {
		for _, n := range nodes {
			if !n.IsBlock {
				continue
			}
			inner := server
			switch n.Name() {
			case "server":
				inner = n.Line
				lines[n.Line-1] = insertAfterBrace(t, lines[n.Line-1], headers("none", inner))
			case "location":
				lines[n.Line-1] = insertAfterBrace(t, lines[n.Line-1], headers(strconv.Itoa(n.Line), server))
			}
			walk(n.Children, inner)
		}
	}
	walk(config.Nodes, 0)
	return strings.Join(lines, "\n")
}

// insertAfterBrace inserts text after the first { of a line
func insertAfterBrace(t *testing.T, line string, text string) string {
	t.Helper()
	i := strings.Index(line, "{")
	if i < 0 {
		t.Fatalf("the block opening %q must have its { on the same line", line)
	}
	return line[:i+1] + text + line[i+1:]
}

// sendRequest sends a raw request, so the uri reaches nginx exactly as written, and returns the response
func sendRequest(request Request) (*http.Response, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(request.Address, strconv.Itoa(request.Port)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return nil, err
	}

	method := request.Method
	if method == "" {
		method = "GET"
	}
	raw := fmt.Sprintf("%s %s HTTP/1.0\r\n", method, request.URI)
	if request.Host != "" {
		raw = fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, request.URI, request.Host)
	}
	if _, err := conn.Write([]byte(raw + "\r\n")); err != nil {
		return nil, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	return response, nil
}

// TestTableAgainstNginx sends every request of the simulate table to real nginx running the instrumented fixture in
// a container, and compares the server, location and path nginx reports with the table. It runs only when
// SIMULATE_NGINX_IMAGE names the nginx image, and needs docker with host networking.
func TestTableAgainstNginx(t *testing.T) {
	image := os.Getenv("SIMULATE_NGINX_IMAGE")
	if image == "" {
		t.Skip("SIMULATE_NGINX_IMAGE is not set")
	}

	config := loadFixture(t)
	source, err := os.ReadFile(filepath.Join("testdata", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(instrument(t, config, source)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	name := fmt.Sprintf("nginx-config-validator-simulate-%d", os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "--name", name, "--network", "host", "--pids-limit", "64",
		"-v", dir+":/fixture:ro", image, "nginx", "-g", "daemon off;", "-c", "/fixture/nginx.conf")
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("docker", "logs", name).CombinedOutput(); err == nil && t.Failed() {
			t.Logf("nginx logs:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "--force", name).Run()
	})

	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", time.Second)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nginx did not start: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	for _, row := range table {
		if row.cannot || row.redirects {
			continue
		}
		t.Run(row.name, func(t *testing.T) {
			request := rowRequest(row)
			result, err := Simulate(config, request, "")
			if err != nil {
				t.Fatalf("Simulate: %v", err)
			}
			response, err := sendRequest(request)
			if err != nil {
				t.Fatalf("request: %v", err)
			}

			if row.status == 400 {
				if response.StatusCode != 400 {
					t.Errorf("nginx status = %d, want 400", response.StatusCode)
				}
				return
			}
			if row.status != 0 && response.StatusCode != row.status {
				t.Errorf("nginx status = %d, want %d", response.StatusCode, row.status)
			}
			if row.status == 301 && !strings.HasSuffix(response.Header.Get("Location"), result.Redirect) {
				t.Errorf("nginx Location = %q, simulate %q", response.Header.Get("Location"), result.Redirect)
			}

			wantLocation := "none"
			if result.Location != nil {
				wantLocation = strconv.Itoa(result.Location.Line)
			}
			if got := response.Header.Get("X-Sim-Location"); got != wantLocation {
				t.Errorf("nginx location = %q, simulate %q (a wrong redirects mark shows here too)", got, wantLocation)
			}
			if got := response.Header.Get("X-Sim-Server"); got != strconv.Itoa(result.Server.Line) {
				t.Errorf("nginx server = %q, simulate %d", got, result.Server.Line)
			}

			if row.path == "" || result.Upstream != "" || strings.ContainsAny(result.Path, "\r\n") {
				return
			}
			if got := response.Header.Get("X-Sim-Path"); got != result.Path {
				t.Errorf("nginx path = %q, simulate %q", got, result.Path)
			}
		})
	}
}

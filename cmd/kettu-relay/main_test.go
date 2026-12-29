package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/KettuAI/relay/internal/accesskey"
	"github.com/KettuAI/relay/internal/config"
	"github.com/KettuAI/relay/internal/web"
	"github.com/KettuAI/relay/relay"
)

type mockReleaseServer struct {
	mu      sync.Mutex
	tag     string
	archive []byte
	sums    string
	hits    atomic.Int32
	server  *httptest.Server
}

func newMockReleaseServer(t *testing.T) *mockReleaseServer {
	t.Helper()
	m := &mockReleaseServer{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.hits.Add(1)
		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.URL.Path {
		case "/release":
			rel := map[string]any{
				"tag_name": m.tag,
				"assets": []map[string]string{
					{"name": web.Archive, "browser_download_url": m.server.URL + "/download/" + web.Archive},
					{"name": web.Checksums, "browser_download_url": m.server.URL + "/download/" + web.Checksums},
				},
			}
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/" + web.Archive:
			_, _ = w.Write(m.archive)
		case "/download/" + web.Checksums:
			_, _ = io.WriteString(w, m.sums)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockReleaseServer) publish(t *testing.T, tag string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("<!doctype html><title>Kettu " + tag + "</title>")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "index.html",
		Mode:     0o644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	archive := buf.Bytes()
	sum := sha256.Sum256(archive)
	m.mu.Lock()
	m.tag = tag
	m.archive = archive
	m.sums = hex.EncodeToString(sum[:]) + "  " + web.Archive + "\n"
	m.mu.Unlock()
}

func (m *mockReleaseServer) updater(dir string) *web.Updater {
	host := strings.TrimPrefix(m.server.URL, "http://")
	return &web.Updater{
		Dir:           dir,
		Release:       m.server.URL + "/release",
		AllowedPrefix: m.server.URL + "/download/",
		Hosts:         []string{host},
	}
}

func TestRunWebUpdateDisabledModesDoNotDownload(t *testing.T) {
	m := newMockReleaseServer(t)
	m.publish(t, "v0.1.32")

	t.Run("KETTU_RELAY_WEB=off", func(t *testing.T) {
		dataDir := t.TempDir()
		cfg, err := config.Parse(func(k string) string {
			switch k {
			case "KETTU_RELAY_DATA":
				return dataDir
			case "KETTU_RELAY_WEB":
				return "off"
			default:
				return ""
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runWebUpdate(context.Background(), cfg, m.updater(filepath.Join(dataDir, "web")), &out); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out.String(), "KETTU_RELAY_WEB=off") {
			t.Fatalf("unexpected output: %q", out.String())
		}
		if m.hits.Load() != 0 {
			t.Fatalf("expected zero downloads, got %d requests", m.hits.Load())
		}
	})

	t.Run("IP-only mode", func(t *testing.T) {
		dataDir := t.TempDir()
		cfg, err := config.Parse(func(k string) string {
			switch k {
			case "KETTU_RELAY_DATA":
				return dataDir
			case "KETTU_RELAY_IP":
				return "203.0.113.7"
			default:
				return ""
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runWebUpdate(context.Background(), cfg, m.updater(filepath.Join(dataDir, "web")), &out); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out.String(), "IP address") {
			t.Fatalf("unexpected output: %q", out.String())
		}
		if m.hits.Load() != 0 {
			t.Fatalf("expected zero downloads, got %d requests", m.hits.Load())
		}
	})
}

func TestRunWebUpdateHotReloadKeepsConnectionsAlive(t *testing.T) {
	m := newMockReleaseServer(t)
	m.publish(t, "v0.1.30")

	dataDir := t.TempDir()
	webDir := filepath.Join(dataDir, "web")
	cfg, err := config.Parse(func(k string) string {
		if k == "KETTU_RELAY_DATA" {
			return dataDir
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}

	store, _, err := accesskey.Load(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	updater := m.updater(webDir)

	r, err := relay.New(relay.Options{
		Admission: accesskey.Admission{Store: store},
		Origin:    func(req *http.Request) string { return "http://" + req.Host },
		Address:   func(*http.Request) string { return "127.0.0.1" },
		Features: func() []string {
			features := []string{relay.FeatureAccessKey, relay.FeatureDrain}
			if dir, _ := updater.Current(); dir != "" {
				features = append(features, relay.FeatureWeb)
			}
			return features
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pages := web.Handler(updater, false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r.Handles(req.URL.Path) {
			r.ServeHTTP(w, req)
			return
		}
		pages.ServeHTTP(w, req)
	}))
	defer srv.Close()

	runCtx, stopRelay := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		updater.Run(runCtx, 24*time.Hour, nil)
	}()
	defer func() {
		stopRelay()
		<-runDone
	}()

	// Wait for the running relay to pull initial v0.1.30.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, tag := updater.Current(); tag == "v0.1.30" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, tag := updater.Current(); tag != "v0.1.30" {
		t.Fatalf("relay did not load initial copy: %q", tag)
	}

	// Connect a real host and device over WebSockets and exchange a frame.
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	dial := func(p string) *websocket.Conn {
		c, _, err := websocket.Dial(context.Background(), wsBase+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.CloseNow() })
		return c
	}
	readMsg := func(c *websocket.Conn) (websocket.MessageType, []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return typ, b
	}
	readJSON := func(c *websocket.Conn) map[string]string {
		t.Helper()
		_, b := readMsg(c)
		var out map[string]string
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	id := relay.HostID(key.Public().(ed25519.PublicKey))
	host := dial("/v1/hosts/" + id)
	nonce := readJSON(host)["nonce"]
	signIn, _ := json.Marshal(map[string]string{
		"type":      "sign-in",
		"publicKey": relay.Encode(key.Public().(ed25519.PublicKey)),
		"signature": relay.Encode(ed25519.Sign(key, relay.SignInText(srv.URL, id, nonce))),
		"token":     store.Key(),
	})
	if err := host.Write(context.Background(), websocket.MessageText, signIn); err != nil {
		t.Fatal(err)
	}
	if msg := readJSON(host); msg["type"] != "ready" {
		t.Fatalf("host not ready: %v", msg)
	}
	device := dial("/v1/hosts/" + id + "/connect")
	if err := device.Write(context.Background(), websocket.MessageText, []byte(`{"type":"connect","features":["drain"]}`)); err != nil {
		t.Fatal(err)
	}
	token := readJSON(host)["token"]
	accept := dial("/v1/hosts/" + id + "/accept/" + token)
	if msg := readJSON(device); msg["type"] != "joined" {
		t.Fatalf("device not joined: %v", msg)
	}
	if err := device.Write(context.Background(), websocket.MessageBinary, []byte("before-update")); err != nil {
		t.Fatal(err)
	}
	if _, b := readMsg(accept); string(b) != "before-update" {
		t.Fatalf("unexpected payload before update: %q", b)
	}

	// Publish v0.1.32 and run CLI `web update` using a fresh Updater instance.
	m.publish(t, "v0.1.32")
	var out bytes.Buffer
	if err := runWebUpdate(context.Background(), cfg, m.updater(webDir), &out); err != nil {
		t.Fatalf("runWebUpdate v0.1.32: %v", err)
	}
	if got := out.String(); got != "Updated web client from v0.1.30 to v0.1.32.\n" {
		t.Fatalf("unexpected CLI output: %q", got)
	}

	// HTTP serves v0.1.32 immediately.
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Kettu v0.1.32") {
		t.Fatalf("web page after update: %d %q", resp.StatusCode, body)
	}

	// Active host/device WebSocket connection is untouched and keeps forwarding frames.
	if err := device.Write(context.Background(), websocket.MessageBinary, []byte("after-update")); err != nil {
		t.Fatalf("device write after hot reload failed: %v", err)
	}
	if _, b := readMsg(accept); string(b) != "after-update" {
		t.Fatalf("unexpected payload after update: %q", b)
	}

	// Calling `web update` again reports already up to date.
	out.Reset()
	if err := runWebUpdate(context.Background(), cfg, m.updater(webDir), &out); err != nil {
		t.Fatalf("runWebUpdate up-to-date: %v", err)
	}
	if got := out.String(); got != "Web client is already up to date (v0.1.32).\n" {
		t.Fatalf("unexpected up-to-date CLI output: %q", got)
	}
}

func TestRunWebUpdateOfflineAndChecksumError(t *testing.T) {
	m := newMockReleaseServer(t)
	m.publish(t, "v0.1.30")

	dataDir := t.TempDir()
	webDir := filepath.Join(dataDir, "web")
	cfg, err := config.Parse(func(k string) string {
		if k == "KETTU_RELAY_DATA" {
			return dataDir
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runWebUpdate(context.Background(), cfg, m.updater(webDir), &out); err != nil {
		t.Fatalf("offline runWebUpdate: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "Updated web client to v0.1.30.") || !strings.Contains(got, "No running relay answered") {
		t.Fatalf("unexpected offline output: %q", got)
	}

	// A relay started afterwards immediately serves v0.1.30 from disk.
	later := &web.Updater{Dir: webDir}
	later.Load()
	if dir, tag := later.Current(); dir == "" || tag != "v0.1.30" {
		t.Fatalf("loaded after offline update: dir=%q tag=%q", dir, tag)
	}

	// Checksum failure returns a non-nil error.
	m.publish(t, "v0.1.32")
	m.mu.Lock()
	m.sums = strings.Repeat("0", 64) + "  " + web.Archive + "\n"
	m.mu.Unlock()
	out.Reset()
	if err := runWebUpdate(context.Background(), cfg, m.updater(webDir), &out); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum error, got %v", err)
	}
}

func TestShutdownServers(t *testing.T) {
	startLoopbackRuntime := func(t *testing.T) (*relayRuntime, *http.Server, string, string) {
		t.Helper()
		dataDir := t.TempDir()
		cfg, err := config.Parse(func(k string) string {
			switch k {
			case "KETTU_RELAY_DATA":
				return dataDir
			case "KETTU_RELAY_WEB":
				return "off"
			case "KETTU_RELAY_WEBHOOK_GRACE":
				return "30"
			default:
				return ""
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		store, _, err := accesskey.Load(dataDir, "")
		if err != nil {
			t.Fatal(err)
		}
		rt, err := newRelayRuntime(cfg, store, nil, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: rt.handler}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() {
			_ = srv.Close()
			if rt.webhooks != nil {
				rt.webhooks.Close()
			}
		})
		return rt, srv, "http://" + ln.Addr().String(), store.Key()
	}

	dialSignedInHost := func(t *testing.T, baseURL, key string) *websocket.Conn {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		id := relay.HostID(priv.Public().(ed25519.PublicKey))
		wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/v1/hosts/" + id
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatalf("dial relay host: %v", err)
		}
		t.Cleanup(func() { c.CloseNow() })

		_, raw, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		var ch map[string]string
		_ = json.Unmarshal(raw, &ch)
		signIn, _ := json.Marshal(map[string]string{
			"type":      "sign-in",
			"publicKey": relay.Encode(priv.Public().(ed25519.PublicKey)),
			"signature": relay.Encode(ed25519.Sign(priv, relay.SignInText(baseURL, id, ch["nonce"]))),
			"token":     key,
		})
		if err := c.Write(ctx, websocket.MessageText, signIn); err != nil {
			t.Fatalf("write sign-in: %v", err)
		}
		_, raw, err = c.Read(ctx)
		if err != nil {
			t.Fatalf("read ready: %v", err)
		}
		var ready map[string]string
		_ = json.Unmarshal(raw, &ready)
		if ready["type"] != "ready" {
			t.Fatalf("expected ready, got %v", ready)
		}
		return c
	}

	t.Run("in-flight webhook ack and HTTP request survive full relay drain", func(t *testing.T) {
		rt, srv, baseURL, key := startLoopbackRuntime(t)

		// Wrap handler so we can also hold a non-webhook HTTP request (like sync PUT) across shutdown.
		slowStarted := make(chan struct{})
		slowRelease := make(chan struct{})
		var releaseSlowOnce sync.Once
		releaseSlow := func() { releaseSlowOnce.Do(func() { close(slowRelease) }) }
		defer releaseSlow()
		baseHandler := srv.Handler
		srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow-inflight" {
				close(slowStarted)
				<-slowRelease
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "completed")
				return
			}
			baseHandler.ServeHTTP(w, r)
		})

		// Hold a relay host socket open, reading frames so close handshakes finish immediately,
		// but ignoring "drain" so r.Shutdown consumes its full relay deadline.
		stubbornHost := dialSignedInHost(t, baseURL, key)
		relayDrainSeen := make(chan struct{}, 1)
		relayClosed := make(chan int, 1)
		go func() {
			for {
				_, raw, err := stubbornHost.Read(context.Background())
				if err != nil {
					relayClosed <- int(websocket.CloseStatus(err))
					return
				}
				if strings.Contains(string(raw), `"drain"`) {
					select {
					case relayDrainSeen <- struct{}{}:
					default:
					}
				}
			}
		}()

		// Connect a webhook host and register an entry.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/v1/host?hostId=wh-shutdown-1"
		whConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + key}},
		})
		if err != nil {
			t.Fatalf("dial webhook host: %v", err)
		}
		t.Cleanup(func() { whConn.CloseNow() })
		if _, _, err := whConn.Read(ctx); err != nil {
			t.Fatalf("read welcome: %v", err)
		}
		entryID := "entry_shutdown_ack_1234"
		reg, _ := json.Marshal(map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		if err := whConn.Write(ctx, websocket.MessageText, reg); err != nil {
			t.Fatal(err)
		}
		if _, _, err := whConn.Read(ctx); err != nil {
			t.Fatalf("read webhooks_result: %v", err)
		}

		// Start an in-flight POST /hooks/<entry> and wait until the host receives the forwarded frame.
		hookReceived := make(chan string, 1)
		go func() {
			_, raw, err := whConn.Read(ctx)
			if err != nil {
				return
			}
			var msg map[string]any
			_ = json.Unmarshal(raw, &msg)
			if id, ok := msg["deliveryId"].(string); ok {
				hookReceived <- id
			}
		}()

		type hookOutcome struct {
			status int
			err    error
		}
		hookDone := make(chan hookOutcome, 1)
		go func() {
			resp, err := http.Post(baseURL+"/hooks/"+entryID, "application/json", strings.NewReader(`{"ok":true}`))
			if err != nil {
				hookDone <- hookOutcome{err: err}
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			hookDone <- hookOutcome{status: resp.StatusCode}
		}()
		deliveryID := <-hookReceived

		// Also start an in-flight plain HTTP request.
		slowDone := make(chan hookOutcome, 1)
		go func() {
			resp, err := http.Get(baseURL + "/slow-inflight")
			if err != nil {
				slowDone <- hookOutcome{err: err}
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			slowDone <- hookOutcome{status: resp.StatusCode}
		}()
		<-slowStarted

		// Trigger shutdown while the relay host is open, the webhook ack is pending, and /slow-inflight is active.
		shutdownDone := make(chan struct{})
		go func() {
			defer close(shutdownDone)
			shutdownServers(rt.core, rt.webhooks, srv, nil, shutdownTimeouts{
				relay: 150 * time.Millisecond,
				http:  1500 * time.Millisecond,
			}, nil)
		}()

		// Wait until after the relay drain deadline has elapsed and stubbornHost was force-closed with 1001.
		<-relayDrainSeen
		if code := <-relayClosed; code != relay.CloseGoingAway {
			t.Fatalf("relay host close status = %d, want %d", code, relay.CloseGoingAway)
		}

		// shutdownServers must STILL be waiting for the in-flight HTTP requests.
		time.Sleep(80 * time.Millisecond)
		select {
		case <-shutdownDone:
			t.Fatal("shutdownServers returned before in-flight HTTP requests completed")
		default:
		}

		// Now let the webhook ack and plain HTTP request finish.
		ack, _ := json.Marshal(map[string]any{
			"type":       "webhook_ack",
			"deliveryId": deliveryID,
			"status":     "accepted",
		})
		if err := whConn.Write(ctx, websocket.MessageText, ack); err != nil {
			t.Fatalf("write webhook_ack during shutdown: %v", err)
		}
		releaseSlow()

		res := <-hookDone
		if res.err != nil || res.status != http.StatusAccepted {
			t.Fatalf("in-flight webhook during shutdown: status=%d err=%v, want 202", res.status, res.err)
		}
		slowRes := <-slowDone
		if slowRes.err != nil || slowRes.status != http.StatusOK {
			t.Fatalf("in-flight HTTP request during shutdown: status=%d err=%v, want 200", slowRes.status, slowRes.err)
		}

		<-shutdownDone
		// After shutdownServers returns, the webhook host WebSocket should be closed too.
		readCtx, readCancel := context.WithTimeout(context.Background(), time.Second)
		defer readCancel()
		if _, _, err := whConn.Read(readCtx); err == nil {
			t.Fatal("expected webhook host WebSocket to close after shutdown")
		}
	})

	t.Run("in-flight webhook waiting for offline host returns 503 promptly", func(t *testing.T) {
		rt, srv, baseURL, key := startLoopbackRuntime(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/v1/host?hostId=wh-shutdown-2"
		whConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + key}},
		})
		if err != nil {
			t.Fatalf("dial webhook host: %v", err)
		}
		_, _, _ = whConn.Read(ctx)
		entryID := "entry_shutdown_wait_123"
		reg, _ := json.Marshal(map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		_ = whConn.Write(ctx, websocket.MessageText, reg)
		_, _, _ = whConn.Read(ctx)
		// Disconnect host so it enters the 30s reconnect grace window.
		_ = whConn.Close(websocket.StatusNormalClosure, "bye")
		time.Sleep(50 * time.Millisecond)

		type hookOutcome struct {
			status int
			err    error
		}
		hookDone := make(chan hookOutcome, 1)
		go func() {
			resp, err := http.Post(baseURL+"/hooks/"+entryID, "application/json", strings.NewReader(`{}`))
			if err != nil {
				hookDone <- hookOutcome{err: err}
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			hookDone <- hookOutcome{status: resp.StatusCode}
		}()
		time.Sleep(50 * time.Millisecond)

		start := time.Now()
		shutdownServers(rt.core, rt.webhooks, srv, nil, shutdownTimeouts{
			relay: 100 * time.Millisecond,
			http:  2 * time.Second,
		}, nil)
		elapsed := time.Since(start)

		res := <-hookDone
		if res.err != nil || res.status != http.StatusServiceUnavailable {
			t.Fatalf("waiting webhook on shutdown: status=%d err=%v, want 503", res.status, res.err)
		}
		if elapsed > time.Second {
			t.Fatalf("shutdown waited too long (%v) for offline webhook reconnect waiter", elapsed)
		}
	})

	t.Run("logs HTTP server shutdown errors", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		defer close(release)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(started)
				<-release
				w.WriteHeader(http.StatusOK)
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()

		reqDone := make(chan struct{})
		go func() {
			defer close(reqDone)
			resp, err := http.Get("http://" + ln.Addr().String() + "/slow")
			if err == nil {
				resp.Body.Close()
			}
		}()
		<-started

		var mu sync.Mutex
		var logs []string
		logf := func(format string, args ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		}

		shutdownServers(nil, nil, srv, nil, shutdownTimeouts{
			relay: 50 * time.Millisecond,
			http:  60 * time.Millisecond,
		}, logf)

		mu.Lock()
		joined := strings.Join(logs, "\n")
		mu.Unlock()
		if !strings.Contains(joined, "context deadline exceeded") {
			t.Fatalf("expected shutdown deadline error to be logged, got %q", joined)
		}
	})
}

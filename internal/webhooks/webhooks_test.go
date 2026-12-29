package webhooks

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
)

type fakeAuth struct {
	mu     sync.Mutex
	tokens map[string]Identity
	minGen uint64
}

func (a *fakeAuth) Authenticate(_ context.Context, cred string) (Identity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.tokens[cred]
	if !ok {
		return Identity{}, ErrUnauthorized
	}
	return id, nil
}

func (a *fakeAuth) IsStale(id Identity) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return id.Generation < a.minGen
}

func dialWebhookHost(t *testing.T, srv *httptest.Server, path, hostID, bearer string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + path + "?hostId=" + hostID
	var opts *websocket.DialOptions
	if bearer != "" {
		opts = &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + bearer}},
		}
	}
	conn, _, err := websocket.Dial(context.Background(), wsURL, opts)
	if err != nil {
		t.Fatalf("dial %s: %v", wsURL, err)
	}
	t.Cleanup(func() { conn.CloseNow() })
	return conn
}

func readJSON(t *testing.T, ctx context.Context, conn *websocket.Conn) map[string]any {
	t.Helper()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read ws: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return out
}

func writeJSONFrame(t *testing.T, ctx context.Context, conn *websocket.Conn, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatalf("write ws: %v", err)
	}
}

func TestWebhookForwardRoundtripAndHeaderFiltering(t *testing.T) {
	auth := &fakeAuth{
		tokens: map[string]Identity{
			"krk_secret": {Owner: "default", Generation: 1},
		},
	}
	storePath := filepath.Join(t.TempDir(), "webhooks.json")
	gw, err := New(Options{
		Auth:        auth,
		StorePath:   storePath,
		AckTimeout:  3 * time.Second,
		GracePeriod: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hostID := "wh-0123456789abcdef0123456789abcdef"
	entryID := "entry_0123456789abcdef"

	conn := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_secret")
	welcome := readJSON(t, ctx, conn)
	if welcome["type"] != "welcome" || welcome["hostId"] != hostID {
		t.Fatalf("unexpected welcome: %v", welcome)
	}

	writeJSONFrame(t, ctx, conn, map[string]any{"type": "hello", "hostId": hostID, "bots": []any{}})
	writeJSONFrame(t, ctx, conn, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
	reg := readJSON(t, ctx, conn)
	if reg["type"] != "webhooks_result" {
		t.Fatalf("expected webhooks_result, got %v", reg)
	}

	// Host echo loop that checks received payload and replies accepted.
	received := make(chan map[string]any, 1)
	go func() {
		msg := readJSON(t, ctx, conn)
		received <- msg
		writeJSONFrame(t, ctx, conn, map[string]any{
			"type":       "webhook_ack",
			"deliveryId": msg["deliveryId"],
			"status":     "accepted",
		})
	}()

	body := []byte(`{"event":"push","branch":"dev"}`)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/hooks/"+entryID+"?env=prod&token=abc", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Codeup-Token", "static-secret")
	req.Header.Set("X-Custom-Header", "hello")
	req.Header.Set("Cookie", "session=should-strip")
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("X-Forwarded-For", "5.6.7.8")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		rawResp, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 202, got %d: %s", resp.StatusCode, rawResp)
	}

	var respBody map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&respBody); err != nil {
		t.Fatal(err)
	}
	if respBody["ok"] != true {
		t.Fatalf("unexpected response body: %v", respBody)
	}

	frame := <-received
	if frame["type"] != "webhook" || frame["entryId"] != entryID || frame["method"] != "POST" {
		t.Fatalf("unexpected webhook frame: %v", frame)
	}
	if frame["query"] != "env=prod&token=abc" {
		t.Fatalf("unexpected query: %v", frame["query"])
	}
	decoded, err := base64.StdEncoding.DecodeString(frame["bodyBase64"].(string))
	if err != nil || !bytes.Equal(decoded, body) {
		t.Fatalf("decoded body mismatch: %q (%v)", decoded, err)
	}
	hdrs := frame["headers"].(map[string]any)
	if hdrs["x-codeup-token"] != "static-secret" || hdrs["x-custom-header"] != "hello" {
		t.Fatalf("missing expected headers: %v", hdrs)
	}
	for _, stripped := range []string{"cookie", "cf-connecting-ip", "x-forwarded-for", "host"} {
		if _, found := hdrs[stripped]; found {
			t.Fatalf("expected header %q to be stripped, got %v", stripped, hdrs)
		}
	}
}

func TestWebhookFirstFrameAuthAndMultiTenantIsolation(t *testing.T) {
	auth := &fakeAuth{
		tokens: map[string]Identity{
			"tok-alice": {Owner: "acc-alice"},
			"tok-bob":   {Owner: "acc-bob"},
		},
	}
	gw, err := New(Options{Auth: auth, AckTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sharedEntry := "entry_shared_12345678"

	// Alice connects using first-frame auth on alias path /v1/webhooks/host.
	alice := dialWebhookHost(t, srv, "/v1/webhooks/host", "wh-alice-1", "")
	writeJSONFrame(t, ctx, alice, map[string]any{"type": "auth", "token": "tok-alice"})
	if w := readJSON(t, ctx, alice); w["type"] != "welcome" {
		t.Fatalf("alice welcome: %v", w)
	}
	writeJSONFrame(t, ctx, alice, map[string]any{"type": "webhooks", "entryIds": []string{sharedEntry}})
	aliceReg := readJSON(t, ctx, alice)
	if len(aliceReg["taken"].([]any)) != 0 {
		t.Fatalf("alice should own entry, got %v", aliceReg)
	}

	// Bob tries to hijack Alice's entry -> must appear in taken.
	bob := dialWebhookHost(t, srv, "/v1/host", "wh-bob-1", "tok-bob")
	_ = readJSON(t, ctx, bob)
	writeJSONFrame(t, ctx, bob, map[string]any{"type": "webhooks", "entryIds": []string{sharedEntry}})
	bobReg := readJSON(t, ctx, bob)
	taken := bobReg["taken"].([]any)
	if len(taken) != 1 || taken[0] != sharedEntry {
		t.Fatalf("expected bob to see entry as taken, got %v", bobReg)
	}
}

func TestWebhookStatusCodesLimitsAndGraceReconnect(t *testing.T) {
	auth := &fakeAuth{
		tokens: map[string]Identity{
			"krk_1": {Owner: "default", Generation: 1},
		},
	}
	gw, err := New(Options{
		Auth:           auth,
		AckTimeout:     1500 * time.Millisecond,
		GracePeriod:    2 * time.Second,
		IPPerMinute:    50,
		EntryPerMinute: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw)
	defer srv.Close()

	// Method not allowed.
	resp, err := http.Get(srv.URL + "/hooks/entry_0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}

	// Unknown entry -> 404.
	resp, err = http.Post(srv.URL+"/hooks/entry_0123456789abcdef", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}

	// Body > 64 KiB -> 413.
	oversized := bytes.Repeat([]byte("a"), MaxBodyBytes+1)
	resp, err = http.Post(srv.URL+"/hooks/entry_0123456789abcdef", "text/plain", bytes.NewReader(oversized))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", resp.StatusCode)
	}

	// Query > 4 KiB -> 414.
	longQuery := strings.Repeat("q", MaxQueryBytes+1)
	resp, err = http.Post(srv.URL+"/hooks/entry_0123456789abcdef?"+longQuery, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestURITooLong {
		t.Fatalf("expected 414, got %d", resp.StatusCode)
	}

	// Register entry, disconnect host, send call during grace window, reconnect host -> 202.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entryID := "entry_grace_1234567890"
	hostID := "wh-grace-host"

	c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
	_ = readJSON(t, ctx, c1)
	writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
	_ = readJSON(t, ctx, c1)
	_ = c1.Close(websocket.StatusNormalClosure, "restart")

	// Wait briefly until detach completes.
	time.Sleep(50 * time.Millisecond)

	callDone := make(chan int, 1)
	go func() {
		r, postErr := http.Post(srv.URL+"/hooks/"+entryID, "application/json", strings.NewReader(`{"ok":1}`))
		if postErr != nil {
			callDone <- 0
			return
		}
		defer r.Body.Close()
		callDone <- r.StatusCode
	}()

	time.Sleep(150 * time.Millisecond)
	c2 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
	_ = readJSON(t, ctx, c2)
	msg := readJSON(t, ctx, c2)
	writeJSONFrame(t, ctx, c2, map[string]any{
		"type":       "webhook_ack",
		"deliveryId": msg["deliveryId"],
		"status":     "rejected",
		"reason":     "bot paused",
	})

	if code := <-callDone; code != http.StatusConflict {
		t.Fatalf("expected 409 conflict after grace reconnect, got %d", code)
	}
}

func TestWebhookPersistenceAndRevokeStale(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "webhooks.json")
	auth := &fakeAuth{
		tokens: map[string]Identity{
			"krk_v1": {Owner: "default", Generation: 1},
		},
		minGen: 1,
	}

	gw1, err := New(Options{Auth: auth, StorePath: storePath})
	if err != nil {
		t.Fatal(err)
	}
	srv1 := httptest.NewServer(gw1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entryID := "entry_persist_12345678"
	hostID := "wh-persist-host"

	c1 := dialWebhookHost(t, srv1, "/v1/host", hostID, "krk_v1")
	_ = readJSON(t, ctx, c1)
	writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
	_ = readJSON(t, ctx, c1)

	// Simulate key reset -> RevokeStale should disconnect c1.
	auth.mu.Lock()
	auth.minGen = 2
	auth.mu.Unlock()
	gw1.RevokeStale()
	if _, _, readErr := c1.Read(ctx); readErr == nil {
		t.Fatal("expected stale webhook host connection to close")
	}

	gw1.Close()
	srv1.Close()

	// Reload from disk into a fresh Gateway: entry binding must survive restart.
	gw2, err := New(Options{Auth: auth, StorePath: storePath, AckTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer gw2.Close()
	gw2.mu.Lock()
	binding, ok := gw2.entries[entryID]
	gw2.mu.Unlock()
	if !ok || binding.HostID != hostID || binding.Owner != "default" {
		t.Fatalf("persisted binding missing after reload: ok=%v binding=%+v", ok, binding)
	}
}

func TestWebhookGracePeriodSeparateFromAckTimeout(t *testing.T) {
	t.Run("reconnect past AckTimeout inside GracePeriod gets fresh ack window", func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{
			Auth:        auth,
			AckTimeout:  150 * time.Millisecond,
			GracePeriod: 1500 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		srv := httptest.NewServer(gw)
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		entryID := "entry_grace_window_1234"
		hostID := "wh-grace-cap-host"
		c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c1)
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		_ = readJSON(t, ctx, c1)
		_ = c1.Close(websocket.StatusNormalClosure, "restart")
		time.Sleep(50 * time.Millisecond)

		results := make(chan int, 1)
		go func() {
			r, postErr := http.Post(srv.URL+"/hooks/"+entryID, "application/json", strings.NewReader(`{"x":1}`))
			if postErr != nil {
				results <- 0
				return
			}
			defer r.Body.Close()
			_, _ = io.ReadAll(r.Body)
			results <- r.StatusCode
		}()

		// Reconnect well after AckTimeout (150ms) but inside GracePeriod (1500ms).
		time.Sleep(350 * time.Millisecond)
		c2 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c2)
		msg := readJSON(t, ctx, c2)
		// Spend part of the fresh ack window before replying.
		time.Sleep(70 * time.Millisecond)
		writeJSONFrame(t, ctx, c2, map[string]any{
			"type":       "webhook_ack",
			"deliveryId": msg["deliveryId"],
			"status":     "accepted",
		})

		if code := <-results; code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", code)
		}
	})

	t.Run("reconnect near end of grace window still gets full ack timeout", func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{
			Auth:        auth,
			AckTimeout:  300 * time.Millisecond,
			GracePeriod: 350 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		srv := httptest.NewServer(gw)
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		entryID := "entry_grace_edge_123456"
		hostID := "wh-grace-edge-host"
		c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c1)
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		_ = readJSON(t, ctx, c1)
		_ = c1.Close(websocket.StatusNormalClosure, "restart")
		time.Sleep(50 * time.Millisecond)

		results := make(chan int, 1)
		go func() {
			r, postErr := http.Post(srv.URL+"/hooks/"+entryID, "application/json", strings.NewReader(`{"x":2}`))
			if postErr != nil {
				results <- 0
				return
			}
			defer r.Body.Close()
			_, _ = io.ReadAll(r.Body)
			results <- r.StatusCode
		}()

		// Reconnect with ~120ms of grace left, then ack after 180ms (past grace end, inside AckTimeout).
		time.Sleep(180 * time.Millisecond)
		c2 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c2)
		msg := readJSON(t, ctx, c2)
		time.Sleep(160 * time.Millisecond)
		writeJSONFrame(t, ctx, c2, map[string]any{
			"type":       "webhook_ack",
			"deliveryId": msg["deliveryId"],
			"status":     "accepted",
		})

		if code := <-results; code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", code)
		}
	})

	t.Run("grace expiry returns 503 offline without leaking waiters", func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{
			Auth:        auth,
			AckTimeout:  50 * time.Millisecond,
			GracePeriod: 150 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		srv := httptest.NewServer(gw)
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		entryID := "entry_grace_expire_1234"
		hostID := "wh-grace-expire-host"
		c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c1)
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		_ = readJSON(t, ctx, c1)
		_ = c1.Close(websocket.StatusNormalClosure, "restart")
		time.Sleep(30 * time.Millisecond)

		start := time.Now()
		resp, err := http.Post(srv.URL+"/hooks/"+entryID, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusServiceUnavailable || body["error"] != "offline" {
			t.Fatalf("got %d %v, want 503 offline", resp.StatusCode, body)
		}
		// Should have waited roughly the remaining grace window (> AckTimeout of 50ms).
		if elapsed < 80*time.Millisecond {
			t.Fatalf("returned too early (%v), expected grace wait", elapsed)
		}
		gw.mu.Lock()
		waitersLen := len(gw.waiters)
		waiterCount := gw.waiterCount
		gw.mu.Unlock()
		if waitersLen != 0 || waiterCount != 0 {
			t.Fatalf("leaked waiters: map=%d count=%d", waitersLen, waiterCount)
		}
	})

	t.Run("caller disconnect stops wait in both reconnect and ack phases", func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{
			Auth:        auth,
			AckTimeout:  5 * time.Second,
			GracePeriod: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		srv := httptest.NewServer(gw)
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		entryID := "entry_cancel_phases_123"
		hostID := "wh-cancel-host"
		c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c1)
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
		_ = readJSON(t, ctx, c1)
		_ = c1.Close(websocket.StatusNormalClosure, "restart")
		time.Sleep(40 * time.Millisecond)

		// Phase 1: cancel while waiting for host reconnect.
		p1Ctx, p1Cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer p1Cancel()
		req1, _ := http.NewRequestWithContext(p1Ctx, http.MethodPost, srv.URL+"/hooks/"+entryID, strings.NewReader(`{}`))
		start := time.Now()
		resp1, err1 := http.DefaultClient.Do(req1)
		if err1 == nil {
			resp1.Body.Close()
		}
		if time.Since(start) > time.Second {
			t.Fatalf("phase 1 did not abort promptly on caller cancel: %v", time.Since(start))
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			gw.mu.Lock()
			wc := gw.waiterCount
			gw.mu.Unlock()
			if wc == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		gw.mu.Lock()
		if len(gw.waiters) != 0 || gw.waiterCount != 0 {
			gw.mu.Unlock()
			t.Fatalf("phase 1 leaked waiter after cancel")
		}
		gw.mu.Unlock()

		// Phase 2: host is online, receives webhook, never acks; caller cancels.
		c2 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
		_ = readJSON(t, ctx, c2)

		p2Ctx, p2Cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer p2Cancel()
		req2, _ := http.NewRequestWithContext(p2Ctx, http.MethodPost, srv.URL+"/hooks/"+entryID, strings.NewReader(`{"p":2}`))
		start = time.Now()
		resp2, err2 := http.DefaultClient.Do(req2)
		if err2 == nil {
			resp2.Body.Close()
		}
		if time.Since(start) > time.Second {
			t.Fatalf("phase 2 did not abort promptly on caller cancel: %v", time.Since(start))
		}
		// Ensure host received the webhook (meaning we were in phase 2) and pending map clears.
		_ = readJSON(t, ctx, c2)
		key := hostKey{owner: "default", hostID: hostID}
		deadline = time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			gw.mu.Lock()
			sess := gw.hosts[key]
			gw.mu.Unlock()
			if sess != nil {
				sess.pendingMu.Lock()
				n := len(sess.pending)
				sess.pendingMu.Unlock()
				if n == 0 {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("phase 2 pending delivery was not cleared after caller cancel")
	})

	t.Run("caps concurrent waiters per host and across gateway", func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{
			Auth:              auth,
			AckTimeout:        2 * time.Second,
			GracePeriod:       3 * time.Second,
			MaxWaitingPerHost: 2,
			MaxWaiting:        3,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		srv := httptest.NewServer(gw)
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		entryA := "entry_cap_host_a_123456"
		entryB := "entry_cap_host_b_123456"
		hostA := "wh-cap-host-a"
		hostB := "wh-cap-host-b"

		for _, pair := range [][2]string{{hostA, entryA}, {hostB, entryB}} {
			c := dialWebhookHost(t, srv, "/v1/host", pair[0], "krk_1")
			_ = readJSON(t, ctx, c)
			writeJSONFrame(t, ctx, c, map[string]any{"type": "webhooks", "entryIds": []string{pair[1]}})
			_ = readJSON(t, ctx, c)
			_ = c.Close(websocket.StatusNormalClosure, "restart")
		}
		time.Sleep(50 * time.Millisecond)

		waitForCount := func(want int) {
			t.Helper()
			dl := time.Now().Add(2 * time.Second)
			for time.Now().Before(dl) {
				gw.mu.Lock()
				got := gw.waiterCount
				gw.mu.Unlock()
				if got == want {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			gw.mu.Lock()
			got := gw.waiterCount
			gw.mu.Unlock()
			t.Fatalf("waiterCount = %d, want %d", got, want)
		}

		// Queue 2 calls for hostA (hits per-host cap of 2).
		resA := make(chan int, 2)
		for range 2 {
			go func() {
				r, err := http.Post(srv.URL+"/hooks/"+entryA, "application/json", strings.NewReader(`{}`))
				if err != nil {
					resA <- 0
					return
				}
				defer r.Body.Close()
				resA <- r.StatusCode
			}()
		}
		waitForCount(2)

		// 3rd call for hostA is rejected immediately without waiting.
		start := time.Now()
		rOverHost, err := http.Post(srv.URL+"/hooks/"+entryA, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		rOverHost.Body.Close()
		if rOverHost.StatusCode != http.StatusServiceUnavailable || time.Since(start) > time.Second {
			t.Fatalf("over per-host cap: status=%d elapsed=%v", rOverHost.StatusCode, time.Since(start))
		}

		// Queue 1 call for hostB (hits global cap of 3).
		resB := make(chan int, 1)
		go func() {
			r, err := http.Post(srv.URL+"/hooks/"+entryB, "application/json", strings.NewReader(`{}`))
			if err != nil {
				resB <- 0
				return
			}
			defer r.Body.Close()
			resB <- r.StatusCode
		}()
		waitForCount(3)

		// 2nd call for hostB is rejected immediately by the global cap.
		start = time.Now()
		rOverGlobal, err := http.Post(srv.URL+"/hooks/"+entryB, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		rOverGlobal.Body.Close()
		if rOverGlobal.StatusCode != http.StatusServiceUnavailable || time.Since(start) > time.Second {
			t.Fatalf("over global cap: status=%d elapsed=%v", rOverGlobal.StatusCode, time.Since(start))
		}

		// Reconnect both hosts and ack all 3 queued calls.
		cA := dialWebhookHost(t, srv, "/v1/host", hostA, "krk_1")
		_ = readJSON(t, ctx, cA)
		for range 2 {
			msg := readJSON(t, ctx, cA)
			writeJSONFrame(t, ctx, cA, map[string]any{"type": "webhook_ack", "deliveryId": msg["deliveryId"], "status": "accepted"})
		}
		cB := dialWebhookHost(t, srv, "/v1/host", hostB, "krk_1")
		_ = readJSON(t, ctx, cB)
		msgB := readJSON(t, ctx, cB)
		writeJSONFrame(t, ctx, cB, map[string]any{"type": "webhook_ack", "deliveryId": msgB["deliveryId"], "status": "accepted"})

		for range 2 {
			if code := <-resA; code != http.StatusAccepted {
				t.Fatalf("hostA queued call status = %d, want 202", code)
			}
		}
		if code := <-resB; code != http.StatusAccepted {
			t.Fatalf("hostB queued call status = %d, want 202", code)
		}
		waitForCount(0)
	})
}

// A delivery finds the session as soon as it is attached, which is before its welcome is written.
func TestDeliverWaitsForTheWelcome(t *testing.T) {
	s := &hostSession{welcomed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	// Writing would panic, as the session has no connection.
	if err := s.deliver(ctx, map[string]string{"type": "webhook"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deliver before the welcome = %v, want the context's error", err)
	}
}

func TestDeliverRejectsRetiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &hostSession{welcomed: make(chan struct{})}
		payload := map[string]string{"type": "webhook"}
		result := make(chan error, 1)
		go func() { result <- s.deliver(t.Context(), payload) }()
		synctest.Wait() // Delivery is waiting for the welcome.

		s.closing.Store(true)
		if err := s.deliver(t.Context(), payload); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("new delivery = %v, want closed", err)
		}
		close(s.welcomed)
		if err := <-result; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("waiting delivery = %v, want closed", err)
		}
	})
}

func TestWebhookDrainReleasesWaitersWhileKeepingOnlineHosts(t *testing.T) {
	auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
	gw, err := New(Options{
		Auth:        auth,
		AckTimeout:  2 * time.Second,
		GracePeriod: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	onlineEntry := "entry_drain_online_1234"
	offlineEntry := "entry_drain_offline_123"
	onlineConn := dialWebhookHost(t, srv, "/v1/host", "wh-drain-online", "krk_1")
	_ = readJSON(t, ctx, onlineConn)
	writeJSONFrame(t, ctx, onlineConn, map[string]any{"type": "webhooks", "entryIds": []string{onlineEntry}})
	_ = readJSON(t, ctx, onlineConn)

	offlineConn := dialWebhookHost(t, srv, "/v1/host", "wh-drain-offline", "krk_1")
	_ = readJSON(t, ctx, offlineConn)
	writeJSONFrame(t, ctx, offlineConn, map[string]any{"type": "webhooks", "entryIds": []string{offlineEntry}})
	_ = readJSON(t, ctx, offlineConn)
	_ = offlineConn.Close(websocket.StatusNormalClosure, "bye")
	time.Sleep(40 * time.Millisecond)

	offlineDone := make(chan int, 1)
	go func() {
		r, err := http.Post(srv.URL+"/hooks/"+offlineEntry, "application/json", strings.NewReader(`{}`))
		if err != nil {
			offlineDone <- 0
			return
		}
		defer r.Body.Close()
		offlineDone <- r.StatusCode
	}()
	time.Sleep(40 * time.Millisecond)

	gw.Drain()

	// Offline waiter wakes up immediately with 503.
	select {
	case code := <-offlineDone:
		if code != http.StatusServiceUnavailable {
			t.Fatalf("offline waiter status = %d, want 503", code)
		}
	case <-time.After(time.Second):
		t.Fatal("offline waiter did not wake up on Drain")
	}

	// New host upgrades are rejected with 503 shutting_down.
	resp, err := http.Get(srv.URL + "/v1/host?hostId=wh-drain-new")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("new host during Drain: status = %d, want 503", resp.StatusCode)
	}

	// Already-connected host still completes webhook forwarding until Close is called.
	onlineDone := make(chan int, 1)
	go func() {
		r, err := http.Post(srv.URL+"/hooks/"+onlineEntry, "application/json", strings.NewReader(`{"ok":1}`))
		if err != nil {
			onlineDone <- 0
			return
		}
		defer r.Body.Close()
		onlineDone <- r.StatusCode
	}()
	msg := readJSON(t, ctx, onlineConn)
	writeJSONFrame(t, ctx, onlineConn, map[string]any{
		"type":       "webhook_ack",
		"deliveryId": msg["deliveryId"],
		"status":     "accepted",
	})
	if code := <-onlineDone; code != http.StatusAccepted {
		t.Fatalf("online host during Drain: status = %d, want 202", code)
	}
}

func TestWebhookCorruptRouteStoreRecoversOnStartup(t *testing.T) {
	cases := []struct {
		name    string
		corrupt []byte
	}{
		{"truncated JSON", []byte(`{"version":1,"entries":{`)},
		{"empty file", []byte{}},
		{"null JSON", []byte("null\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			storePath := filepath.Join(dir, "webhooks.json")
			if err := os.WriteFile(storePath, tc.corrupt, 0o600); err != nil {
				t.Fatal(err)
			}

			fixedNow := time.UnixMilli(1700000000456)
			auth := &fakeAuth{
				tokens: map[string]Identity{
					"krk_1": {Owner: "default", Generation: 1},
				},
			}
			var logs bytes.Buffer
			gw, err := New(Options{
				Auth:       auth,
				StorePath:  storePath,
				AckTimeout: 2 * time.Second,
				Now:        func() time.Time { return fixedNow },
				Logf:       func(format string, args ...any) { logs.WriteString(strings.TrimSpace(format) + "\n") },
			})
			if err != nil {
				t.Fatalf("New failed on corrupt route store: %v", err)
			}
			defer gw.Close()

			// Entries start empty and corrupt file is preserved aside.
			gw.mu.Lock()
			entryCount := len(gw.entries)
			gw.mu.Unlock()
			if entryCount != 0 {
				t.Fatalf("expected empty entries on recovery, got %d", entryCount)
			}
			asidePath := storePath + ".corrupt-1700000000456"
			preserved, err := os.ReadFile(asidePath)
			if err != nil {
				t.Fatalf("corrupt store not preserved at %s: %v", asidePath, err)
			}
			if !bytes.Equal(preserved, tc.corrupt) {
				t.Fatalf("preserved bytes = %q, want %q", preserved, tc.corrupt)
			}
			if logs.Len() == 0 {
				t.Fatal("expected warning log when quarantining corrupt route store")
			}

			// Reconnecting host re-registers routes and rebuilds webhooks.json.
			srv := httptest.NewServer(gw)
			defer srv.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			hostID := "wh-recover-host"
			entryID := "entry_recover_12345678"
			conn := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
			_ = readJSON(t, ctx, conn)
			writeJSONFrame(t, ctx, conn, map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
			reg := readJSON(t, ctx, conn)
			if reg["type"] != "webhooks_result" {
				t.Fatalf("expected webhooks_result, got %v", reg)
			}

			// Reloading into a fresh Gateway reads the rebuilt webhooks.json cleanly.
			gw2, err := New(Options{Auth: auth, StorePath: storePath})
			if err != nil {
				t.Fatalf("New after rebuild failed: %v", err)
			}
			defer gw2.Close()
			gw2.mu.Lock()
			binding, ok := gw2.entries[entryID]
			gw2.mu.Unlock()
			if !ok || binding.HostID != hostID || binding.Owner != "default" {
				t.Fatalf("rebuilt binding missing after reload: ok=%v binding=%+v", ok, binding)
			}
		})
	}
}

func TestWebhookRegisterEntriesRollsBackOnSaveFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory read-only permissions differ on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses 0o500 directory permissions")
	}

	dir := t.TempDir()
	storePath := filepath.Join(dir, "webhooks.json")
	auth := &fakeAuth{
		tokens: map[string]Identity{
			"krk_1": {Owner: "default", Generation: 1},
		},
	}
	var logMu sync.Mutex
	var logs bytes.Buffer
	gw, err := New(Options{
		Auth:       auth,
		StorePath:  storePath,
		AckTimeout: 2 * time.Second,
		Logf: func(format string, args ...any) {
			logMu.Lock()
			defer logMu.Unlock()
			logs.WriteString(strings.TrimSpace(format) + "\n")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	srv := httptest.NewServer(gw)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	hostID := "wh-savefail-host"
	initialEntry := "entry_initial_12345678"
	newEntry := "entry_new_fail_12345678"

	// Register initial entry while directory is writable.
	c1 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
	_ = readJSON(t, ctx, c1)
	writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{initialEntry}})
	if reg := readJSON(t, ctx, c1); reg["type"] != "webhooks_result" {
		t.Fatalf("initial registration: %v", reg)
	}

	// Make directory read-only so saveEntriesMapLocked fails.
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	// Re-registering the exact same unchanged set does not write and still succeeds.
	writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{initialEntry}})
	if reg := readJSON(t, ctx, c1); reg["type"] != "webhooks_result" {
		t.Fatalf("unchanged re-registration failed: %v", reg)
	}

	// Attempting to add a new entry (and drop initialEntry) fails persistence:
	// the gateway must roll back in-memory entries and close the host socket with 1011
	// instead of acknowledging success.
	writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{newEntry}})
	_, _, readErr := c1.Read(ctx)
	if readErr == nil {
		t.Fatal("expected host socket to close on route persistence failure")
	}
	if status := websocket.CloseStatus(readErr); status != websocket.StatusInternalError {
		t.Fatalf("close status = %d (%v), want 1011", status, readErr)
	}

	// In-memory state must match disk: initialEntry preserved, newEntry absent.
	gw.mu.Lock()
	_, hasInitial := gw.entries[initialEntry]
	_, hasNew := gw.entries[newEntry]
	gw.mu.Unlock()
	if !hasInitial || hasNew {
		t.Fatalf("entries did not roll back: hasInitial=%v hasNew=%v", hasInitial, hasNew)
	}

	resp, err := http.Post(srv.URL+"/hooks/"+newEntry, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unpersisted entry status = %d, want 404", resp.StatusCode)
	}

	logMu.Lock()
	logLen := logs.Len()
	logMu.Unlock()
	if logLen == 0 {
		t.Fatal("expected error log on persistence failure")
	}

	// Once directory permissions are restored, reconnecting and registering succeeds.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c2 := dialWebhookHost(t, srv, "/v1/host", hostID, "krk_1")
	_ = readJSON(t, ctx, c2)
	writeJSONFrame(t, ctx, c2, map[string]any{"type": "webhooks", "entryIds": []string{initialEntry, newEntry}})
	reg := readJSON(t, ctx, c2)
	if reg["type"] != "webhooks_result" || len(reg["entryIds"].([]any)) != 2 {
		t.Fatalf("recovery registration failed: %v", reg)
	}
}

// A net.Pipe write completes only when the peer reads it. Together with
// synctest.Wait this lets a test hold the close frame in flight while the
// server consumes an application frame, without sleeps or production hooks.
type hostPipe struct {
	*httptest.ResponseRecorder
	gw             *Gateway
	client, server net.Conn
	upgraded, done chan struct{}
}

func (p *hostPipe) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	close(p.upgraded)
	return p.server, bufio.NewReadWriter(bufio.NewReader(p.server), bufio.NewWriter(p.server)), nil
}

func (p *hostPipe) RoundTrip(r *http.Request) (*http.Response, error) {
	go func() {
		defer close(p.done)
		p.gw.ServeHostWS(p, r)
	}()
	select {
	case <-p.upgraded:
		resp := p.Result()
		resp.Body = p.client
		return resp, nil
	case <-p.done:
		return p.Result(), nil
	}
}

func newPipeGateway(t *testing.T) *Gateway {
	t.Helper()
	auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
	gw, err := New(Options{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	return gw
}

func openHostPipe(t *testing.T, gw *Gateway, hostID string, header http.Header) (*websocket.Conn, *hostPipe) {
	t.Helper()
	client, server := net.Pipe()
	p := &hostPipe{
		ResponseRecorder: httptest.NewRecorder(),
		gw:               gw,
		client:           client,
		server:           server,
		upgraded:         make(chan struct{}),
		done:             make(chan struct{}),
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	c, _, err := websocket.Dial(t.Context(), "ws://pipe/v1/host?hostId="+hostID, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: p},
		HTTPHeader: header,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c, p
}

func dialHostPipe(t *testing.T, gw *Gateway, hostID string) (*websocket.Conn, *hostPipe) {
	t.Helper()
	c, p := openHostPipe(t, gw, hostID, http.Header{"Authorization": {"Bearer krk_1"}})
	if msg := readJSON(t, t.Context(), c); msg["type"] != "welcome" {
		t.Fatalf("expected welcome, got %v", msg)
	}
	synctest.Wait()
	return c, p
}

type failedHijacker struct {
	http.ResponseWriter
	conn net.Conn
}

func (w failedHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, nil, net.ErrClosed
}

func TestHostUpgrade(t *testing.T) {
	w := httptest.NewRecorder()
	upgrade := &hostUpgrade{ResponseWriter: w}
	if err := http.NewResponseController(upgrade).Flush(); err != nil || !w.Flushed {
		t.Fatalf("wrapped writer did not flush: %v", err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	upgrade.ResponseWriter = failedHijacker{w, server}
	if _, _, err := upgrade.Hijack(); !errors.Is(err, net.ErrClosed) || upgrade.transport != nil {
		t.Fatalf("failed hijack retained transport=%v, err=%v", upgrade.transport != nil, err)
	}
}

func TestHostUpgradeWithoutHijacker(t *testing.T) {
	gw := newPipeGateway(t)
	r := httptest.NewRequest(http.MethodGet, "/v1/host?hostId=no-hijack", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(make([]byte, 16)))
	w := httptest.NewRecorder()
	gw.ServeHostWS(w, r)
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("non-hijackable writer returned %d, want 501", w.Code)
	}
}

func TestGatewayCloseDuringAuthentication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		_, p := openHostPipe(t, gw, "auth-pending", nil)
		synctest.Wait()
		start := time.Now()
		gw.Close()
		synctest.Wait()
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("shutdown waited %v for first-frame authentication", elapsed)
		}
		select {
		case <-p.done:
		default:
			t.Fatal("shutdown left first-frame authentication blocked")
		}
	})
}

func TestReadErrorReleasesTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		_, p := dialHostPipe(t, gw, "read-error")
		if err := p.client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		// Fail the server read without closing either end of the pipe.
		if err := p.server.SetReadDeadline(time.Unix(1, 0)); err != nil {
			t.Fatal(err)
		}
		<-p.done
		var b [1]byte
		if _, err := p.client.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after handler exit, got %v", err)
		}
	})
}

func TestReadHandlerWaitsForRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		c, p := dialHostPipe(t, gw, "retiring-host")
		// Pause between claiming retirement and running the close goroutine.
		gw.mu.Lock()
		s := gw.hosts[hostKey{owner: "default", hostID: "retiring-host"}]
		gw.retireLocked(s)
		gw.mu.Unlock()
		// An error can now end the read loop. Only the owner should cancel.
		if err := c.CloseNow(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-p.done:
			t.Fatal("handler returned before the retirement owner finished")
		default:
		}
		gw.finishClose(s, CloseReplaced, "replaced")
		<-p.done
	})
}

func TestRetiredSessionRejectsReplies(t *testing.T) {
	s := &hostSession{pending: make(map[string]chan webhookAckResult)}
	pending := s.registerPending("in-flight")
	s.closing.Store(true)
	if err := s.writeJSON(t.Context(), map[string]string{"type": "pong"}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("retired pong write = %v, want closed", err)
	}
	// An ack decoded before retirement cannot preempt failAllPending.
	s.resolvePending("in-flight", webhookAckResult{status: "accepted"})
	s.failAllPending("offline")
	if res := <-pending; res.status != "offline" {
		t.Fatalf("retired ack status = %q, want offline", res.status)
	}
}

func TestGatewayCloseWithoutTransport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		_, p := dialHostPipe(t, gw, "no-transport")
		gw.mu.Lock()
		gw.hosts[hostKey{owner: "default", hostID: "no-transport"}].transport = nil
		gw.mu.Unlock()
		gw.Close()
		<-p.done
	})
}

func withholdCloseReply(t *testing.T, gw *Gateway, authenticated bool) *hostPipe {
	t.Helper()
	var c *websocket.Conn
	var p *hostPipe
	if authenticated {
		c, p = dialHostPipe(t, gw, "binary-host")
	} else {
		c, p = openHostPipe(t, gw, "binary-host", nil)
	}
	if err := c.Write(t.Context(), websocket.MessageBinary, []byte("invalid")); err != nil {
		t.Fatal(err)
	}
	// Read the unmasked close frame directly so the client doesn't
	// reply. The handler is now in Conn.Close, not Conn.Read.
	var frame [128]byte
	n, err := p.client.Read(frame[:])
	if err != nil || n < 4 || frame[0] != 0x88 || binary.BigEndian.Uint16(frame[2:4]) != CloseBadMessage {
		t.Fatalf("expected binary_not_supported close, got %x, %v", frame[:n], err)
	}
	synctest.Wait()
	select {
	case <-p.done:
		t.Fatal("handler exited before the close reply")
	default:
	}
	return p
}

func TestPartialFrameDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		p := withholdCloseReply(t, gw, false)
		// The peer sends a masked text header but stalls before the payload.
		if _, err := p.client.Write([]byte{0x81, 0x81, 1, 2, 3, 4}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.done:
		case <-time.After(2 * writeTimeout):
			t.Fatal("partial frame kept the retirement handshake alive")
		}
	})
}

func TestGatewayCloseInterruptsHandshakeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		p := withholdCloseReply(t, gw, true)
		start := time.Now()
		gw.Close()
		<-p.done
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("shutdown waited %v for the close reply", elapsed)
		}
	})
}

func TestReplacedWebhookHostGetsCloseCode(t *testing.T) {
	auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
	gw, err := New(Options{Auth: auth, GracePeriod: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	c1 := dialWebhookHost(t, srv, "/v1/host", "close-code-host", "krk_1")
	_ = readJSON(t, ctx, c1)
	c2 := dialWebhookHost(t, srv, "/v1/host", "close-code-host", "krk_1")
	defer c2.CloseNow()
	_ = readJSON(t, ctx, c2)

	_, _, err = c1.Read(ctx)
	if got := int(websocket.CloseStatus(err)); got != CloseReplaced {
		t.Fatalf("replaced webhook host got close code %d (%v), want %d", got, err, CloseReplaced)
	}
}

func TestExpiredHostRetiresBeforeCloseReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		gw.auth.(*fakeAuth).tokens["krk_1"] = Identity{Owner: "default", Deadline: time.Now().Add(time.Second)}
		c, _ := dialHostPipe(t, gw, "expired-host")
		// Advance the virtual clock to expiry without reading the close.
		time.Sleep(time.Second)
		synctest.Wait()
		gw.mu.Lock()
		online, tracked := len(gw.hosts), len(gw.sessions)
		gw.mu.Unlock()
		if online != 0 || tracked != 1 {
			t.Fatalf("expiry left %d online, %d tracked; want 0, 1", online, tracked)
		}
		if _, _, err := c.Read(t.Context()); int(websocket.CloseStatus(err)) != CloseUnauthorized {
			t.Fatalf("expected expiry close %d, got %v", CloseUnauthorized, err)
		}
		synctest.Wait()
		gw.mu.Lock()
		defer gw.mu.Unlock()
		if len(gw.sessions) != 0 {
			t.Fatal("session still tracked after close reply")
		}
	})
}

func TestRevokedWebhookHostGetsCloseCode(t *testing.T) {
	auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
	gw, err := New(Options{Auth: auth, GracePeriod: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	c := dialWebhookHost(t, srv, "/v1/host", "revoke-code-host", "krk_1")
	_ = readJSON(t, ctx, c)
	gw.mu.Lock()
	sess := gw.hosts[hostKey{owner: "default", hostID: "revoke-code-host"}]
	gw.mu.Unlock()
	if sess == nil {
		t.Fatal("session not in hosts")
	}

	auth.mu.Lock()
	auth.minGen = 2
	auth.mu.Unlock()
	gw.RevokeStale()

	// A ping started before revocation can report its error now. It must
	// neither claim the close code nor cancel the outstanding handshake.
	gw.closeSession(sess, websocket.StatusGoingAway, "ping_timeout")
	_, _, err = c.Read(ctx)
	if got := int(websocket.CloseStatus(err)); got != CloseUnauthorized {
		t.Fatalf("revoked webhook host got close code %d (%v), want %d", got, err, CloseUnauthorized)
	}
}

func TestWebhookWaitsForReconnectDuringRevocation(t *testing.T) {
	auth := &fakeAuth{tokens: map[string]Identity{
		"krk_1": {Owner: "default", Generation: 1},
		"krk_2": {Owner: "default", Generation: 2},
	}}
	gw, err := New(Options{Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()

	const host, entry = "reconnect-host", "entry_reconnect_revoke"
	old := dialWebhookHost(t, srv, "/v1/host", host, "krk_1")
	_ = readJSON(t, ctx, old)
	writeJSONFrame(t, ctx, old, map[string]any{"type": "webhooks", "entryIds": []string{entry}})
	if reg := readJSON(t, ctx, old); reg["type"] != "webhooks_result" {
		t.Fatalf("initial registration: %v", reg)
	}
	auth.mu.Lock()
	auth.minGen = 2
	auth.mu.Unlock()
	gw.RevokeStale()

	// Don't read the old connection's close frame until the delivery finishes.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/hooks/"+entry, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan int, 1)
	go func() {
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Errorf("POST webhook: %v", err)
			result <- 0
			return
		}
		resp.Body.Close()
		result <- resp.StatusCode
	}()
	key := hostKey{owner: "default", hostID: host}
	for {
		gw.mu.Lock()
		waiting := len(gw.waiters[key]) == 1 && len(gw.sessions) == 1
		gw.mu.Unlock()
		if waiting {
			break
		}
		select {
		case code := <-result:
			t.Fatalf("POST returned %d before reconnect", code)
		case <-ctx.Done():
			t.Fatal("POST did not enter the reconnect grace period")
		case <-time.After(time.Millisecond):
		}
	}
	fresh := dialWebhookHost(t, srv, "/v1/host", host, "krk_2")
	if welcome := readJSON(t, ctx, fresh); welcome["type"] != "welcome" {
		t.Fatalf("expected welcome first, got %v", welcome)
	}
	msg := readJSON(t, ctx, fresh)
	if msg["type"] != "webhook" || msg["entryId"] != entry {
		t.Fatalf("unexpected delivery: %v", msg)
	}
	writeJSONFrame(t, ctx, fresh, map[string]any{"type": "webhook_ack", "deliveryId": msg["deliveryId"], "status": "accepted"})
	if code := <-result; code != http.StatusAccepted {
		t.Fatalf("POST status = %d, want 202", code)
	}
	if _, _, err := old.Read(ctx); int(websocket.CloseStatus(err)) != CloseUnauthorized {
		t.Fatalf("expected revoked close %d, got %v", CloseUnauthorized, err)
	}
}

// A revoked peer that withholds its Close reply must be retired
// synchronously: detached from hosts, pending deliveries failed, and
// frames it sends during the close handshake must not mutate routes.
func TestRevokedHostRetiredSynchronously(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		auth := &fakeAuth{tokens: map[string]Identity{"krk_1": {Owner: "default", Generation: 1}}}
		gw, err := New(Options{Auth: auth, GracePeriod: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		defer gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		c, p := dialHostPipe(t, gw, "revoke-retire-host")
		writeJSONFrame(t, ctx, c, map[string]any{"type": "webhooks", "entryIds": []string{"entry_before_revoke_1"}})
		if reg := readJSON(t, ctx, c); reg["type"] != "webhooks_result" {
			t.Fatalf("initial registration: %v", reg)
		}

		// Park a pending delivery on the session.
		gw.mu.Lock()
		sess := gw.hosts[hostKey{owner: "default", hostID: "revoke-retire-host"}]
		gw.mu.Unlock()
		if sess == nil {
			t.Fatal("session not in hosts")
		}
		pending := sess.registerPending("delivery-1")

		auth.mu.Lock()
		auth.minGen = 2
		auth.mu.Unlock()
		gw.RevokeStale()

		// Immediately detached, before any close handshake completes.
		gw.mu.Lock()
		_, stillHost := gw.hosts[hostKey{owner: "default", hostID: "revoke-retire-host"}]
		gw.mu.Unlock()
		if stillHost {
			t.Fatal("revoked session still in hosts after RevokeStale")
		}
		select {
		case res := <-pending:
			if res.status != "offline" {
				t.Fatalf("pending status = %q, want offline", res.status)
			}
		case <-time.After(time.Second):
			t.Fatal("pending delivery not failed by RevokeStale")
		}

		// The peer has not read the close frame; a webhooks frame sent now
		// must not mutate the route table.
		synctest.Wait()
		writeJSONFrame(t, ctx, c, map[string]any{"type": "webhooks", "entryIds": []string{"entry_after_revoke_1"}})
		synctest.Wait()
		select {
		case <-p.done:
			t.Fatal("handler cancelled the session before the close frame was read")
		default:
		}
		gw.mu.Lock()
		_, hasBefore := gw.entries["entry_before_revoke_1"]
		_, hasAfter := gw.entries["entry_after_revoke_1"]
		gw.mu.Unlock()
		if !hasBefore || hasAfter {
			t.Fatalf("revoked peer mutated routes: hasBefore=%v hasAfter=%v", hasBefore, hasAfter)
		}

		gw.mu.Lock()
		_, tracked := gw.sessions[sess]
		gw.mu.Unlock()
		if !tracked {
			t.Fatal("lost track of the in-flight close handshake")
		}

		// Keep withholding the close reply. Shutdown must interrupt the
		// handshake instead of waiting for its five-second timeout.
		start := time.Now()
		gw.Close()
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("shutdown with unresponsive revoked peer took %v", elapsed)
		}
	})
}

// A replaced session's in-flight webhooks frame must not clobber the
// replacement session's routes (they share the same host key).
func TestReplacedHostCannotClobberRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gw := newPipeGateway(t)
		ctx := t.Context()

		c1, _ := dialHostPipe(t, gw, "replace-clobber-host")
		key := hostKey{owner: "default", hostID: "replace-clobber-host"}
		gw.mu.Lock()
		old := gw.hosts[key]
		gw.mu.Unlock()
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{"entry_old_host_12345"}})
		if reg := readJSON(t, ctx, c1); reg["type"] != "webhooks_result" {
			t.Fatalf("c1 registration: %v", reg)
		}

		c2, _ := dialHostPipe(t, gw, "replace-clobber-host")
		writeJSONFrame(t, ctx, c2, map[string]any{"type": "webhooks", "entryIds": []string{"entry_new_host_12345"}})
		if reg := readJSON(t, ctx, c2); reg["type"] != "webhooks_result" {
			t.Fatalf("c2 registration: %v", reg)
		}

		// c1 has not read its 4409 close frame; its frame must be discarded.
		writeJSONFrame(t, ctx, c1, map[string]any{"type": "webhooks", "entryIds": []string{"entry_old_host_12345"}})
		synctest.Wait()
		// Also cover a registration decoded before retirement but waiting
		// for the gateway lock until after the replacement registered.
		if _, _, committed, err := gw.registerEntries(old, []string{"entry_old_host_12345"}); err != nil || committed {
			t.Fatalf("stale registration committed=%v, err=%v", committed, err)
		}
		gw.mu.Lock()
		_, hasNew := gw.entries["entry_new_host_12345"]
		_, hasOld := gw.entries["entry_old_host_12345"]
		gw.mu.Unlock()
		if !hasNew || hasOld {
			t.Fatalf("replaced peer clobbered routes: hasNew=%v hasOld=%v", hasNew, hasOld)
		}
		if _, _, err := c1.Read(ctx); int(websocket.CloseStatus(err)) != CloseReplaced {
			t.Fatalf("replaced peer expected close %d, got %v", CloseReplaced, err)
		}
	})
}

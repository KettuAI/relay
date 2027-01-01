package syncstore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mapAuth map[string]string

func (m mapAuth) Authenticate(_ context.Context, cred string) (string, error) {
	ns, ok := m[cred]
	if !ok {
		return "", ErrUnauthorized
	}
	return ns, nil
}

func doReq(t *testing.T, srv *httptest.Server, method, path, token string, body []byte, hdrs map[string]string) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, srv.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestSyncStoreFullLifecycleAndIsolation(t *testing.T) {
	dir := t.TempDir()
	auth := mapAuth{
		"krk_alice": "alice",
		"krk_bob":   "bob",
	}
	var clock atomic.Int64
	clock.Store(2000)
	store, err := New(Options{
		Dir:        dir,
		Auth:       auth,
		QuotaBytes: 100,
		MaxItems:   20,
		Now:        func() time.Time { return time.UnixMilli(clock.Load()) },
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()

	// Unauthenticated -> 401.
	resp := doReq(t, srv, http.MethodGet, "/v1/sync/status", "", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Put across all new domains (memory, secrets, hosts-network, tasks-board, client-prefs).
	payload := []byte("opaque-ciphertext-bytes")
	putHdrs := map[string]string{
		"X-Sync-Schema-Version":   "1",
		"X-Sync-Vault-Generation": "1",
		"X-Sync-Device-Id":        "macbook-1",
		"If-None-Match":           "*",
	}
	resp = doReq(t, srv, http.MethodPut, "/v1/sync/items/secrets/provider.openai", "krk_alice", payload, putHdrs)
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("put failed %d: %s", resp.StatusCode, raw)
	}
	var putOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&putOut)
	resp.Body.Close()
	etag := putOut["etag"].(string)

	// Duplicate create with If-None-Match: * -> 412.
	resp = doReq(t, srv, http.MethodPut, "/v1/sync/items/secrets/provider.openai", "krk_alice", payload, putHdrs)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("expected 412, got %d", resp.StatusCode)
	}

	// Get blob & headers.
	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items/secrets/provider.openai", "krk_alice", nil, nil)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("get mismatch status=%d body=%q", resp.StatusCode, got)
	}
	if resp.Header.Get("ETag") != `"`+etag+`"` {
		t.Fatalf("unexpected ETag header: %q", resp.Header.Get("ETag"))
	}

	// Cross-namespace isolation: Bob cannot see Alice's blob.
	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items/secrets/provider.openai", "krk_bob", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for Bob, got %d", resp.StatusCode)
	}

	// Quota exceeded (100B cap).
	tooBig := bytes.Repeat([]byte("x"), 90)
	resp = doReq(t, srv, http.MethodPut, "/v1/sync/items/memory/global.m1", "krk_alice", tooBig, map[string]string{
		"X-Sync-Schema-Version":   "1",
		"X-Sync-Vault-Generation": "1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 quota exceeded, got %d", resp.StatusCode)
	}

	// Committed timestamps stay monotonic even when the wall clock moves back.
	clock.Store(1000)
	delete(putHdrs, "If-None-Match")
	resp = doReq(t, srv, http.MethodPut, "/v1/sync/items/secrets/provider.openai", "krk_alice", payload, putHdrs)
	putOut = nil
	err = json.NewDecoder(resp.Body).Decode(&putOut)
	resp.Body.Close()
	etag, ok := putOut["etag"].(string)
	if err != nil || resp.StatusCode != http.StatusOK || !ok || etag == "" ||
		putOut["revision"] != float64(2) || putOut["updatedAt"] != float64(2000) {
		t.Errorf("put after clock rollback = %d %+v (%v)", resp.StatusCode, putOut, err)
	}

	// Delete with If-Match -> tombstone -> GET returns 410, incremental since=0 returns deleted item.
	clock.Store(500)
	resp = doReq(t, srv, http.MethodDelete, "/v1/sync/items/secrets/provider.openai", "krk_alice", nil, map[string]string{
		"If-Match": `"` + etag + `"`,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete failed: %d", resp.StatusCode)
	}

	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items/secrets/provider.openai", "krk_alice", nil, nil)
	var tombstone struct {
		Revision           int
		UpdatedAt          int64
		TombstoneExpiresAt int64
	}
	err = json.NewDecoder(resp.Body).Decode(&tombstone)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 tombstone, got %d", resp.StatusCode)
	}
	if err != nil || tombstone.Revision != 3 || tombstone.UpdatedAt != 2000 || tombstone.TombstoneExpiresAt != 2000+TombstoneTTL.Milliseconds() {
		t.Errorf("tombstone after clock rollback = %+v (%v)", tombstone, err)
	}

	resp = doReq(t, srv, http.MethodGet, "/v1/sync/status", "krk_alice", nil, nil)
	var statusOut map[string]any
	err = json.NewDecoder(resp.Body).Decode(&statusOut)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || statusOut["updatedAt"] != float64(2000) {
		t.Errorf("status after clock rollback = %d %+v (%v)", resp.StatusCode, statusOut, err)
	}

	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items?since=0", "krk_alice", nil, nil)
	var listOut struct {
		VaultGeneration int `json:"vaultGeneration"`
		NextCursor      int `json:"nextCursor"`
		Items           []struct {
			Deleted bool `json:"deleted"`
		} `json:"items"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listOut)
	resp.Body.Close()
	if len(listOut.Items) != 1 || !listOut.Items[0].Deleted || listOut.NextCursor != 3 {
		t.Fatalf("unexpected incremental list: %+v", listOut)
	}

	// Reload from disk into a fresh Store instance -> state persists.
	store2, err := New(Options{Dir: dir, Auth: auth, QuotaBytes: 100, Now: func() time.Time { return time.Now() }})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(store2)
	defer srv2.Close()

	resp = doReq(t, srv2, http.MethodPost, "/v1/sync/reset", "krk_alice", nil, nil)
	var resetOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&resetOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || int(resetOut["vaultGeneration"].(float64)) != 2 {
		t.Fatalf("unexpected reset result: %d %+v", resp.StatusCode, resetOut)
	}
}

func TestIsValidItemIDAcceptsUnicodeAndRejectsUnsafe(t *testing.T) {
	cases := []struct {
		id   string
		want bool
	}{
		{"general", true},
		{"foo.bar-1_2", true},
		{"新功能研究", true},
		{"记忆-中文-Entry", true},
		{"emoji-\U0001f680", true},
		{"", false},
		{".", false},
		{"..", false},
		{"a..b", false},
		{"a/b", false},
		{`a\b`, false},
		{"a\x01b", false},
		{"a\x7fb", false},
		{"bad\xffid", false},
		{"\x80", false},
		{strings.Repeat("a", 129), false},      // over the rune cap
		{strings.Repeat("中", 80) + "x", false}, // 241 bytes, over NAME_MAX margin
		{strings.Repeat("中", 80), true},        // exactly 240 bytes, 80 runes
	}
	for _, tc := range cases {
		if got := isValidItemID(tc.id); got != tc.want {
			t.Errorf("isValidItemID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestSyncStoreUnicodeItemIDRoundTrip(t *testing.T) {
	store, err := New(Options{
		Dir:        t.TempDir(),
		Auth:       mapAuth{"krk_a": "default"},
		QuotaBytes: 1 << 20,
		MaxItems:   10,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()

	payload := []byte("opaque-ciphertext")
	hdrs := map[string]string{"X-Sync-Schema-Version": "1", "X-Sync-Vault-Generation": "1"}
	resp := doReq(t, srv, http.MethodPut, "/v1/sync/items/memory/新功能研究", "krk_a", payload, hdrs)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("expected 200 on put, got %d: %s", resp.StatusCode, body)
	}
	resp.Body.Close()

	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items/memory/新功能研究", "krk_a", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on get, got %d", resp.StatusCode)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: got %q", got)
	}
}

func TestSyncStoreRejectsInvalidUTF8ItemID(t *testing.T) {
	store, err := New(Options{
		Dir:        t.TempDir(),
		Auth:       mapAuth{"krk_a": "default"},
		QuotaBytes: 1 << 20,
		MaxItems:   10,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(store)
	defer srv.Close()

	badPath := "/v1/sync/items/memory/" + url.PathEscape("bad\xffid")
	hdrs := map[string]string{
		"X-Sync-Schema-Version":   "1",
		"X-Sync-Vault-Generation": "1",
	}

	for _, method := range []string{http.MethodPut, http.MethodGet, http.MethodDelete} {
		var body []byte
		var reqHdrs map[string]string
		if method == http.MethodPut {
			body = []byte("opaque")
			reqHdrs = hdrs
		}
		resp := doReq(t, srv, method, badPath, "krk_a", body, reqHdrs)
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || out["error"] != "invalid_request" {
			t.Fatalf("%s invalid UTF-8 itemId: got %d %v, want 400 invalid_request", method, resp.StatusCode, out)
		}
	}
}

func TestSyncStoreLoadsLegacyIndexWithInvalidItemEntry(t *testing.T) {
	dir := t.TempDir()
	auth := mapAuth{"krk_a": "default"}

	// Seed a valid item first, then inject a legacy entry into index.json as older versions wrote it.
	store1, err := New(Options{Dir: dir, Auth: auth, QuotaBytes: 1 << 20, MaxItems: 10})
	if err != nil {
		t.Fatal(err)
	}
	srv1 := httptest.NewServer(store1)
	payload := []byte("valid-ciphertext")
	resp := doReq(t, srv1, http.MethodPut, "/v1/sync/items/memory/good-id", "krk_a", payload, map[string]string{
		"X-Sync-Schema-Version":   "1",
		"X-Sync-Vault-Generation": "1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("seed put status = %d", resp.StatusCode)
	}
	srv1.Close()

	idxPath := filepath.Join(dir, "default", "index.json")
	raw, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	items := doc["items"].(map[string]any)
	items["memory\x00bad\ufffdid"] = map[string]any{
		"domain":        "memory",
		"itemId":        "bad\ufffdid",
		"schemaVersion": 1,
		"etag":          "legacyetag",
		"revision":      2,
		"sizeBytes":     4,
		"updatedAt":     1,
		"blobPath":      "blobs/1/memory/bad\ufffdid/legacyetag",
	}
	doc["nextRevision"] = 2
	patched, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(idxPath, patched, 0o600); err != nil {
		t.Fatal(err)
	}

	// Reloading a store with the legacy entry must succeed without error and keep valid items working.
	store2, err := New(Options{Dir: dir, Auth: auth, QuotaBytes: 1 << 20, MaxItems: 10})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(store2)
	defer srv2.Close()

	resp = doReq(t, srv2, http.MethodGet, "/v1/sync/status", "krk_a", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status after reload = %d, want 200", resp.StatusCode)
	}

	resp = doReq(t, srv2, http.MethodGet, "/v1/sync/items", "krk_a", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list after reload = %d, want 200", resp.StatusCode)
	}

	resp = doReq(t, srv2, http.MethodGet, "/v1/sync/items/memory/good-id", "krk_a", nil, nil)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("valid item after reload: status=%d body=%q", resp.StatusCode, got)
	}
}

func TestSyncStoreCorruptIndexRecoveryViaReset(t *testing.T) {
	cases := []struct {
		name    string
		corrupt []byte
	}{
		{"truncated JSON", []byte(`{"version":1,"generation":1,"items":{`)},
		{"empty file", []byte{}},
		{"null JSON", []byte("null\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			auth := mapAuth{"krk_a": "default", "krk_b": "other"}
			fixedNow := time.UnixMilli(1700000000123)

			// Seed an item, then corrupt index.json as a crash would.
			store1, err := New(Options{Dir: dir, Auth: auth, QuotaBytes: 1 << 20, MaxItems: 10, Now: func() time.Time { return fixedNow }})
			if err != nil {
				t.Fatal(err)
			}
			srv1 := httptest.NewServer(store1)
			resp := doReq(t, srv1, http.MethodPut, "/v1/sync/items/memory/item1", "krk_a", []byte("ciphertext-1"), map[string]string{
				"X-Sync-Schema-Version":   "1",
				"X-Sync-Vault-Generation": "1",
			})
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("seed put status = %d", resp.StatusCode)
			}
			srv1.Close()

			idxPath := filepath.Join(dir, "default", "index.json")
			if err := os.WriteFile(idxPath, tc.corrupt, 0o600); err != nil {
				t.Fatal(err)
			}

			var logs bytes.Buffer
			store2, err := New(Options{
				Dir:        dir,
				Auth:       auth,
				QuotaBytes: 1 << 20,
				MaxItems:   10,
				Now:        func() time.Time { return fixedNow },
				Logf:       func(format string, args ...any) { logs.WriteString(strings.TrimSpace(format) + "\n") },
			})
			if err != nil {
				t.Fatal(err)
			}
			srv2 := httptest.NewServer(store2)
			defer srv2.Close()

			// Read/write endpoints still return 500 with a clear recovery hint (no silent data loss).
			for _, reqCase := range []struct{ method, path string }{
				{http.MethodGet, "/v1/sync/status"},
				{http.MethodGet, "/v1/sync/items"},
				{http.MethodGet, "/v1/sync/items/memory/item1"},
				{http.MethodDelete, "/v1/sync/items/memory/item1"},
			} {
				r := doReq(t, srv2, reqCase.method, reqCase.path, "krk_a", nil, nil)
				var out map[string]any
				_ = json.NewDecoder(r.Body).Decode(&out)
				r.Body.Close()
				if r.StatusCode != http.StatusInternalServerError {
					t.Fatalf("%s %s: status = %d, want 500 (%v)", reqCase.method, reqCase.path, r.StatusCode, out)
				}
				msg, _ := out["message"].(string)
				if !strings.Contains(msg, "index.json") || !strings.Contains(msg, "/v1/sync/reset") {
					t.Fatalf("%s %s: expected message to name index.json and /v1/sync/reset, got %q", reqCase.method, reqCase.path, msg)
				}
			}

			// Wrong HTTP method on /reset returns 405 without touching the corrupt file.
			rMethod := doReq(t, srv2, http.MethodGet, "/v1/sync/reset", "krk_a", nil, nil)
			rMethod.Body.Close()
			if rMethod.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("GET /v1/sync/reset status = %d, want 405", rMethod.StatusCode)
			}

			// Other namespaces remain unaffected.
			rOther := doReq(t, srv2, http.MethodGet, "/v1/sync/status", "krk_b", nil, nil)
			rOther.Body.Close()
			if rOther.StatusCode != http.StatusOK {
				t.Fatalf("other namespace status = %d, want 200", rOther.StatusCode)
			}

			// POST /v1/sync/reset recovers the namespace and preserves the corrupt file aside.
			rReset := doReq(t, srv2, http.MethodPost, "/v1/sync/reset", "krk_a", nil, nil)
			var resetOut map[string]any
			_ = json.NewDecoder(rReset.Body).Decode(&resetOut)
			rReset.Body.Close()
			if rReset.StatusCode != http.StatusOK {
				t.Fatalf("POST /v1/sync/reset status = %d, want 200 (%v)", rReset.StatusCode, resetOut)
			}
			// The old generation is lost with the file, so the new one must be one no device has seen.
			gen := int(resetOut["vaultGeneration"].(float64))
			if gen != int(fixedNow.Unix()) {
				t.Fatalf("vaultGeneration after corrupt reset = %d, want %d", gen, fixedNow.Unix())
			}
			if used := int(resetOut["usedBytes"].(float64)); used != 0 {
				t.Fatalf("usedBytes after corrupt reset = %d, want 0", used)
			}

			// Corrupt file was preserved with its exact bytes.
			asidePath := idxPath + ".corrupt-1700000000123"
			preserved, err := os.ReadFile(asidePath)
			if err != nil {
				t.Fatalf("corrupt index was not preserved at %s: %v", asidePath, err)
			}
			if !bytes.Equal(preserved, tc.corrupt) {
				t.Fatalf("preserved corrupt bytes = %q, want %q", preserved, tc.corrupt)
			}
			if logs.Len() == 0 {
				t.Fatal("expected warning log during corrupt index recovery")
			}

			// Subsequent status, PUT, GET, and restart all succeed cleanly.
			rStatus := doReq(t, srv2, http.MethodGet, "/v1/sync/status", "krk_a", nil, nil)
			rStatus.Body.Close()
			if rStatus.StatusCode != http.StatusOK {
				t.Fatalf("status after reset = %d, want 200", rStatus.StatusCode)
			}

			freshPayload := []byte("fresh-ciphertext")
			// A device that synced before the reset is told, instead of writing next to a stale cursor.
			rStale := doReq(t, srv2, http.MethodPut, "/v1/sync/items/memory/item2", "krk_a", freshPayload, map[string]string{
				"X-Sync-Schema-Version":   "1",
				"X-Sync-Vault-Generation": "1",
			})
			rStale.Body.Close()
			if rStale.StatusCode != http.StatusConflict {
				t.Fatalf("put with the old generation = %d, want 409", rStale.StatusCode)
			}
			rPut := doReq(t, srv2, http.MethodPut, "/v1/sync/items/memory/item2", "krk_a", freshPayload, map[string]string{
				"X-Sync-Schema-Version":   "1",
				"X-Sync-Vault-Generation": strconv.Itoa(gen),
			})
			rPut.Body.Close()
			if rPut.StatusCode != http.StatusOK {
				t.Fatalf("put after reset = %d, want 200", rPut.StatusCode)
			}

			store3, err := New(Options{Dir: dir, Auth: auth, QuotaBytes: 1 << 20, MaxItems: 10})
			if err != nil {
				t.Fatal(err)
			}
			srv3 := httptest.NewServer(store3)
			defer srv3.Close()
			rGet := doReq(t, srv3, http.MethodGet, "/v1/sync/items/memory/item2", "krk_a", nil, nil)
			got, _ := io.ReadAll(rGet.Body)
			rGet.Body.Close()
			if rGet.StatusCode != http.StatusOK || !bytes.Equal(got, freshPayload) {
				t.Fatalf("get after reload = %d %q, want 200 %q", rGet.StatusCode, got, freshPayload)
			}
		})
	}
}

// A live item stays readable while another device saves it: a client skips the update on a 404.
func TestSyncStoreGetDuringPut(t *testing.T) {
	store, err := New(Options{Dir: t.TempDir(), Auth: mapAuth{"krk_a": "default"}, RequestsPerMinute: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	// Straight to the handler: over HTTP the reads are too far apart to meet a save.
	do := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/v1/sync/items/memory/item1", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer krk_a")
		req.Header.Set("X-Sync-Schema-Version", "1")
		req.Header.Set("X-Sync-Vault-Generation", "1")
		rec := httptest.NewRecorder()
		store.ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodPut, "ciphertext-0"); rec.Code != http.StatusOK {
		t.Fatalf("seed put = %d", rec.Code)
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				if rec := do(http.MethodGet, ""); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "ciphertext-") {
					t.Errorf("get during put = %d %q, want 200", rec.Code, rec.Body)
					return
				}
			}
		}()
	}
	for i := 1; i <= 100; i++ {
		if rec := do(http.MethodPut, "ciphertext-"+strconv.Itoa(i)); rec.Code != http.StatusOK {
			t.Errorf("put %d = %d", i, rec.Code)
			break
		}
	}
	close(done)
	wg.Wait()
}

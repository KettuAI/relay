package syncstore

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	store, err := New(Options{
		Dir:        dir,
		Auth:       auth,
		QuotaBytes: 100,
		MaxItems:   20,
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

	// Delete with If-Match -> tombstone -> GET returns 410, incremental since=0 returns deleted item.
	resp = doReq(t, srv, http.MethodDelete, "/v1/sync/items/secrets/provider.openai", "krk_alice", nil, map[string]string{
		"If-Match": `"` + etag + `"`,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete failed: %d", resp.StatusCode)
	}

	resp = doReq(t, srv, http.MethodGet, "/v1/sync/items/secrets/provider.openai", "krk_alice", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 tombstone, got %d", resp.StatusCode)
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
	if len(listOut.Items) != 1 || !listOut.Items[0].Deleted || listOut.NextCursor != 2 {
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

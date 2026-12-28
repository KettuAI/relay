package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/KettuAI/relay/internal/accesskey"
	"github.com/KettuAI/relay/internal/config"
	"github.com/KettuAI/relay/internal/tokencheck"
	"github.com/KettuAI/relay/relay"
)

func dialTestHost(t *testing.T, srv *httptest.Server, token string, profile *relay.Profile) (*websocket.Conn, string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	id := relay.HostID(pub)
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/hosts/" + id
	conn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseNow() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ch map[string]string
	if err := json.Unmarshal(raw, &ch); err != nil {
		t.Fatal(err)
	}
	signIn, _ := json.Marshal(map[string]string{
		"type":      "sign-in",
		"publicKey": relay.Encode(pub),
		"signature": relay.Encode(ed25519.Sign(key, relay.SignInText(srv.URL, id, ch["nonce"]))),
		"token":     token,
	})
	if err := conn.Write(ctx, websocket.MessageText, signIn); err != nil {
		t.Fatal(err)
	}
	_, readyRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ready map[string]string
	if err := json.Unmarshal(readyRaw, &ready); err != nil || ready["type"] != "ready" {
		t.Fatalf("host not ready: %s", readyRaw)
	}
	if profile != nil {
		msg, _ := json.Marshal(map[string]any{"type": "profile", "profile": profile})
		if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		// 同步发一次 ping/pong 确保 profile 已在服务端处理完毕。
		if err := conn.Write(ctx, websocket.MessageText, []byte(relay.Ping)); err != nil {
			t.Fatal(err)
		}
		if _, pong, err := conn.Read(ctx); err != nil || string(pong) != relay.Pong {
			t.Fatalf("expected pong, got %q %v", pong, err)
		}
	}
	return conn, id
}

func TestAccessKeyDiscoveryEndpoint(t *testing.T) {
	dataDir := t.TempDir()
	cfg, err := config.Parse(func(k string) string {
		switch k {
		case "KETTU_RELAY_DATA":
			return dataDir
		case "KETTU_RELAY_WEB":
			return "off"
		case "KETTU_RELAY_CORS_ORIGINS":
			return "https://console.example.com"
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
	rt, err := newRelayRuntime(cfg, store, nil, "0.2.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()

	// 1. GET /v1 应同时列出 access-key、hosts 与 drain。
	infoResp, err := http.Get(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var info relay.Info
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if !slices.Contains(info.Features, relay.FeatureAccessKey) || !slices.Contains(info.Features, relay.FeatureHosts) {
		t.Fatalf("unexpected features: %v", info.Features)
	}

	// 2. 连上两台上报 profile 的主机与一台未上报 profile 的主机。
	keyA := relay.Encode(make([]byte, 32))
	keyB := relay.Encode(append([]byte{1}, make([]byte, 31)...))
	_, idB := dialTestHost(t, srv, store.Key(), &relay.Profile{Key: keyB, Name: "Zeta", Platform: "linux"})
	_, idA := dialTestHost(t, srv, store.Key(), &relay.Profile{Key: keyA, Name: "Alpha", Platform: "darwin"})
	dialTestHost(t, srv, store.Key(), nil)

	// 3. 无凭据与错误凭据必须返回 401。
	for _, auth := range []string{"", "Bearer wrong"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth %q: expected 401, got %d", auth, resp.StatusCode)
		}
	}

	// 4. 正确 access-key 应按名称排序返回两台主机，且仅对白名单/同源返回 CORS 头。
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+store.Key())
	req.Header.Set("Origin", "https://console.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Fatalf("unexpected CORS header: %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing no-store Cache-Control: %q", resp.Header.Get("Cache-Control"))
	}
	var payload struct {
		Hosts []listedHost `json:"hosts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Hosts) != 2 || payload.Hosts[0].ID != idA || payload.Hosts[0].Name != "Alpha" || payload.Hosts[1].ID != idB {
		t.Fatalf("unexpected hosts: %+v", payload.Hosts)
	}

	// 5. 未授权源不得获得 CORS 头。
	badOriginReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
	badOriginReq.Header.Set("Authorization", "Bearer "+store.Key())
	badOriginReq.Header.Set("Origin", "https://evil.example.com")
	badOriginResp, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	badOriginResp.Body.Close()
	if badOriginResp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil origin should not receive ACAO: %q", badOriginResp.Header.Get("Access-Control-Allow-Origin"))
	}

	// 6. 重置访问密钥后，旧密钥查询 /v1/hosts 立刻 401。
	oldKey := store.Key()
	if _, err := store.Reset(); err != nil {
		t.Fatal(err)
	}
	rt.core.Revoke(rt.access.Stale)
	staleReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
	staleReq.Header.Set("Authorization", "Bearer "+oldKey)
	staleResp, err := http.DefaultClient.Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after key reset, got %d", staleResp.StatusCode)
	}
}

func TestAccountTokenModeDiscoveryIsolation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keysJSON, _ := json.Marshal(map[string]string{"k1": relay.Encode(pub)})
	dataDir := t.TempDir()
	cfg, err := config.Parse(func(k string) string {
		switch k {
		case "KETTU_RELAY_DATA":
			return dataDir
		case "KETTU_RELAY_WEB":
			return "off"
		case "KETTU_RELAY_TOKEN_KEYS":
			return string(keysJSON)
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newRelayRuntime(cfg, nil, nil, "0.2.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()

	// Account 模式宣告 hosts + relay-tokens，不宣告 access-key。
	infoResp, err := http.Get(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var info relay.Info
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if slices.Contains(info.Features, relay.FeatureAccessKey) || !slices.Contains(info.Features, relay.FeatureHosts) || !slices.Contains(info.Features, relay.FeatureRelayTokens) {
		t.Fatalf("unexpected account-mode features: %v", info.Features)
	}

	makeTok := func(acc, fam string) string {
		now := time.Now()
		raw, _ := json.Marshal(map[string]any{
			"k": "k1",
			"a": acc,
			"f": fam,
			"i": now.Add(-time.Minute).UnixMilli(),
			"e": now.Add(time.Hour).UnixMilli(),
		})
		payload := relay.Encode(raw)
		sig := ed25519.Sign(priv, []byte(tokencheck.RelayTokenContext+payload))
		return tokencheck.RelayTokenPrefix + payload + "." + relay.Encode(sig)
	}

	aliceHostTok := makeTok("acc_alice", "fam_host_a")
	aliceDevTok := makeTok("acc_alice", "fam_dev_a")
	bobHostTok := makeTok("acc_bob", "fam_host_b")

	keyA := relay.Encode(make([]byte, 32))
	keyB := relay.Encode(append([]byte{2}, make([]byte, 31)...))
	_, idAlice := dialTestHost(t, srv, aliceHostTok, &relay.Profile{Key: keyA, Name: "Alice Mac", Platform: "darwin"})
	dialTestHost(t, srv, bobHostTok, &relay.Profile{Key: keyB, Name: "Bob Linux", Platform: "linux"})

	// Alice 只能看到自己的主机，且带有已验证的 clientId。
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+aliceDevTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload struct {
		Hosts []listedHost `json:"hosts"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&payload)
	if len(payload.Hosts) != 1 || payload.Hosts[0].ID != idAlice || payload.Hosts[0].ClientID != "fam_host_a" {
		t.Fatalf("expected only Alice's host with clientId, got %+v", payload.Hosts)
	}
}

func TestDiscoveryDisabledReturns404(t *testing.T) {
	dataDir := t.TempDir()
	cfg, err := config.Parse(func(k string) string {
		switch k {
		case "KETTU_RELAY_DATA":
			return dataDir
		case "KETTU_RELAY_WEB":
			return "off"
		case "KETTU_RELAY_DISCOVERY":
			return "off"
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
	rt, err := newRelayRuntime(cfg, store, nil, "0.2.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()

	infoResp, err := http.Get(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var info relay.Info
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if slices.Contains(info.Features, relay.FeatureHosts) {
		t.Fatalf("hosts feature should be absent when discovery is off: %v", info.Features)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+store.Key())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when discovery is off, got %d", resp.StatusCode)
	}
}

func TestRelayRuntimeWebhooksEndToEnd(t *testing.T) {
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
	store, _, err := accesskey.Load(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newRelayRuntime(cfg, store, nil, "0.2.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.webhooks.Close()
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()

	// GET /v1 advertises webhooks feature.
	infoResp, err := http.Get(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var info relay.Info
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if !slices.Contains(info.Features, relay.FeatureWebhooks) {
		t.Fatalf("expected webhooks feature in %v", info.Features)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hostID := "wh-e2e-0123456789abcdef"
	entryID := "entry_e2e_0123456789"
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/host?hostId=" + hostID
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + store.Key()}},
	})
	if err != nil {
		t.Fatalf("dial /v1/host: %v", err)
	}
	defer conn.CloseNow()

	// Welcome + register entry.
	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatal(err)
	}
	regMsg, _ := json.Marshal(map[string]any{"type": "webhooks", "entryIds": []string{entryID}})
	if err := conn.Write(ctx, websocket.MessageText, regMsg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatal(err)
	}

	go func() {
		_, raw, rerr := conn.Read(ctx)
		if rerr != nil {
			return
		}
		var frame map[string]any
		_ = json.Unmarshal(raw, &frame)
		ack, _ := json.Marshal(map[string]any{
			"type":       "webhook_ack",
			"deliveryId": frame["deliveryId"],
			"status":     "accepted",
		})
		_ = conn.Write(ctx, websocket.MessageText, ack)
	}()

	resp, err := http.Post(srv.URL+"/hooks/"+entryID, "application/json", strings.NewReader(`{"ping":true}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", resp.StatusCode)
	}
}

func TestRelayRuntimeSyncStoreEndToEnd(t *testing.T) {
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
	store, _, err := accesskey.Load(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newRelayRuntime(cfg, store, nil, "0.3.0-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rt.webhooks != nil {
		defer rt.webhooks.Close()
	}
	srv := httptest.NewServer(rt.handler)
	defer srv.Close()

	// GET /v1 advertises sync feature.
	infoResp, err := http.Get(srv.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	var info relay.Info
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if !slices.Contains(info.Features, relay.FeatureSync) {
		t.Fatalf("expected sync feature in %v", info.Features)
	}

	// Put & get ciphertext with access key.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/sync/items/memory/global.m1", strings.NewReader("encrypted-blob"))
	req.Header.Set("Authorization", "Bearer "+store.Key())
	req.Header.Set("X-Sync-Schema-Version", "1")
	req.Header.Set("X-Sync-Vault-Generation", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on sync put, got %d", resp.StatusCode)
	}

	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/sync/status", nil)
	getReq.Header.Set("Authorization", "Bearer "+store.Key())
	statusResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	_ = json.NewDecoder(statusResp.Body).Decode(&status)
	statusResp.Body.Close()
	if statusResp.StatusCode != http.StatusOK || status["enabled"] != true || int(status["itemCount"].(float64)) != 1 {
		t.Fatalf("unexpected sync status: %d %+v", statusResp.StatusCode, status)
	}
}

func TestRelayRuntimeStartsWithCorruptWebhooksStore(t *testing.T) {
	dataDir := t.TempDir()
	webhooksPath := filepath.Join(dataDir, "webhooks.json")
	if err := os.WriteFile(webhooksPath, []byte(`{"version":1,"entries":{`), 0o600); err != nil {
		t.Fatal(err)
	}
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
	store, _, err := accesskey.Load(dataDir, "")
	if err != nil {
		t.Fatal(err)
	}
	var logged []string
	rt, err := newRelayRuntime(cfg, store, nil, "0.3.0-test", func(format string, args ...any) {
		logged = append(logged, format)
	})
	if err != nil {
		t.Fatalf("newRelayRuntime failed with corrupt webhooks.json: %v", err)
	}
	defer rt.webhooks.Close()
	if len(logged) == 0 {
		t.Fatal("expected warning log from corrupt webhooks.json recovery")
	}
	matches, err := filepath.Glob(webhooksPath + ".corrupt-*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 quarantined corrupt file, got %v (err=%v)", matches, err)
	}
}

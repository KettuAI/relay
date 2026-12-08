package tokencheck

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KettuAI/relay/relay"
)

func signTestToken(t *testing.T, priv ed25519.PrivateKey, kid, account, family string, issued, expires time.Time) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"k": kid,
		"a": account,
		"f": family,
		"i": issued.UnixMilli(),
		"e": expires.UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := relay.Encode(raw)
	sig := ed25519.Sign(priv, []byte(RelayTokenContext+payload))
	return RelayTokenPrefix + payload + "." + relay.Encode(sig)
}

func TestRelayTokenVerificationAndAdmission(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	keys, err := ParsePublicKeys(map[string]string{"k1": relay.Encode(pub)})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	v.now = func() time.Time { return now }

	goodToken := signTestToken(t, priv, "k1", "acc_alice", "fam_1", now.Add(-time.Minute), now.Add(time.Hour))
	otherAccToken := signTestToken(t, priv, "k1", "acc_bob", "fam_2", now.Add(-time.Minute), now.Add(time.Hour))
	graceToken := signTestToken(t, priv, "k1", "acc_alice", "fam_1", now.Add(-2*time.Hour), now.Add(-2*time.Minute))
	expiredToken := signTestToken(t, priv, "k1", "acc_alice", "fam_1", now.Add(-2*time.Hour), now.Add(-10*time.Minute))
	tooLongToken := signTestToken(t, priv, "k1", "acc_alice", "fam_1", now.Add(-time.Minute), now.Add(25*time.Hour))

	adm := Admission{Verifier: v}
	hostGrant, err := adm.Host(context.Background(), "host1", goodToken)
	if err != nil {
		t.Fatalf("expected valid host grant, got %v", err)
	}
	g := hostGrant.(*Grant)
	if g.Account != "acc_alice" || g.Family != "fam_1" {
		t.Fatalf("unexpected grant: %+v", g)
	}

	// 同账号设备应通过，跨账号或无令牌设备应拒绝。
	if _, err := adm.DeviceGrant(context.Background(), "host1", relay.DeviceMessage{HasCredential: true, Credential: graceToken}, hostGrant); err != nil {
		t.Fatalf("expected same-account grace token to pass, got %v", err)
	}
	if _, err := adm.DeviceGrant(context.Background(), "host1", relay.DeviceMessage{HasCredential: true, Credential: otherAccToken}, hostGrant); err != relay.ErrForbidden {
		t.Fatalf("expected cross-account ErrForbidden, got %v", err)
	}
	if _, err := adm.DeviceGrant(context.Background(), "host1", relay.DeviceMessage{}, hostGrant); err != relay.ErrForbidden {
		t.Fatalf("expected missing token ErrForbidden, got %v", err)
	}

	// 过期、超长 TTL 与篡改签名均应拒绝。
	for _, bad := range []string{expiredToken, tooLongToken, goodToken + "x", "not-a-token"} {
		if _, err := adm.Host(context.Background(), "host1", bad); err != relay.ErrUnauthorized {
			t.Fatalf("expected ErrUnauthorized for %q, got %v", bad, err)
		}
	}

	// 续期拒绝跨账号切换，接受更晚的过期时间。
	laterToken := signTestToken(t, priv, "k1", "acc_alice", "fam_1", now, now.Add(2*time.Hour))
	renewed, err := adm.Renew(context.Background(), "host1", hostGrant, laterToken)
	if err != nil || !renewed.Deadline().After(hostGrant.Deadline()) {
		t.Fatalf("expected renewed later deadline, got %v %v", renewed, err)
	}
	if _, err := adm.Renew(context.Background(), "host1", hostGrant, otherAccToken); err != relay.ErrUnauthorized {
		t.Fatalf("expected cross-account renew ErrUnauthorized, got %v", err)
	}
}

func TestHTTPVerifierAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-Relay-Verify-Secret") != "sec_123" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.Header.Get("Authorization") {
		case "Bearer tok-verify":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accountId": "acc_1",
				"familyId":  "fam_a",
				"expiresAt": time.Now().Add(time.Hour).UnixMilli(),
			})
		case "Bearer tok-me":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account":  map[string]any{"id": "acc_2"},
				"clientId": "fam_b",
			})
		case "Bearer tok-redirect":
			http.Redirect(w, r, "https://example.com/leak", http.StatusFound)
		case "Bearer tok-500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	ext := NewHTTPVerifier(HTTPVerifierConfig{
		URL:    srv.URL,
		Secret: "sec_123",
	})
	v, err := NewVerifier(nil, ext)
	if err != nil {
		t.Fatal(err)
	}

	g1, err := v.Verify(context.Background(), "tok-verify")
	if err != nil || g1 == nil || g1.Account != "acc_1" || g1.Family != "fam_a" {
		t.Fatalf("unexpected g1: %+v err=%v", g1, err)
	}
	// 第二次调用应命中缓存，不增加上游请求数。
	if _, err := v.Verify(context.Background(), "tok-verify"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached verify hit count 1, got %d", hits.Load())
	}

	g2, err := v.Verify(context.Background(), "tok-me")
	if err != nil || g2 == nil || g2.Account != "acc_2" || g2.Family != "fam_b" {
		t.Fatalf("unexpected g2: %+v err=%v", g2, err)
	}

	// 401 返回 (nil, nil)
	if gBad, err := v.Verify(context.Background(), "tok-bad"); err != nil || gBad != nil {
		t.Fatalf("expected (nil, nil) for bad token, got %+v %v", gBad, err)
	}
	// 重定向和 500 均视为上游校验失败（error），绝不跟随重定向。
	if _, err := v.Verify(context.Background(), "tok-redirect"); err == nil {
		t.Fatal("expected error when verify endpoint redirects")
	}
	if _, err := v.Verify(context.Background(), "tok-500"); err == nil {
		t.Fatal("expected error on 500")
	}
}

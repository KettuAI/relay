// Package tokencheck 为自建中继提供可选的账号令牌鉴权模式：
// 支持使用配置的 Ed25519 公钥离线校验 kr1. 中继令牌，或调用自建账号服务的校验端点验证访问令牌。
package tokencheck

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/KettuAI/relay/relay"
)

const (
	// RelayTokenPrefix 是 Ed25519 签名中继令牌的前缀。
	RelayTokenPrefix = "kr1."
	// RelayTokenContext 是中继令牌签名的域分离前缀。
	RelayTokenContext = "kettu-relay-token/1\n"
	// MaxTokenTTL 限制签发令牌的最大生命周期，防止错误签发超长令牌。
	MaxTokenTTL = 24 * time.Hour
	// TokenGrace 允许至多 5 分钟的时钟偏移宽限。
	TokenGrace = 5 * time.Minute

	maxPayload       = 1024
	maxSafeInt       = 1<<53 - 1
	maxVerifyBody    = 16 * 1024
	defaultVerifyTTL = 5 * time.Minute
	refusedCacheTTL  = time.Minute
	maxCachedTokens  = 10_000
	defaultHTTPTime  = 10 * time.Second
)

var (
	claimID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	keyID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,16}$`)
)

// PublicKeys 按 key id 存储原始 32 字节 Ed25519 公钥。
type PublicKeys map[string]ed25519.PublicKey

// ParsePublicKeys 解析 {"<kid>":"<base64url 32-byte key>"} 公钥集合，任一项非法即整体拒绝。
func ParsePublicKeys(raw map[string]string) (PublicKeys, error) {
	keys := make(PublicKeys, len(raw))
	for kid, val := range raw {
		if !keyID.MatchString(kid) {
			return nil, fmt.Errorf("invalid token key id %q", kid)
		}
		b, ok := relay.Decode(val)
		if !ok || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("token key %q is not a raw 32-byte Ed25519 public key in base64url", kid)
		}
		keys[kid] = ed25519.PublicKey(b)
	}
	return keys, nil
}

// ParsePublicKeysJSON 解析 JSON 文本形式的公钥集合。
func ParsePublicKeysJSON(data []byte) (PublicKeys, error) {
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("token keys must be a JSON object mapping key ids to base64url Ed25519 public keys: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("token keys JSON object must contain at least one key")
	}
	return ParsePublicKeys(raw)
}

// Grant 表示已通过账号令牌鉴权的主机或设备授权信息。
type Grant struct {
	Account string
	Family  string
	Expires time.Time
}

// Deadline 返回授权过期时刻（含时钟宽限），供中继核心在到期后自动关闭主机控制套接字。
func (g *Grant) Deadline() time.Time {
	if g == nil || g.Expires.IsZero() {
		return time.Time{}
	}
	return g.Expires.Add(TokenGrace)
}

// ExternalVerifier 用于向外部自建账号服务校验非 kr1. 访问令牌。
// 返回 (grant, nil) 表示有效，(nil, nil) 表示无效/被拒，(nil, err) 表示校验服务暂时不可用。
type ExternalVerifier func(ctx context.Context, token string) (*Grant, error)

// HTTPVerifierConfig 配置外部 HTTP 令牌校验端点。
type HTTPVerifierConfig struct {
	URL    string
	Secret string
	Client *http.Client
	Now    func() time.Time
}

// NewHTTPVerifier 构造向外部账号服务校验 Bearer 令牌的校验器。
// 禁止自动跟随重定向，避免将客户端 Bearer 令牌泄露给第三方地址。
func NewHTTPVerifier(cfg HTTPVerifierConfig) ExternalVerifier {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: defaultHTTPTime,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return func(ctx context.Context, token string) (*Grant, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.URL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if cfg.Secret != "" {
			req.Header.Set("X-Relay-Verify-Secret", cfg.Secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxVerifyBody+1))
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return nil, nil
		case http.StatusOK:
			if len(body) > maxVerifyBody {
				return nil, errors.New("verify response too large")
			}
			g, ok := parseVerifyResponse(body, nowFn())
			if !ok {
				return nil, errors.New("verify response is malformed")
			}
			return g, nil
		default:
			return nil, fmt.Errorf("verify endpoint returned status %d", resp.StatusCode)
		}
	}
}

// parseVerifyResponse 兼容两种通用账号校验响应：
// 1. 专用校验格式：{"accountId":"...","familyId":"...","expiresAt":...}
// 2. 兼容 /api/v1/me 格式：{"account":{"id":"..."},"clientId":"...","expiresAt":...}
func parseVerifyResponse(body []byte, now time.Time) (*Grant, bool) {
	var root map[string]json.RawMessage
	if json.Unmarshal(body, &root) != nil || root == nil {
		return nil, false
	}
	readStr := func(m map[string]json.RawMessage, name string) string {
		raw, ok := m[name]
		if !ok {
			return ""
		}
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
		return strings.TrimSpace(s)
	}

	accountID := readStr(root, "accountId")
	if accountID == "" {
		if rawAcc, ok := root["account"]; ok {
			var acc map[string]json.RawMessage
			if json.Unmarshal(rawAcc, &acc) == nil && acc != nil {
				accountID = readStr(acc, "id")
			}
		}
	}
	if !claimID.MatchString(accountID) {
		return nil, false
	}

	family := readStr(root, "familyId")
	if family == "" {
		family = readStr(root, "clientId")
	}
	if family != "" && !claimID.MatchString(family) {
		family = ""
	}

	expires := now.Add(defaultVerifyTTL)
	if rawExp, ok := root["expiresAt"]; ok && string(bytes.TrimSpace(rawExp)) != "null" {
		if ms, ok := safeInt(rawExp); ok && ms > 0 {
			expires = time.UnixMilli(ms)
		} else {
			var iso string
			if json.Unmarshal(rawExp, &iso) != nil {
				return nil, false
			}
			parsed, err := time.Parse(time.RFC3339, iso)
			if err != nil {
				return nil, false
			}
			expires = parsed
		}
	}
	return &Grant{Account: accountID, Family: family, Expires: expires}, true
}

type cachedGrant struct {
	grant *Grant
	until time.Time
}

// Verifier 综合管理离线 kr1. 公钥验签与可选外部 HTTP 校验及缓存。
type Verifier struct {
	keys     PublicKeys
	external ExternalVerifier
	now      func() time.Time

	mu    sync.Mutex
	cache map[string]cachedGrant
}

// NewVerifier 构造账号令牌校验器，keys 与 external 至少提供一个。
func NewVerifier(keys PublicKeys, external ExternalVerifier) (*Verifier, error) {
	if len(keys) == 0 && external == nil {
		return nil, errors.New("tokencheck: at least one of public keys or external verifier is required")
	}
	copied := make(PublicKeys, len(keys))
	for k, v := range keys {
		copied[k] = v
	}
	return &Verifier{
		keys:     copied,
		external: external,
		now:      time.Now,
		cache:    map[string]cachedGrant{},
	}, nil
}

// HasKeys 返回是否配置了离线 kr1. 中继令牌验签公钥（决定 GET /v1 是否声明 relay-tokens）。
func (v *Verifier) HasKeys() bool {
	return len(v.keys) > 0
}

// Verify 校验令牌并返回授权；(nil, nil) 表示令牌无效或过期，(nil, err) 表示上游校验暂时不可用。
func (v *Verifier) Verify(ctx context.Context, token string) (*Grant, error) {
	if token == "" {
		return nil, nil
	}
	now := v.now()
	if strings.HasPrefix(token, RelayTokenPrefix) && len(v.keys) > 0 {
		claims, ok := verifyRelayToken(token, v.keys, now)
		if !ok {
			return nil, nil
		}
		return &Grant{
			Account: claims.account,
			Family:  claims.family,
			Expires: claims.expires,
		}, nil
	}
	if v.external == nil {
		return nil, nil
	}

	v.mu.Lock()
	cached, ok := v.cache[token]
	v.mu.Unlock()
	if ok && cached.until.After(now) {
		return cached.grant, nil
	}

	g, err := v.external(ctx, token)
	if err != nil {
		return nil, err
	}
	if g != nil && !v.Good(g) {
		g = nil
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.cache) >= maxCachedTokens {
		for k, entry := range v.cache {
			if !entry.until.After(now) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= maxCachedTokens {
			v.cache = map[string]cachedGrant{}
		}
	}
	until := now.Add(refusedCacheTTL)
	if g != nil {
		until = g.Deadline()
		if maxUntil := now.Add(defaultVerifyTTL); until.After(maxUntil) {
			until = maxUntil
		}
	}
	v.cache[token] = cachedGrant{grant: g, until: until}
	return g, nil
}

// Good 判断授权在当前时间（含宽限期）是否仍有效。
func (v *Verifier) Good(g *Grant) bool {
	return g != nil && g.Deadline().After(v.now())
}

// Admission 将 Verifier 适配为 relay.Admission 与 relay.DeviceGrants，按账号严格隔离主机与设备。
type Admission struct {
	Verifier *Verifier
}

var _ relay.DeviceGrants = Admission{}

// Host 校验主机登录令牌。
func (a Admission) Host(ctx context.Context, _ string, credential string) (relay.Grant, error) {
	g, err := a.Verifier.Verify(ctx, credential)
	if err != nil {
		return nil, err
	}
	if !a.Verifier.Good(g) {
		return nil, relay.ErrUnauthorized
	}
	return g, nil
}

// Renew 校验主机续期令牌，必须属于同一账号。
func (a Admission) Renew(ctx context.Context, _ string, current relay.Grant, credential string) (relay.Grant, error) {
	g, err := a.Verifier.Verify(ctx, credential)
	if err != nil {
		return nil, err
	}
	cur, _ := current.(*Grant)
	if !a.Verifier.Good(g) || cur == nil || g.Account != cur.Account {
		return nil, relay.ErrUnauthorized
	}
	if !g.Deadline().After(cur.Deadline()) {
		return cur, nil
	}
	return g, nil
}

// Device 校验设备连接权限，要求与目标主机属于同一账号。
func (a Admission) Device(ctx context.Context, id string, connect relay.DeviceMessage, host relay.Grant) error {
	_, err := a.DeviceGrant(ctx, id, connect, host)
	return err
}

// DeviceGrant 校验设备令牌并返回设备自身授权，要求与目标主机属于同一账号。
func (a Admission) DeviceGrant(ctx context.Context, _ string, connect relay.DeviceMessage, host relay.Grant) (relay.Grant, error) {
	if !connect.HasCredential {
		return nil, relay.ErrForbidden
	}
	g, err := a.Verifier.Verify(ctx, connect.Credential)
	if err != nil {
		return nil, err
	}
	h, _ := host.(*Grant)
	if !a.Verifier.Good(g) || h == nil || g.Account != h.Account {
		return nil, relay.ErrForbidden
	}
	return g, nil
}

type relayClaims struct {
	keyID, account, family string
	issued, expires        time.Time
}

func safeInt(raw json.RawMessage) (int64, bool) {
	var f float64
	if json.Unmarshal(raw, &f) != nil || f != math.Trunc(f) || math.Abs(f) > maxSafeInt {
		return 0, false
	}
	return int64(f), true
}

func readClaims(payload string) (relayClaims, bool) {
	b, ok := relay.Decode(payload)
	if !ok || !utf8.Valid(b) {
		return relayClaims{}, false
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields == nil {
		return relayClaims{}, false
	}
	str := func(name string) (string, bool) {
		var s string
		raw, ok := fields[name]
		return s, ok && json.Unmarshal(raw, &s) == nil && claimID.MatchString(s)
	}
	k, ok1 := str("k")
	a, ok2 := str("a")
	f, ok3 := str("f")
	i, ok4 := safeInt(fields["i"])
	e, ok5 := safeInt(fields["e"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return relayClaims{}, false
	}
	if e <= i || e-i > MaxTokenTTL.Milliseconds() {
		return relayClaims{}, false
	}
	return relayClaims{
		keyID:   k,
		account: a,
		family:  f,
		issued:  time.UnixMilli(i),
		expires: time.UnixMilli(e),
	}, true
}

func verifyRelayToken(token string, keys PublicKeys, now time.Time) (relayClaims, bool) {
	rest, ok := strings.CutPrefix(token, RelayTokenPrefix)
	if !ok {
		return relayClaims{}, false
	}
	payload, signature, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(signature, ".") || payload == "" || len(payload) > maxPayload {
		return relayClaims{}, false
	}
	claims, ok := readClaims(payload)
	if !ok {
		return relayClaims{}, false
	}
	key := keys[claims.keyID]
	sig, ok := relay.Decode(signature)
	if key == nil || !ok || len(sig) != ed25519.SignatureSize {
		return relayClaims{}, false
	}
	if !ed25519.Verify(key, []byte(RelayTokenContext+payload), sig) {
		return relayClaims{}, false
	}
	if !claims.expires.Add(TokenGrace).After(now) || claims.issued.After(now.Add(TokenGrace)) {
		return relayClaims{}, false
	}
	return claims, true
}

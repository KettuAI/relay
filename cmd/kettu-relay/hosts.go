package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/KettuAI/relay/internal/accesskey"
	"github.com/KettuAI/relay/internal/config"
	"github.com/KettuAI/relay/internal/syncstore"
	"github.com/KettuAI/relay/internal/tokencheck"
	"github.com/KettuAI/relay/internal/web"
	"github.com/KettuAI/relay/internal/webhooks"
	"github.com/KettuAI/relay/relay"
)

const (
	// maxListedHosts 与协议 1 约定一致，单次 GET /v1/hosts 最多返回 64 台在线主机。
	maxListedHosts = 64
	// hostsPerMinute 限制单个来源地址每分钟访问 GET /v1/hosts 的次数。
	hostsPerMinute = 120
)

var bearerPattern = regexp.MustCompile(`(?i)^Bearer\s+(\S+)$`)

type listedHost struct {
	ID       string `json:"id"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Platform string `json:"platform"`
	ClientID string `json:"clientId,omitempty"`
}

// minuteLimiter 按分钟对每个来源键限流，键数设上限以防高基数内存耗尽。
type minuteLimiter struct {
	mu     sync.Mutex
	minute int64
	counts map[string]int
}

func newMinuteLimiter() *minuteLimiter { return &minuteLimiter{counts: map[string]int{}} }

func (l *minuteLimiter) take(key string, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if minute := time.Now().Unix() / 60; minute != l.minute {
		l.minute = minute
		l.counts = map[string]int{}
	}
	if _, ok := l.counts[key]; !ok && len(l.counts) >= 65536 {
		return false
	}
	l.counts[key]++
	return l.counts[key] <= limit
}

// relayRuntime 聚合中继核心、鉴权实现、发现端点、Webhook 网关、零知识同步库与可选网页版处理器，便于 run() 与集成测试共用。
type relayRuntime struct {
	cfg      config.Config
	core     *relay.Relay
	access   *accesskey.Admission
	tokens   *tokencheck.Verifier
	webhooks *webhooks.Gateway
	sync     *syncstore.Store
	limiter  *minuteLimiter
	handler  http.Handler
}

type syncAuthAdapter struct {
	access *accesskey.Admission
	tokens *tokencheck.Verifier
}

func (a syncAuthAdapter) Authenticate(ctx context.Context, credential string) (string, error) {
	if a.tokens != nil {
		g, err := a.tokens.Verify(ctx, credential)
		if err != nil {
			return "", err
		}
		if !a.tokens.Good(g) {
			return "", syncstore.ErrUnauthorized
		}
		return g.Account, nil
	}
	if a.access == nil || !a.access.Verify(credential) {
		return "", syncstore.ErrUnauthorized
	}
	return "default", nil
}

type webhookAuthAdapter struct {
	access *accesskey.Admission
	tokens *tokencheck.Verifier
}

func (a webhookAuthAdapter) Authenticate(ctx context.Context, credential string) (webhooks.Identity, error) {
	if a.tokens != nil {
		g, err := a.tokens.Verify(ctx, credential)
		if err != nil {
			return webhooks.Identity{}, err
		}
		if !a.tokens.Good(g) {
			return webhooks.Identity{}, webhooks.ErrUnauthorized
		}
		return webhooks.Identity{
			Owner:    g.Account,
			Deadline: g.Deadline(),
		}, nil
	}
	if a.access == nil {
		return webhooks.Identity{}, webhooks.ErrUnauthorized
	}
	gen, ok := a.access.VerifyWithGeneration(credential)
	if !ok {
		return webhooks.Identity{}, webhooks.ErrUnauthorized
	}
	return webhooks.Identity{
		Owner:      "default",
		Generation: gen,
	}, nil
}

func (a webhookAuthAdapter) IsStale(id webhooks.Identity) bool {
	if a.tokens != nil {
		return !id.Deadline.IsZero() && !id.Deadline.After(time.Now())
	}
	if a.access == nil {
		return true
	}
	return a.access.IsGenerationStale(id.Generation)
}

func newRelayRuntime(
	cfg config.Config,
	store *accesskey.Store,
	updater *web.Updater,
	ver string,
	logf func(string, ...any),
) (*relayRuntime, error) {
	rt := &relayRuntime{
		cfg:     cfg,
		limiter: newMinuteLimiter(),
	}

	var adm relay.Admission
	if cfg.AccountMode() {
		var keys tokencheck.PublicKeys
		if len(cfg.TokenKeys) > 0 {
			var err error
			keys, err = tokencheck.ParsePublicKeys(cfg.TokenKeys)
			if err != nil {
				return nil, err
			}
		}
		var ext tokencheck.ExternalVerifier
		if cfg.VerifyURL != "" {
			ext = tokencheck.NewHTTPVerifier(tokencheck.HTTPVerifierConfig{
				URL:    cfg.VerifyURL,
				Secret: cfg.VerifySecret,
			})
		}
		verifier, err := tokencheck.NewVerifier(keys, ext)
		if err != nil {
			return nil, err
		}
		rt.tokens = verifier
		adm = tokencheck.Admission{Verifier: verifier}
	} else {
		a := accesskey.Admission{Store: store}
		rt.access = &a
		adm = a
	}

	servingWeb := func() bool {
		if updater == nil {
			return false
		}
		dir, _ := updater.Current()
		return cfg.Web && dir != ""
	}

	core, err := relay.New(relay.Options{
		Admission: adm,
		Origin:    cfg.RequestOrigin,
		Address:   cfg.Address,
		Features: func() []string {
			var features []string
			if cfg.AccountMode() {
				if cfg.Discovery {
					features = append(features, relay.FeatureHosts)
				}
				if rt.tokens != nil && rt.tokens.HasKeys() {
					features = append(features, relay.FeatureRelayTokens)
				}
				features = append(features, relay.FeatureDrain)
			} else {
				features = append(features, relay.FeatureAccessKey)
				if cfg.Discovery {
					features = append(features, relay.FeatureHosts)
				}
				features = append(features, relay.FeatureDrain)
			}
			if cfg.Webhooks {
				features = append(features, relay.FeatureWebhooks)
			}
			if cfg.Sync && cfg.DataDir != "" {
				features = append(features, relay.FeatureSync)
			}
			if servingWeb() {
				features = append(features, relay.FeatureWeb)
			}
			return features
		},
		Version:                  ver,
		ConnectionsPerMinute:     cfg.ConnectionsPerMinute,
		DevicesPerMinute:         cfg.DevicesPerMinute,
		MaxConnections:           cfg.MaxConnections,
		MaxConnectionsPerAddress: cfg.MaxConnectionsPerAddress,
		MaxPendingDevices:        cfg.MaxPendingDevices,
		JoinTimeout:              cfg.JoinTimeout,
	})
	if err != nil {
		return nil, err
	}
	rt.core = core

	if cfg.Webhooks {
		storePath := ""
		if cfg.DataDir != "" {
			storePath = filepath.Join(cfg.DataDir, "webhooks.json")
		}
		gw, gwErr := webhooks.New(webhooks.Options{
			Auth: webhookAuthAdapter{
				access: rt.access,
				tokens: rt.tokens,
			},
			Address:        cfg.Address,
			StorePath:      storePath,
			IPPerMinute:    cfg.WebhooksPerMinute,
			EntryPerMinute: cfg.WebhookEntriesPerMinute,
			GracePeriod:    cfg.WebhookGrace,
			Logf:           logf,
		})
		if gwErr != nil {
			return nil, gwErr
		}
		rt.webhooks = gw
	}

	if cfg.Sync && cfg.DataDir != "" {
		syncDir := filepath.Join(cfg.DataDir, "sync")
		st, stErr := syncstore.New(syncstore.Options{
			Dir:        syncDir,
			Auth:       syncAuthAdapter{access: rt.access, tokens: rt.tokens},
			Address:    cfg.Address,
			CORSOrigin: rt.corsAllowedOrigin,
			QuotaBytes: cfg.SyncQuotaBytes,
			MaxItems:   cfg.SyncMaxItems,
			Logf:       logf,
		})
		if stErr != nil {
			return nil, stErr
		}
		rt.sync = st
	}

	var pages http.Handler
	if updater != nil {
		pages = web.Handler(updater, cfg.HasDomain())
	}

	rt.handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !cfg.Admitted(req) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if rt.webhooks != nil && webhooks.Handles(req.URL.Path) {
			rt.webhooks.ServeHTTP(w, req)
			return
		}
		if rt.sync != nil && syncstore.Handles(req.URL.Path) {
			rt.sync.ServeHTTP(w, req)
			return
		}
		if cfg.Discovery && req.URL.Path == "/v1/hosts" {
			rt.serveHosts(w, req)
			return
		}
		if core.Handles(req.URL.Path) {
			core.ServeHTTP(w, req)
			return
		}
		if !cfg.Web || pages == nil {
			http.NotFound(w, req)
			return
		}
		pages.ServeHTTP(w, req)
	})
	return rt, nil
}

// corsAllowedOrigin 仅放行与中继自身同源或显式列入 KETTU_RELAY_CORS_ORIGINS 的浏览器来源，绝不使用通配符。
func (rt *relayRuntime) corsAllowedOrigin(req *http.Request) string {
	origin := req.Header.Get("Origin")
	if origin == "" {
		return ""
	}
	if origin == rt.cfg.RequestOrigin(req) {
		return origin
	}
	if slices.Contains(rt.cfg.CORSOrigins, origin) {
		return origin
	}
	return ""
}

// serveHosts 处理 GET /v1/hosts：
// - access-key 模式：校验 Authorization: Bearer <access-key>，返回当前密钥下所有上报了 profile 的在线主机；
// - account 模式：校验账号令牌，仅返回同一账号下未过期且上报了 profile 的在线主机（携带已认证的 clientId）。
func (rt *relayRuntime) serveHosts(w http.ResponseWriter, req *http.Request) {
	headers := w.Header()
	headers.Set("Vary", "Origin")
	allowedOrigin := rt.corsAllowedOrigin(req)
	if allowedOrigin != "" {
		headers.Set("Access-Control-Allow-Origin", allowedOrigin)
	}
	switch req.Method {
	case http.MethodOptions:
		if allowedOrigin != "" {
			headers.Set("Access-Control-Allow-Methods", "GET")
			headers.Set("Access-Control-Allow-Headers", "Authorization")
			headers.Set("Access-Control-Max-Age", "600")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
	default:
		headers.Set("Allow", "GET, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	headers.Set("Cache-Control", "no-store")
	answer := func(status int, body any) {
		headers.Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}

	limit := hostsPerMinute
	if rt.cfg.ConnectionsPerMinute > limit {
		limit = rt.cfg.ConnectionsPerMinute
	}
	if !rt.limiter.take("hosts:"+rt.cfg.Address(req), limit) {
		answer(http.StatusTooManyRequests, map[string]string{"error": "too_many"})
		return
	}

	m := bearerPattern.FindStringSubmatch(req.Header.Get("Authorization"))
	if m == nil {
		answer(http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	credential := m[1]

	hosts := []listedHost{}
	if rt.cfg.AccountMode() {
		ctx, cancel := context.WithTimeout(req.Context(), 15*time.Second)
		defer cancel()
		g, err := rt.tokens.Verify(ctx, credential)
		if err != nil {
			answer(http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
			return
		}
		if !rt.tokens.Good(g) {
			answer(http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		now := time.Now()
		for _, h := range rt.core.Hosts(func(hg relay.Grant) bool {
			other, ok := hg.(*tokencheck.Grant)
			return ok && other.Account == g.Account && (other.Deadline().IsZero() || other.Deadline().After(now))
		}) {
			if h.Profile == nil {
				continue
			}
			entry := listedHost{
				ID:       h.ID,
				Key:      h.Profile.Key,
				Name:     h.Profile.Name,
				Platform: h.Profile.Platform,
			}
			if hg, ok := h.Grant.(*tokencheck.Grant); ok && hg.Family != "" {
				entry.ClientID = hg.Family
			}
			hosts = append(hosts, entry)
		}
	} else {
		if rt.access == nil || !rt.access.Verify(credential) {
			answer(http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		for _, h := range rt.core.Hosts(func(hg relay.Grant) bool {
			return !rt.access.Stale(hg)
		}) {
			if h.Profile == nil {
				continue
			}
			hosts = append(hosts, listedHost{
				ID:       h.ID,
				Key:      h.Profile.Key,
				Name:     h.Profile.Name,
				Platform: h.Profile.Platform,
			})
		}
	}

	slices.SortFunc(hosts, func(a, b listedHost) int {
		if c := compareUTF16(a.Name, b.Name); c != 0 {
			return c
		}
		return compareUTF16(a.ID, b.ID)
	})
	if len(hosts) > maxListedHosts {
		hosts = hosts[:maxListedHosts]
	}
	answer(http.StatusOK, map[string][]listedHost{"hosts": hosts})
}

// compareUTF16 按 UTF-16 码元顺序比较字符串，与客户端及协议 1 保持完全一致。
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

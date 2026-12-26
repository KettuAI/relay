// Package config reads kettu-relay's settings from its environment.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/KettuAI/relay/internal/tokencheck"
	"github.com/KettuAI/relay/link"
)

// Mode is how the relay gets its certificate.
type Mode int

const (
	// Loopback serves plain http on this computer alone, for trying the relay out.
	Loopback Mode = iota
	// Proxy serves plain http behind the user's own https proxy.
	Proxy
	// Domain serves https with a Let's Encrypt certificate for its domain.
	Domain
	// IP serves https with a self-signed certificate that clients pin.
	IP
)

func (m Mode) String() string {
	return [...]string{"loopback", "proxy", "domain", "ip"}[m]
}

// DefaultLocalListen is where the relay listens in Loopback and Proxy modes unless told.
const DefaultLocalListen = "127.0.0.1:8798"

// Config is the relay's settings.
type Config struct {
	Mode Mode
	// Origin is the public origin hosts sign and the link names; "" in Loopback mode, where it
	// is the request's own.
	Origin string
	// Domain is the certificate's name in Domain mode.
	Domain string
	// IP is the address in IP mode.
	IP net.IP
	// Listen is the address the relay serves on.
	Listen string
	// HTTPListen serves ACME's http-01 challenges and the redirect to https in Domain mode; ""
	// for none.
	HTTPListen string
	DataDir    string
	// AccessKey is KETTU_RELAY_ACCESS_KEY, "" when the key file is used.
	AccessKey string
	// ACMEEmail is given to Let's Encrypt for expiry notices; optional.
	ACMEEmail      string
	TrustedProxies []netip.Prefix
	// Web serves the web client, where the mode allows it.
	Web bool
	// Discovery 控制是否暴露 GET /v1/hosts 主机发现端点与 hosts feature（默认开启）。
	Discovery bool
	// Webhooks 控制是否启用 Bot Webhook 入站转发（/v1/host 与 /hooks/<entryId>）。
	// Domain / Proxy / Loopback 模式默认开启，纯 IP 模式默认关闭（外部平台通常无法信任自签名证书）。
	Webhooks bool
	// WebhooksPerMinute 限制单个来源 IP 每分钟触发 Webhook 的次数（0 表示取默认值 60）。
	WebhooksPerMinute int
	// WebhookEntriesPerMinute 限制单个 Webhook 入口每分钟被触发的次数（0 表示取默认值 120）。
	WebhookEntriesPerMinute int
	// WebhookGrace 是主机短暂断线后的重连宽限期（0 表示取默认值 30s）。
	WebhookGrace time.Duration
	// Sync 控制是否启用零知识 E2EE 同步密文存储（/v1/sync/*，默认开启）。
	Sync bool
	// SyncQuotaBytes 限制单个命名空间的同步密文存储配额字节数（默认 2 GiB；<0 表示无上限）。
	SyncQuotaBytes int64
	// SyncMaxItems 限制单个命名空间的活跃同步条目数（0 表示取默认值 20000）。
	SyncMaxItems int
	// TokenKeys 是通过 KETTU_RELAY_TOKEN_KEYS 或 KETTU_RELAY_TOKEN_KEYS_FILE 加载的 kr1. 公钥集。
	TokenKeys map[string]string
	// VerifyURL 是可选的自建账号令牌校验端点（KETTU_RELAY_VERIFY_URL）。
	VerifyURL string
	// VerifySecret 是调用 VerifyURL 时附带的共享密钥（KETTU_RELAY_VERIFY_SECRET）。
	VerifySecret string
	// CORSOrigins 是允许跨源访问 GET /v1/hosts 的额外浏览器源白名单（KETTU_RELAY_CORS_ORIGINS）。
	CORSOrigins []string
	// Warnings are settings that work but deserve the operator's attention, for the log.
	Warnings []string

	ConnectionsPerMinute     int
	DevicesPerMinute         int
	MaxConnections           int
	MaxConnectionsPerAddress int
	MaxPendingDevices        int
	JoinTimeout              time.Duration
}

// FromEnv reads the settings from the environment.
func FromEnv() (Config, error) { return Parse(os.Getenv) }

// Parse reads the settings through getenv.
func Parse(getenv func(string) string) (Config, error) {
	get := func(name string) string { return strings.TrimSpace(getenv(name)) }
	c := Config{
		Listen:    get("KETTU_RELAY_LISTEN"),
		DataDir:   get("KETTU_RELAY_DATA"),
		AccessKey: get("KETTU_RELAY_ACCESS_KEY"),
		ACMEEmail: get("KETTU_RELAY_ACME_EMAIL"),
		Domain:    strings.ToLower(strings.TrimSuffix(get("KETTU_RELAY_DOMAIN"), ".")),
	}
	if c.DataDir == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return Config{}, errors.New("set KETTU_RELAY_DATA to the relay's data directory")
		}
		c.DataDir = filepath.Join(dir, "kettu-relay")
	}
	publicURL, ipText := get("KETTU_RELAY_URL"), get("KETTU_RELAY_IP")
	set := 0
	for _, v := range []string{c.Domain, publicURL, ipText} {
		if v != "" {
			set++
		}
	}
	if set > 1 {
		return Config{}, errors.New("set only one of KETTU_RELAY_DOMAIN, KETTU_RELAY_URL and KETTU_RELAY_IP")
	}

	switch {
	case c.Domain != "":
		c.Mode = Domain
		if !validDomain(c.Domain) {
			return Config{}, errors.New("KETTU_RELAY_DOMAIN is not a domain name")
		}
		c.Listen = or(c.Listen, ":443")
		c.HTTPListen = or(get("KETTU_RELAY_HTTP_LISTEN"), ":80")
		if c.HTTPListen == "off" {
			c.HTTPListen = ""
		}
		c.Origin = "https://" + hostPort(c.Domain, c.Listen)
	case ipText != "":
		c.Mode = IP
		c.IP = net.ParseIP(ipText)
		if c.IP == nil {
			return Config{}, errors.New("KETTU_RELAY_IP is not an IP address")
		}
		c.Listen = or(c.Listen, ":443")
		c.Origin = "https://" + hostPort(c.IP.String(), c.Listen)
	case publicURL != "":
		c.Mode = Proxy
		origin, err := parseOrigin(publicURL)
		if err != nil {
			return Config{}, err
		}
		c.Origin = origin
		c.Listen = or(c.Listen, DefaultLocalListen)
		host, _, err := net.SplitHostPort(c.Listen)
		switch {
		case err != nil:
		case strings.HasPrefix(origin, "http://") && !link.Loopback(host):
			return Config{}, errors.New("with an http KETTU_RELAY_URL the relay listens on a loopback address only")
		case !link.Loopback(host):
			c.Warnings = append(c.Warnings, "KETTU_RELAY_LISTEN is not a loopback address: keep its port unreachable from anything but your proxy, since the relay serves plain http there and takes connections only from KETTU_RELAY_TRUSTED_PROXIES")
		}
	default:
		c.Mode = Loopback
		c.Listen = or(c.Listen, DefaultLocalListen)
		host, _, err := net.SplitHostPort(c.Listen)
		if err != nil || !link.Loopback(host) {
			return Config{}, errors.New("without KETTU_RELAY_DOMAIN, KETTU_RELAY_URL or KETTU_RELAY_IP the relay serves plain http, which it does only on a loopback address")
		}
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return Config{}, fmt.Errorf("KETTU_RELAY_LISTEN is not host:port: %v", err)
	}

	proxies := get("KETTU_RELAY_TRUSTED_PROXIES")
	if proxies == "" && c.Mode == Proxy {
		proxies = "127.0.0.0/8,::1/128"
	}
	for _, p := range strings.Split(proxies, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			addr, err2 := netip.ParseAddr(p)
			if err2 != nil {
				return Config{}, fmt.Errorf("KETTU_RELAY_TRUSTED_PROXIES: %q is not an address or a CIDR range", p)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix.Masked())
	}

	switch strings.ToLower(get("KETTU_RELAY_WEB")) {
	case "", "on":
		// A browser cannot pin a certificate, so a relay at an IP address serves no web client.
		c.Web = c.Mode != IP
	case "off":
	default:
		return Config{}, errors.New("KETTU_RELAY_WEB is on or off")
	}

	switch strings.ToLower(get("KETTU_RELAY_DISCOVERY")) {
	case "", "on":
		c.Discovery = true
	case "off":
		c.Discovery = false
	default:
		return Config{}, errors.New("KETTU_RELAY_DISCOVERY is on or off")
	}

	switch strings.ToLower(get("KETTU_RELAY_WEBHOOKS")) {
	case "", "auto":
		c.Webhooks = c.Mode != IP
	case "on":
		c.Webhooks = true
	case "off":
		c.Webhooks = false
	default:
		return Config{}, errors.New("KETTU_RELAY_WEBHOOKS is auto, on or off")
	}

	switch strings.ToLower(get("KETTU_RELAY_SYNC")) {
	case "", "on":
		c.Sync = true
	case "off":
		c.Sync = false
	default:
		return Config{}, errors.New("KETTU_RELAY_SYNC is on or off")
	}

	tokenKeysRaw := get("KETTU_RELAY_TOKEN_KEYS")
	tokenKeysFile := get("KETTU_RELAY_TOKEN_KEYS_FILE")
	if tokenKeysRaw != "" && tokenKeysFile != "" {
		return Config{}, errors.New("set only one of KETTU_RELAY_TOKEN_KEYS and KETTU_RELAY_TOKEN_KEYS_FILE")
	}
	if tokenKeysFile != "" {
		b, readErr := os.ReadFile(tokenKeysFile)
		if readErr != nil {
			return Config{}, fmt.Errorf("read KETTU_RELAY_TOKEN_KEYS_FILE: %w", readErr)
		}
		tokenKeysRaw = strings.TrimSpace(string(b))
	}
	if tokenKeysRaw != "" {
		keys, keyErr := parseTokenKeysRaw(tokenKeysRaw)
		if keyErr != nil {
			return Config{}, keyErr
		}
		c.TokenKeys = keys
	}

	if verifyRaw := get("KETTU_RELAY_VERIFY_URL"); verifyRaw != "" {
		verifyURL, vErr := parseVerifyURL(verifyRaw)
		if vErr != nil {
			return Config{}, vErr
		}
		c.VerifyURL = verifyURL
	}
	c.VerifySecret = get("KETTU_RELAY_VERIFY_SECRET")
	if c.VerifySecret != "" && c.VerifyURL == "" {
		return Config{}, errors.New("KETTU_RELAY_VERIFY_SECRET requires KETTU_RELAY_VERIFY_URL")
	}
	if c.AccessKey != "" && c.AccountMode() {
		return Config{}, errors.New("KETTU_RELAY_ACCESS_KEY cannot be combined with KETTU_RELAY_TOKEN_KEYS or KETTU_RELAY_VERIFY_URL")
	}

	if corsRaw := get("KETTU_RELAY_CORS_ORIGINS"); corsRaw != "" {
		for _, part := range strings.Split(corsRaw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			origin, oErr := parseCORSOrigin(part)
			if oErr != nil {
				return Config{}, oErr
			}
			c.CORSOrigins = append(c.CORSOrigins, origin)
		}
	}

	var err error
	if c.ConnectionsPerMinute, err = number(get, "KETTU_RELAY_CONNECTIONS_PER_MINUTE"); err != nil {
		return Config{}, err
	}
	if c.DevicesPerMinute, err = number(get, "KETTU_RELAY_DEVICES_PER_MINUTE"); err != nil {
		return Config{}, err
	}
	if c.MaxConnections, err = number(get, "KETTU_RELAY_MAX_CONNECTIONS"); err != nil {
		return Config{}, err
	}
	if c.MaxConnectionsPerAddress, err = number(get, "KETTU_RELAY_MAX_CONNECTIONS_PER_ADDRESS"); err != nil {
		return Config{}, err
	}
	if c.MaxPendingDevices, err = number(get, "KETTU_RELAY_MAX_PENDING_DEVICES"); err != nil {
		return Config{}, err
	}
	if c.JoinTimeout, err = seconds(get, "KETTU_RELAY_JOIN_TIMEOUT"); err != nil {
		return Config{}, err
	}

	if c.WebhooksPerMinute, err = number(get, "KETTU_RELAY_WEBHOOKS_PER_MINUTE"); err != nil {
		return Config{}, err
	}
	if c.WebhookEntriesPerMinute, err = number(get, "KETTU_RELAY_WEBHOOK_ENTRY_PER_MINUTE"); err != nil {
		return Config{}, err
	}
	if c.WebhookGrace, err = seconds(get, "KETTU_RELAY_WEBHOOK_GRACE"); err != nil {
		return Config{}, err
	}

	if c.SyncQuotaBytes, err = parseQuotaBytes(get("KETTU_RELAY_SYNC_QUOTA")); err != nil {
		return Config{}, err
	}
	if c.SyncMaxItems, err = number(get, "KETTU_RELAY_SYNC_MAX_ITEMS"); err != nil {
		return Config{}, err
	}
	return c, nil
}

func number(get func(string) string, name string) (int, error) {
	v := get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n > 1<<31-1 {
		return 0, fmt.Errorf("%s is a positive number up to %d", name, 1<<31-1)
	}
	return n, nil
}

// maxDurationSeconds is the largest whole number of seconds that fits in a
// time.Duration without overflowing.
const maxDurationSeconds = int64(1<<63-1) / int64(time.Second)

// seconds reads a positive whole number of seconds. Values too large for a
// time.Duration are rejected instead of overflowing into a negative duration
// that callers would silently treat as "not set".
func seconds(get func(string) string, name string) (time.Duration, error) {
	v := get(name)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 || n > maxDurationSeconds {
		return 0, fmt.Errorf("%s is a positive number of seconds up to %d", name, maxDurationSeconds)
	}
	return time.Duration(n) * time.Second, nil
}

// parseQuotaBytes 解析 KETTU_RELAY_SYNC_QUOTA（支持纯字节数、KB/MB/GB/TB 后缀或 unlimited）。
// 返回 0 表示使用默认配额，返回 -1 表示无配额上限。
func parseQuotaBytes(raw string) (int64, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, nil
	}
	lower := strings.ToLower(v)
	if lower == "unlimited" {
		return -1, nil
	}
	mult := int64(1)
	numPart := lower
	switch {
	case strings.HasSuffix(lower, "tb"):
		mult = 1024 * 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(lower, "tb")
	case strings.HasSuffix(lower, "gb"):
		mult = 1024 * 1024 * 1024
		numPart = strings.TrimSuffix(lower, "gb")
	case strings.HasSuffix(lower, "mb"):
		mult = 1024 * 1024
		numPart = strings.TrimSuffix(lower, "mb")
	case strings.HasSuffix(lower, "kb"):
		mult = 1024
		numPart = strings.TrimSuffix(lower, "kb")
	case strings.HasSuffix(lower, "b"):
		numPart = strings.TrimSuffix(lower, "b")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(numPart), 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/mult {
		return 0, errors.New("KETTU_RELAY_SYNC_QUOTA must be a positive byte size (e.g. 2GB, 512MB) or unlimited")
	}
	return n * mult, nil
}

func or(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// hostPort names host with the listen port unless it is 443.
func hostPort(host, listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if err != nil || port == "443" || port == "" {
		return host
	}
	return host + ":" + port
}

func validDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") || net.ParseIP(d) != nil {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func parseOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("KETTU_RELAY_URL is the relay's public origin, as https://relay.example.com")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !link.Loopback(u.Hostname()) {
			return "", errors.New("KETTU_RELAY_URL is https: plain http is only for a relay on this computer")
		}
	default:
		return "", errors.New("KETTU_RELAY_URL is https")
	}
	if net.ParseIP(u.Hostname()) != nil && u.Scheme == "https" && !link.Loopback(u.Hostname()) {
		return "", errors.New("behind a proxy KETTU_RELAY_URL names a domain; for an IP address alone use KETTU_RELAY_IP")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

// RequestOrigin is the origin hosts sign for a request: the configured one, or in Loopback mode
// the request's own, which names this computer.
func (c Config) RequestOrigin(r *http.Request) string {
	if c.Origin != "" {
		return c.Origin
	}
	return "http://" + strings.ToLower(r.Host)
}

// LinkOrigin is the origin the printed link names.
func (c Config) LinkOrigin() string {
	if c.Origin != "" {
		return c.Origin
	}
	host, port, _ := net.SplitHostPort(c.Listen)
	return "http://" + net.JoinHostPort(host, port)
}

// HasDomain reports whether clients reach the relay by a domain over https, for HSTS.
func (c Config) HasDomain() bool {
	u, err := url.Parse(c.Origin)
	return err == nil && u.Scheme == "https" && net.ParseIP(u.Hostname()) == nil
}

// Address is the client's address for rate limits: the connection's, or, from a trusted proxy,
// the nearest address in X-Forwarded-For that is not a trusted proxy.
func (c Config) Address(r *http.Request) string {
	remote := remoteAddr(r.RemoteAddr)
	if !remote.IsValid() || !c.trusted(remote) {
		return remote.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = addr.Unmap()
		if !c.trusted(addr) {
			return addr.String()
		}
	}
	return remote.String()
}

// Admitted reports whether a request may reach the relay: behind a proxy, only connections from
// a trusted proxy are taken, so the plain http port is no way around it.
func (c Config) Admitted(r *http.Request) bool {
	if c.Mode != Proxy {
		return true
	}
	remote := remoteAddr(r.RemoteAddr)
	return remote.IsValid() && c.trusted(remote)
}

func (c Config) trusted(addr netip.Addr) bool {
	for _, p := range c.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func remoteAddr(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap()
	}
	addr, _ := netip.ParseAddr(s)
	return addr.Unmap()
}

// AccountMode 返回中继是否处于自定义账号令牌鉴权模式（而非默认访问密钥模式）。
func (c Config) AccountMode() bool {
	return len(c.TokenKeys) > 0 || c.VerifyURL != ""
}

func parseTokenKeysRaw(raw string) (map[string]string, error) {
	if _, err := tokencheck.ParsePublicKeysJSON([]byte(raw)); err != nil {
		return nil, fmt.Errorf("KETTU_RELAY_TOKEN_KEYS: %w", err)
	}
	var keys map[string]string
	if err := json.Unmarshal([]byte(raw), &keys); err != nil {
		return nil, fmt.Errorf("KETTU_RELAY_TOKEN_KEYS: %w", err)
	}
	return keys, nil
}

func parseVerifyURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("KETTU_RELAY_VERIFY_URL must be an https URL (or http on loopback)")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !link.Loopback(u.Hostname()) {
			return "", errors.New("KETTU_RELAY_VERIFY_URL must use https unless on a loopback address")
		}
	default:
		return "", errors.New("KETTU_RELAY_VERIFY_URL must use https (or http on loopback)")
	}
	return u.String(), nil
}

func parseCORSOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("KETTU_RELAY_CORS_ORIGINS: %q is not an origin like https://app.example.com", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !link.Loopback(u.Hostname()) {
			return "", fmt.Errorf("KETTU_RELAY_CORS_ORIGINS: %q must use https unless on loopback", raw)
		}
	default:
		return "", fmt.Errorf("KETTU_RELAY_CORS_ORIGINS: %q must use https or loopback http", raw)
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

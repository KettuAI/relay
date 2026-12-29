// Package webhooks implements self-hosted Bot Webhook ingress and forwarding for kettu-relay,
// wire-compatible with Kettu's connectors host protocol:
//   - Host control WebSocket: GET /v1/host?hostId=<id> (also aliased at /v1/webhooks/host)
//   - Public webhook ingress: POST|PUT|PATCH /hooks/<entryId>
//
// Webhook signatures and secrets stay strictly on the Kettu host; the relay never stores secrets
// or request bodies and only routes sanitized headers, query strings, and raw bytes (<= 64 KiB).
package webhooks

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/KettuAI/relay/internal/private"
)

const (
	// MaxBodyBytes matches the Kettu connector webhook body cap (64 KiB).
	MaxBodyBytes = 64 * 1024
	// MaxQueryBytes matches the Kettu connector webhook query cap (4 KiB).
	MaxQueryBytes = 4 * 1024
	// MaxHeaders caps the number of forwarded headers.
	MaxHeaders = 64
	// MaxHeaderBytes caps the total bytes of forwarded header names + values.
	MaxHeaderBytes = 8 * 1024
	// MaxEntries caps how many webhook entry IDs one `webhooks` frame may register.
	MaxEntries = 100
	// MaxReasonLength caps the host's rejection reason length.
	MaxReasonLength = 200
	// MaxWSFrameBytes matches the host client's WebSocket max payload (512 KiB).
	MaxWSFrameBytes = 512 * 1024

	// DefaultIPPerMinute is the default per-IP rate limit on /hooks/<entryId>.
	DefaultIPPerMinute = 60
	// DefaultEntryPerMinute is the default per-entry rate limit on /hooks/<entryId>.
	DefaultEntryPerMinute = 120
	// DefaultGracePeriod is how long a call waits for a recently disconnected host to reconnect.
	DefaultGracePeriod = 30 * time.Second
	// DefaultAckTimeout is how long a webhook HTTP caller waits for the host's answer.
	DefaultAckTimeout = 10 * time.Second
	// DefaultAuthTimeout is how long an unauthenticated host socket has to send its auth frame.
	DefaultAuthTimeout = 10 * time.Second
	// DefaultMaxWaitingPerHost caps concurrent webhook calls waiting for one disconnected host to reconnect.
	DefaultMaxWaitingPerHost = 64
	// DefaultMaxWaiting caps total concurrent webhook calls waiting for disconnected hosts across the gateway.
	DefaultMaxWaiting = 512

	writeTimeout      = 10 * time.Second
	keepaliveInterval = 30 * time.Second
	retryAfterSeconds = "60"
)

// WebSocket close codes aligned with Kettu's connectors host protocol.
const (
	CloseBadMessage   = 4400
	CloseUnauthorized = 4401
	CloseForbidden    = 4403
	CloseAuthTimeout  = 4408
	CloseReplaced     = 4409
)

// ErrUnauthorized indicates the host presented an invalid or expired credential.
var ErrUnauthorized = errors.New("webhooks: unauthorized")

var (
	hostIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
	entryIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	bearerPattern  = regexp.MustCompile(`(?i)^Bearer\s+(\S+)$`)
)

// Priority headers packed first before other caller headers so auth, signing, content-type,
// and platform event headers are never crowded out by the 64-header / 8 KiB budget.
var priorityHeaders = map[string]struct{}{
	"content-type":        {},
	"authorization":       {},
	"x-hub-signature-256": {},
	"x-hub-signature":     {},
	"x-github-event":      {},
	"x-github-delivery":   {},
	"x-codeup-token":      {},
	"codeup-event":        {},
	"x-projex-signature":  {},
	"x-gitlab-token":      {},
	"x-gitlab-event":      {},
	"x-gitee-token":       {},
	"x-gitee-timestamp":   {},
	"x-gitee-event":       {},
	"x-webhook-secret":    {},
	"x-webhook-token":     {},
	"x-api-key":           {},
}

// Infrastructure, hop-by-hop, and session headers stripped before forwarding.
var strippedHeaders = map[string]struct{}{
	"accept":            {},
	"accept-encoding":   {},
	"accept-language":   {},
	"cache-control":     {},
	"connection":        {},
	"content-length":    {},
	"cookie":            {},
	"dnt":               {},
	"forwarded":         {},
	"host":              {},
	"keep-alive":        {},
	"origin":            {},
	"pragma":            {},
	"priority":          {},
	"referer":           {},
	"set-cookie":        {},
	"te":                {},
	"trailer":           {},
	"transfer-encoding": {},
	"true-client-ip":    {},
	"upgrade":           {},
	"via":               {},
	"x-amzn-trace-id":   {},
	"x-real-ip":         {},
}

var strippedHeaderPrefixes = []string{
	"cf-",
	"cdn-",
	"proxy-",
	"sec-",
	"x-forwarded-",
}

// Identity describes an authenticated webhook host connection.
type Identity struct {
	Owner      string
	Generation uint64
	Deadline   time.Time
}

// Authenticator checks host credentials presented on /v1/host.
type Authenticator interface {
	Authenticate(ctx context.Context, credential string) (Identity, error)
	IsStale(id Identity) bool
}

// Options configures a Gateway. Zero values fall back to safe defaults.
type Options struct {
	Auth              Authenticator
	Address           func(*http.Request) string
	StorePath         string
	IPPerMinute       int
	EntryPerMinute    int
	GracePeriod       time.Duration
	AckTimeout        time.Duration
	AuthTimeout       time.Duration
	MaxWaitingPerHost int
	MaxWaiting        int
	Now               func() time.Time
	Logf              func(string, ...any)
}

type hostKey struct {
	owner  string
	hostID string
}

type entryBinding struct {
	HostID    string `json:"hostId"`
	Owner     string `json:"owner"`
	UpdatedAt int64  `json:"updatedAt"`
}

type persistedEntries struct {
	Version int                     `json:"version"`
	Entries map[string]entryBinding `json:"entries"`
}

type webhookAckResult struct {
	status string
	reason string
}

type hostSession struct {
	key       hostKey
	identity  Identity
	conn      *websocket.Conn
	transport net.Conn
	cancel    context.CancelFunc
	// closing stops application traffic before the close handshake starts.
	closing atomic.Bool

	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan webhookAckResult
	// Closed once the welcome frame has been written. The session is found by deliveries before that,
	// and a host takes the first frame it reads for the welcome.
	welcomed chan struct{}
}

func (s *hostSession) writeJSON(ctx context.Context, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	// A delivery or reply may have queued before retirement.
	if s.closing.Load() {
		return net.ErrClosed
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return s.conn.Write(wctx, websocket.MessageText, data)
}

// deliver sends a frame to the host, never ahead of its welcome.
func (s *hostSession) deliver(ctx context.Context, payload any) error {
	if s.closing.Load() {
		return net.ErrClosed
	}
	select {
	case <-s.welcomed:
	case <-ctx.Done():
		return ctx.Err()
	}
	return s.writeJSON(ctx, payload)
}

func (s *hostSession) registerPending(deliveryID string) chan webhookAckResult {
	ch := make(chan webhookAckResult, 1)
	s.pendingMu.Lock()
	s.pending[deliveryID] = ch
	s.pendingMu.Unlock()
	return ch
}

func (s *hostSession) resolvePending(deliveryID string, res webhookAckResult) {
	s.pendingMu.Lock()
	if s.closing.Load() {
		s.pendingMu.Unlock()
		return
	}
	ch, ok := s.pending[deliveryID]
	if ok {
		delete(s.pending, deliveryID)
	}
	s.pendingMu.Unlock()
	if ok {
		select {
		case ch <- res:
		default:
		}
	}
}

func (s *hostSession) clearPending(deliveryID string) {
	s.pendingMu.Lock()
	delete(s.pending, deliveryID)
	s.pendingMu.Unlock()
}

func (s *hostSession) failAllPending(status string) {
	s.pendingMu.Lock()
	all := s.pending
	s.pending = map[string]chan webhookAckResult{}
	s.pendingMu.Unlock()
	for _, ch := range all {
		select {
		case ch <- webhookAckResult{status: status}:
		default:
		}
	}
}

type minuteLimiter struct {
	mu     sync.Mutex
	minute int64
	counts map[string]int
}

func newMinuteLimiter() *minuteLimiter { return &minuteLimiter{counts: map[string]int{}} }

func (l *minuteLimiter) take(key string, limit int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if m := now.Unix() / 60; m != l.minute {
		l.minute = m
		l.counts = map[string]int{}
	}
	if _, ok := l.counts[key]; !ok && len(l.counts) >= 65536 {
		return false
	}
	l.counts[key]++
	return l.counts[key] <= limit
}

// Gateway routes inbound /hooks/<entryId> requests to connected Kettu hosts over WebSockets.
type Gateway struct {
	auth              Authenticator
	address           func(*http.Request) string
	storePath         string
	ipPerMinute       int
	entryPerMinute    int
	gracePeriod       time.Duration
	ackTimeout        time.Duration
	authTimeout       time.Duration
	maxWaitingPerHost int
	maxWaiting        int
	now               func() time.Time
	logf              func(string, ...any)

	limiter *minuteLimiter

	mu       sync.Mutex
	draining bool
	closed   bool
	hosts    map[hostKey]*hostSession
	// sessions tracks every upgraded socket through authentication and
	// the final close handshake. Only attached sessions appear in hosts.
	sessions     map[*hostSession]struct{}
	disconnected map[hostKey]time.Time
	waiters      map[hostKey]map[chan struct{}]struct{}
	waiterCount  int
	entries      map[string]entryBinding
}

// New constructs a Gateway and loads any persisted entry routing table from StorePath.
func New(opts Options) (*Gateway, error) {
	if opts.Auth == nil {
		return nil, errors.New("webhooks: Auth is required")
	}
	if opts.IPPerMinute <= 0 {
		opts.IPPerMinute = DefaultIPPerMinute
	}
	if opts.EntryPerMinute <= 0 {
		opts.EntryPerMinute = DefaultEntryPerMinute
	}
	if opts.GracePeriod <= 0 {
		opts.GracePeriod = DefaultGracePeriod
	}
	if opts.AckTimeout <= 0 {
		opts.AckTimeout = DefaultAckTimeout
	}
	if opts.AuthTimeout <= 0 {
		opts.AuthTimeout = DefaultAuthTimeout
	}
	if opts.MaxWaitingPerHost <= 0 {
		opts.MaxWaitingPerHost = DefaultMaxWaitingPerHost
	}
	if opts.MaxWaiting <= 0 {
		opts.MaxWaiting = DefaultMaxWaiting
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Address == nil {
		opts.Address = func(r *http.Request) string { return r.RemoteAddr }
	}
	g := &Gateway{
		auth:              opts.Auth,
		address:           opts.Address,
		storePath:         opts.StorePath,
		ipPerMinute:       opts.IPPerMinute,
		entryPerMinute:    opts.EntryPerMinute,
		gracePeriod:       opts.GracePeriod,
		ackTimeout:        opts.AckTimeout,
		authTimeout:       opts.AuthTimeout,
		maxWaitingPerHost: opts.MaxWaitingPerHost,
		maxWaiting:        opts.MaxWaiting,
		now:               opts.Now,
		logf:              opts.Logf,
		limiter:           newMinuteLimiter(),
		hosts:             map[hostKey]*hostSession{},
		sessions:          map[*hostSession]struct{}{},
		disconnected:      map[hostKey]time.Time{},
		waiters:           map[hostKey]map[chan struct{}]struct{}{},
		entries:           map[string]entryBinding{},
	}
	if g.storePath != "" {
		if err := g.loadEntries(); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func (g *Gateway) loadEntries() error {
	if _, err := os.Lstat(g.storePath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := private.File(g.storePath); err != nil {
		return err
	}
	raw, err := os.ReadFile(g.storePath)
	if err != nil {
		return err
	}
	var doc persistedEntries
	var parseErr error
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		parseErr = errors.New("unexpected null JSON value")
	} else {
		parseErr = json.Unmarshal(raw, &doc)
	}
	if parseErr != nil {
		// Preserve the corrupt file as evidence and start with an empty route table; connected
		// hosts re-register their full entry set on every welcome frame.
		aside := corruptAsidePath(g.storePath, g.now().UnixMilli())
		if renameErr := os.Rename(g.storePath, aside); renameErr == nil {
			syncDir(filepath.Dir(g.storePath))
			if g.logf != nil {
				g.logf("webhooks: corrupt route store %s moved to %s (%v); starting with an empty route table until hosts reconnect", g.storePath, aside, parseErr)
			}
		} else if g.logf != nil {
			g.logf("webhooks: corrupt route store %s (%v, rename to %s failed: %v); starting with an empty route table until hosts reconnect", g.storePath, parseErr, aside, renameErr)
		}
		return nil
	}
	for id, binding := range doc.Entries {
		if entryIDPattern.MatchString(id) && hostIDPattern.MatchString(binding.HostID) && binding.Owner != "" {
			g.entries[id] = binding
		}
	}
	return nil
}

func corruptAsidePath(basePath string, nowMs int64) string {
	aside := fmt.Sprintf("%s.corrupt-%d", basePath, nowMs)
	if _, err := os.Lstat(aside); errors.Is(err, os.ErrNotExist) {
		return aside
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s.corrupt-%d-%s", basePath, nowMs, hex.EncodeToString(b))
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func (g *Gateway) saveEntriesMapLocked(entries map[string]entryBinding) error {
	if g.storePath == "" {
		return nil
	}
	doc := persistedEntries{
		Version: 1,
		Entries: entries,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(g.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".webhooks-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, g.storePath); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// hostUpgrade retains the underlying socket so forced shutdown can
// interrupt a close handshake even when it owns the read loop.
type hostUpgrade struct {
	http.ResponseWriter
	transport net.Conn
}

// Preserve websocket.Accept's 501 response when even the underlying
// writer cannot be hijacked. Never advertise a capability it lacks.
func (w *hostUpgrade) writer() http.ResponseWriter {
	for rw := w.ResponseWriter; ; {
		switch v := rw.(type) {
		case http.Hijacker:
			return w
		case interface{ Unwrap() http.ResponseWriter }:
			rw = v.Unwrap()
		default:
			return w.ResponseWriter
		}
	}
}

func (w *hostUpgrade) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *hostUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.transport = conn
	}
	return conn, rw, err
}

// ServeHostWS handles GET /v1/host?hostId=<id> (and /v1/webhooks/host) WebSocket connections.
func (g *Gateway) ServeHostWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"}, nil)
		return
	}

	hostID := strings.TrimSpace(r.URL.Query().Get("hostId"))
	if !hostIDPattern.MatchString(hostID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_host_id"}, nil)
		return
	}

	// Support Authorization: Bearer <token> at upgrade time (preferred), or first-frame auth.
	var preAuth *Identity
	if authHeader := r.Header.Get("Authorization"); authHeader != "" {
		m := bearerPattern.FindStringSubmatch(authHeader)
		if m == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"}, nil)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), g.authTimeout)
		id, err := g.auth.Authenticate(ctx, m[1])
		cancel()
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"}, nil)
			} else {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"}, nil)
			}
			return
		}
		preAuth = &id
	}

	g.mu.Lock()
	stopping := g.closed || g.draining
	g.mu.Unlock()
	if stopping {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "shutting_down"}, nil)
		return
	}

	upgrade := &hostUpgrade{ResponseWriter: w}
	conn, err := websocket.Accept(upgrade.writer(), r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(MaxWSFrameBytes)

	sessionCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	session := &hostSession{
		conn:      conn,
		transport: upgrade.transport,
		cancel:    cancel,
		pending:   map[string]chan webhookAckResult{},
		welcomed:  make(chan struct{}),
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		_ = conn.CloseNow()
		return
	}
	g.sessions[session] = struct{}{}
	g.mu.Unlock()

	var identity Identity
	if preAuth != nil {
		identity = *preAuth
	} else {
		authCtx, authCancel := context.WithTimeout(sessionCtx, g.authTimeout)
		msgType, raw, readErr := conn.Read(authCtx)
		authCancel()
		if readErr != nil {
			if errors.Is(readErr, context.DeadlineExceeded) {
				g.finishClose(session, websocket.StatusCode(CloseAuthTimeout), "auth_timeout")
			} else {
				g.finishClose(session, websocket.StatusCode(CloseUnauthorized), "auth_required")
			}
			return
		}
		if msgType != websocket.MessageText {
			g.finishClose(session, websocket.StatusCode(CloseBadMessage), "binary_not_supported")
			return
		}
		var frame struct {
			Type  string `json:"type"`
			Token string `json:"token"`
		}
		if json.Unmarshal(raw, &frame) != nil || frame.Type != "auth" || frame.Token == "" || len(frame.Token) > 4096 {
			g.finishClose(session, websocket.StatusCode(CloseUnauthorized), "auth_required")
			return
		}
		vctx, vcancel := context.WithTimeout(sessionCtx, g.authTimeout)
		id, authErr := g.auth.Authenticate(vctx, frame.Token)
		vcancel()
		if authErr != nil {
			if errors.Is(authErr, ErrUnauthorized) {
				g.finishClose(session, websocket.StatusCode(CloseUnauthorized), "unauthorized")
			} else {
				g.finishClose(session, websocket.StatusInternalError, "auth_unavailable")
			}
			return
		}
		identity = id
	}

	session.key = hostKey{owner: identity.Owner, hostID: hostID}
	session.identity = identity
	if code, reason := g.attachSession(session); code != 0 {
		g.finishClose(session, code, reason)
		return
	}
	defer g.detachSession(sessionCtx, session)

	err = session.writeJSON(sessionCtx, map[string]any{
		"type":        "welcome",
		"hostId":      hostID,
		"connectedAt": g.now().UnixMilli(),
	})
	close(session.welcomed)
	if err != nil {
		g.closeSession(session, websocket.StatusInternalError, "welcome_failed")
		return
	}

	// Keepalive + optional token expiry monitor.
	go g.keepaliveLoop(sessionCtx, session)

	for {
		msgType, raw, err := conn.Read(sessionCtx)
		if err != nil || session.closing.Load() {
			// Conn.Close drains the handshake itself. Don't allocate
			// further application messages for a retiring session.
			return
		}
		if msgType != websocket.MessageText {
			g.closeSession(session, websocket.StatusCode(CloseBadMessage), "binary_not_supported")
			return
		}
		if closeCode, reason := g.handleHostFrame(sessionCtx, session, raw); closeCode != 0 {
			g.closeSession(session, websocket.StatusCode(closeCode), reason)
			return
		}
	}
}

func (g *Gateway) keepaliveLoop(ctx context.Context, session *hostSession) {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	var expiryTimer *time.Timer
	var expiryC <-chan time.Time
	if !session.identity.Deadline.IsZero() {
		wait := time.Until(session.identity.Deadline)
		if wait < 0 {
			wait = 0
		}
		expiryTimer = time.NewTimer(wait)
		defer expiryTimer.Stop()
		expiryC = expiryTimer.C
	}

	for {
		if session.closing.Load() {
			// Retired: the close goroutine owns the socket now. A ping
			// or expiry here could cancel the session before the
			// 4409/4401 close frame flushes.
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-expiryC:
			g.closeSession(session, websocket.StatusCode(CloseUnauthorized), "expired")
			return
		case <-ticker.C:
			if session.closing.Load() {
				return
			}
			pctx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := session.conn.Ping(pctx)
			cancel()
			if err != nil {
				g.closeSession(session, websocket.StatusGoingAway, "ping_timeout")
				return
			}
		}
	}
}

func (g *Gateway) attachSession(session *hostSession) (websocket.StatusCode, string) {
	g.mu.Lock()
	if g.closed || g.draining {
		g.mu.Unlock()
		return websocket.StatusGoingAway, "shutting_down"
	}
	prev := g.hosts[session.key]
	if prev != nil && prev != session {
		g.retireLocked(prev)
	}
	g.hosts[session.key] = session
	delete(g.disconnected, session.key)
	waiters := g.waiters[session.key]
	delete(g.waiters, session.key)
	g.mu.Unlock()

	if prev != nil && prev != session {
		prev.failAllPending("offline")
		go g.finishClose(prev, websocket.StatusCode(CloseReplaced), "replaced")
	}
	for ch := range waiters {
		close(ch)
	}
	return 0, ""
}

func (g *Gateway) detachSession(ctx context.Context, session *hostSession) {
	g.mu.Lock()
	if g.hosts[session.key] != session {
		g.mu.Unlock()
		// Another path claimed retirement. On every handler exit, including
		// a failed welcome or invalid frame, let that owner cancel first.
		// Returning earlier could abort an in-flight ping and lose 4401/4409.
		<-ctx.Done()
		return
	}
	session.closing.Store(true)
	delete(g.hosts, session.key)
	delete(g.sessions, session)
	g.disconnected[session.key] = g.now()
	g.mu.Unlock()
	session.failAllPending("offline")
	// A read error need not close the hijacked socket. No retirement
	// owner remains to release it once this handler removes the session.
	_ = session.conn.CloseNow()
}

func (g *Gateway) handleHostFrame(ctx context.Context, session *hostSession, raw []byte) (int, string) {
	if session.closing.Load() {
		return 0, ""
	}
	var envelope struct {
		Type       string   `json:"type"`
		HostID     string   `json:"hostId"`
		EntryIDs   []string `json:"entryIds"`
		DeliveryID string   `json:"deliveryId"`
		Status     string   `json:"status"`
		Reason     string   `json:"reason"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Type == "" {
		return CloseBadMessage, "invalid_frame"
	}

	switch envelope.Type {
	case "ping":
		_ = session.writeJSON(ctx, map[string]string{"type": "pong"})
		return 0, ""

	case "auth":
		// Already authenticated; ignore duplicate auth frames safely.
		return 0, ""

	case "hello":
		if !hostIDPattern.MatchString(envelope.HostID) {
			return CloseBadMessage, "invalid_frame"
		}
		if envelope.HostID != session.key.hostID {
			return CloseForbidden, "host_id_mismatch"
		}
		return 0, ""

	case "webhooks":
		if len(envelope.EntryIDs) > MaxEntries {
			return CloseBadMessage, "too_many_entries"
		}
		seen := make(map[string]struct{}, len(envelope.EntryIDs))
		unique := make([]string, 0, len(envelope.EntryIDs))
		for _, id := range envelope.EntryIDs {
			if !entryIDPattern.MatchString(id) {
				return CloseBadMessage, "invalid_entry_id"
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
		routed, taken, committed, err := g.registerEntries(session, unique)
		if err != nil {
			return int(websocket.StatusInternalError), "store_error"
		}
		if !committed {
			return 0, ""
		}
		_ = session.writeJSON(ctx, map[string]any{
			"type":     "webhooks_result",
			"entryIds": routed,
			"taken":    taken,
		})
		return 0, ""

	case "webhook_ack":
		if envelope.DeliveryID == "" {
			return CloseBadMessage, "invalid_frame"
		}
		switch envelope.Status {
		case "accepted", "invalid_signature", "rate_limited", "rejected":
		default:
			return CloseBadMessage, "invalid_frame"
		}
		reason := truncateRunes(envelope.Reason, MaxReasonLength)
		session.resolvePending(envelope.DeliveryID, webhookAckResult{
			status: envelope.Status,
			reason: reason,
		})
		return 0, ""

	default:
		return CloseBadMessage, "invalid_frame"
	}
}

func (g *Gateway) registerEntries(session *hostSession, entryIDs []string) (routed []string, taken []string, committed bool, err error) {
	key := session.key
	routed = []string{}
	taken = []string{}
	want := make(map[string]struct{}, len(entryIDs))
	for _, id := range entryIDs {
		want[id] = struct{}{}
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	// A retired (replaced/revoked) session must not mutate routes: it
	// shares its key with any replacement, so identity, not the key,
	// decides. Checked under g.mu to close the race with retirement.
	if g.hosts[key] != session {
		return nil, nil, false, nil
	}

	nowMs := g.now().UnixMilli()
	next := maps.Clone(g.entries)
	changed := false

	// Remove entries previously registered to this exact (owner, hostID) that are no longer listed.
	for id, existing := range next {
		if existing.Owner == key.owner && existing.HostID == key.hostID {
			if _, keep := want[id]; !keep {
				delete(next, id)
				changed = true
			}
		}
	}

	for _, id := range entryIDs {
		existing, exists := next[id]
		if exists && existing.Owner != key.owner {
			taken = append(taken, id)
			continue
		}
		if !exists || existing.HostID != key.hostID {
			next[id] = entryBinding{
				HostID:    key.hostID,
				Owner:     key.owner,
				UpdatedAt: nowMs,
			}
			changed = true
		}
		routed = append(routed, id)
	}

	if changed {
		if err := g.saveEntriesMapLocked(next); err != nil {
			if g.logf != nil {
				g.logf("webhooks: failed to persist route store %s: %v", g.storePath, err)
			}
			return nil, nil, false, err
		}
		g.entries = next
	}
	return routed, taken, true, nil
}

// ServeHook handles POST|PUT|PATCH /hooks/<entryId>.
func (g *Gateway) ServeHook(w http.ResponseWriter, r *http.Request, entryID string) {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"}, map[string]string{
			"Allow": "POST, PUT, PATCH",
		})
		return
	}

	if !entryIDPattern.MatchString(entryID) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_entry"}, nil)
		return
	}

	now := g.now()
	ip := g.address(r)
	if !g.limiter.take("wh-ip:"+ip, g.ipPerMinute, now) ||
		!g.limiter.take("wh-entry:"+entryID, g.entryPerMinute, now) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"}, map[string]string{
			"Retry-After": retryAfterSeconds,
		})
		return
	}

	query := r.URL.RawQuery
	if len(query) > MaxQueryBytes {
		writeJSON(w, http.StatusRequestURITooLong, map[string]string{"error": "uri_too_long"}, nil)
		return
	}

	if r.ContentLength > MaxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"}, nil)
		return
	}
	receivedAt := now.UnixMilli()
	body, ok := readBoundedBody(r.Body, MaxBodyBytes)
	if !ok {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload_too_large"}, nil)
		return
	}

	g.mu.Lock()
	binding, exists := g.entries[entryID]
	g.mu.Unlock()
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_entry"}, nil)
		return
	}

	deliveryID := newDeliveryID()
	target := hostKey{owner: binding.Owner, hostID: binding.HostID}

	session := g.waitForHost(r.Context(), target)
	if session == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":      "offline",
			"deliveryId": deliveryID,
		}, nil)
		return
	}

	ackCh := session.registerPending(deliveryID)
	defer session.clearPending(deliveryID)

	payload := map[string]any{
		"type":       "webhook",
		"deliveryId": deliveryID,
		"entryId":    entryID,
		"method":     r.Method,
		"headers":    pickWebhookHeaders(r.Header),
		"bodyBase64": base64.StdEncoding.EncodeToString(body),
		"receivedAt": receivedAt,
	}
	if query != "" {
		payload["query"] = query
	}

	ackDeadline := time.Now().Add(g.ackTimeout)
	sendCtx, sendCancel := context.WithDeadline(r.Context(), ackDeadline)
	sendErr := session.deliver(sendCtx, payload)
	sendCancel()
	if sendErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":      "offline",
			"deliveryId": deliveryID,
		}, nil)
		return
	}

	remaining := time.Until(ackDeadline)
	if remaining < 0 {
		remaining = 0
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()

	var result webhookAckResult
	select {
	case result = <-ackCh:
	case <-timer.C:
		result = webhookAckResult{status: "timeout"}
	case <-r.Context().Done():
		result = webhookAckResult{status: "timeout"}
	}

	switch result.status {
	case "accepted":
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":         true,
			"deliveryId": deliveryID,
		}, nil)
	case "invalid_signature":
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":      "invalid_signature",
			"deliveryId": deliveryID,
		}, nil)
	case "rate_limited":
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":      "rate_limited",
			"deliveryId": deliveryID,
		}, map[string]string{"Retry-After": retryAfterSeconds})
	case "rejected":
		resp := map[string]any{
			"error":      "rejected",
			"deliveryId": deliveryID,
		}
		if result.reason != "" {
			resp["reason"] = result.reason
		}
		writeJSON(w, http.StatusConflict, resp, nil)
	case "offline":
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":      "offline",
			"deliveryId": deliveryID,
		}, nil)
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":      "timeout",
			"deliveryId": deliveryID,
		}, nil)
	}
}

func (g *Gateway) waitForHost(ctx context.Context, key hostKey) *hostSession {
	if ctx.Err() != nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	if s := g.hosts[key]; s != nil {
		g.mu.Unlock()
		return s
	}
	if g.draining {
		g.mu.Unlock()
		return nil
	}
	discAt, recentlyDisc := g.disconnected[key]
	if !recentlyDisc {
		g.mu.Unlock()
		return nil
	}
	graceEnds := discAt.Add(g.gracePeriod)
	now := g.now()
	if !graceEnds.After(now) {
		delete(g.disconnected, key)
		g.mu.Unlock()
		return nil
	}
	if len(g.waiters[key]) >= g.maxWaitingPerHost || g.waiterCount >= g.maxWaiting {
		g.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	if g.waiters[key] == nil {
		g.waiters[key] = map[chan struct{}]struct{}{}
	}
	g.waiters[key][ch] = struct{}{}
	g.waiterCount++
	g.mu.Unlock()

	waitDur := graceEnds.Sub(now)
	if waitDur <= 0 {
		waitDur = time.Millisecond
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-ch:
	case <-timer.C:
	case <-ctx.Done():
	}

	g.mu.Lock()
	if set := g.waiters[key]; set != nil {
		delete(set, ch)
		if len(set) == 0 {
			delete(g.waiters, key)
		}
	}
	g.waiterCount--
	if g.closed || ctx.Err() != nil {
		g.mu.Unlock()
		return nil
	}
	s := g.hosts[key]
	if s == nil {
		if discAt2, ok := g.disconnected[key]; ok && !discAt2.Add(g.gracePeriod).After(g.now()) {
			delete(g.disconnected, key)
		}
	}
	g.mu.Unlock()
	return s
}

// retireLocked removes the current session under g.mu. Only the caller
// that removes it owns the handshake and must call finishClose.
func (g *Gateway) retireLocked(s *hostSession) {
	s.closing.Store(true)
	delete(g.hosts, s.key)
	g.disconnected[s.key] = g.now()
}

// closeSession competes with replacement and revocation under the same lock.
func (g *Gateway) closeSession(s *hostSession, code websocket.StatusCode, reason string) {
	g.mu.Lock()
	if g.hosts[s.key] != s {
		g.mu.Unlock()
		return
	}
	g.retireLocked(s)
	g.mu.Unlock()

	s.failAllPending("offline")
	g.finishClose(s, code, reason)
}

func (g *Gateway) finishClose(s *hostSession, code websocket.StatusCode, reason string) {
	// The read loop can exit first. Keep the socket visible to Gateway.Close
	// until the handshake and transport shutdown have both finished.
	defer func() {
		g.mu.Lock()
		delete(g.sessions, s)
		g.mu.Unlock()
	}()
	// Bound the entire handshake. Conn.Close can drain a partial frame
	// payload outside its own header read timeout.
	timer := time.AfterFunc(writeTimeout, s.interruptTransport)
	defer timer.Stop()
	// Cancelling an outstanding Read too early can turn 4409/4401 into EOF.
	_ = s.conn.Close(code, reason)
	_ = s.conn.CloseNow()
	s.cancel()
}

// interruptTransport also interrupts a read owned by Conn.Close, which
// doesn't use the session context and can't be interrupted by CloseNow.
func (s *hostSession) interruptTransport() {
	if s.transport == nil {
		return
	}
	if err := s.transport.SetDeadline(time.Unix(1, 0)); err != nil && !errors.Is(err, net.ErrClosed) {
		_ = s.transport.Close()
	}
}

// RevokeStale disconnects any host socket whose authentication identity has been revoked (e.g. key reset).
func (g *Gateway) RevokeStale() {
	g.mu.Lock()
	var stale []*hostSession
	for _, s := range g.hosts {
		if g.auth.IsStale(s.identity) {
			// New deliveries enter the reconnect grace window immediately.
			g.retireLocked(s)
			stale = append(stale, s)
		}
	}
	g.mu.Unlock()
	for _, s := range stale {
		s.failAllPending("offline")
		go g.finishClose(s, websocket.StatusCode(CloseUnauthorized), "revoked")
	}
}

// Drain stops accepting new host connections and wakes any webhook callers waiting for a
// disconnected host to reconnect, while keeping already-connected host sessions open so
// in-flight acknowledgments can finish during HTTP shutdown.
func (g *Gateway) Drain() {
	g.mu.Lock()
	g.draining = true
	waiters := g.waiters
	g.waiters = map[hostKey]map[chan struct{}]struct{}{}
	g.mu.Unlock()

	for _, set := range waiters {
		for ch := range set {
			close(ch)
		}
	}
}

// Close shuts down the gateway, disconnecting all hosts and waking any pending waiters.
func (g *Gateway) Close() {
	g.mu.Lock()
	g.draining = true
	g.closed = true
	sessions := g.sessions
	for s := range sessions {
		s.closing.Store(true)
	}
	g.hosts = map[hostKey]*hostSession{}
	g.sessions = map[*hostSession]struct{}{}
	waiters := g.waiters
	g.waiters = map[hostKey]map[chan struct{}]struct{}{}
	g.mu.Unlock()

	for _, set := range waiters {
		for ch := range set {
			close(ch)
		}
	}
	// CloseNow waits for an in-progress close handshake. On forced
	// shutdown, interrupt all session reads before waiting on any socket.
	for s := range sessions {
		s.cancel()
	}
	for s := range sessions {
		s.failAllPending("offline")
		s.interruptTransport()
		_ = s.conn.CloseNow()
	}
}

// Handles reports whether path belongs to the webhook gateway.
func Handles(path string) bool {
	return path == "/v1/host" || path == "/v1/webhooks/host" || strings.HasPrefix(path, "/hooks/")
}

// ServeHTTP dispatches /v1/host, /v1/webhooks/host, and /hooks/<entryId>.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/host" || r.URL.Path == "/v1/webhooks/host" {
		g.ServeHostWS(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/hooks/"); ok {
		if rest == "" || strings.Contains(rest, "/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_entry"}, nil)
			return
		}
		g.ServeHook(w, r, rest)
		return
	}
	http.NotFound(w, r)
}

func isStrippedHeader(name string) bool {
	if _, ok := strippedHeaders[name]; ok {
		return true
	}
	for _, prefix := range strippedHeaderPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isPriorityHeader(name string) bool {
	if strings.HasPrefix(name, "x-kettu-") {
		return true
	}
	_, ok := priorityHeaders[name]
	return ok
}

type headerPair struct {
	name  string
	value string
}

func pickWebhookHeaders(headers http.Header) map[string]string {
	var priority []headerPair
	var extra []headerPair
	for rawName, values := range headers {
		name := strings.ToLower(rawName)
		if isStrippedHeader(name) || len(values) == 0 {
			continue
		}
		value := strings.Join(values, ", ")
		if isPriorityHeader(name) {
			priority = append(priority, headerPair{name: name, value: value})
		} else {
			extra = append(extra, headerPair{name: name, value: value})
		}
	}
	sort.Slice(priority, func(i, j int) bool { return priority[i].name < priority[j].name })
	sort.Slice(extra, func(i, j int) bool { return extra[i].name < extra[j].name })

	out := make(map[string]string, len(priority)+len(extra))
	count := 0
	totalBytes := 0
	for _, pair := range append(priority, extra...) {
		if count >= MaxHeaders {
			break
		}
		size := len(pair.name) + len(pair.value)
		if totalBytes+size > MaxHeaderBytes {
			continue
		}
		totalBytes += size
		count++
		out[pair.name] = pair.value
	}
	return out
}

func readBoundedBody(body io.ReadCloser, maxBytes int64) ([]byte, bool) {
	if body == nil {
		return []byte{}, true
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

func newDeliveryID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	// Format as UUID v4 so deliveryId matches /^wh_[A-Za-z0-9-]{1,64}$/ on Kettu host.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var dst [36]byte
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return "wh_" + string(dst[:])
}

func truncateRunes(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	n := 0
	for idx := range s {
		if n == maxLen {
			return s[:idx]
		}
		n++
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, body any, extra map[string]string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	for k, v := range extra {
		h.Set(k, v)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

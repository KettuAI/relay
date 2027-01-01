// Package syncstore provides a zero-knowledge, end-to-end encrypted blob store for kettu-relay
// that is HTTP-isomorphic with Kettu's cloud /api/v1/sync/* endpoints:
//   - GET    /v1/sync/status
//   - GET    /v1/sync/items?domain=&since=&includeDeleted=
//   - GET    /v1/sync/items/{domain}/{itemId}
//   - PUT    /v1/sync/items/{domain}/{itemId}
//   - DELETE /v1/sync/items/{domain}/{itemId}
//   - POST   /v1/sync/reset
//
// The relay never receives plaintext or encryption keys; every blob is stored as opaque ciphertext
// with 0600 file permissions under <data_dir>/sync/<namespace>/.
package syncstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxItemBytes matches the Kettu cloud sync blob size cap (2 MiB).
	MaxItemBytes int64 = 2 * 1024 * 1024
	// DefaultQuotaBytes is the default per-namespace ciphertext quota (2 GiB).
	DefaultQuotaBytes int64 = 2 * 1024 * 1024 * 1024
	// DefaultMaxItems is the default active item limit per namespace.
	DefaultMaxItems = 20_000
	// TombstoneTTL is how long deleted item tombstones are kept (90 days).
	TombstoneTTL = 90 * 24 * time.Hour

	defaultRequestsPerMinute = 600
	maxDeviceIDLen           = 128
)

// ErrUnauthorized indicates invalid or missing credentials.
var ErrUnauthorized = errors.New("syncstore: unauthorized")

// ErrCorruptIndex indicates a namespace's index.json could not be parsed.
var ErrCorruptIndex = errors.New("syncstore: corrupt index")

// AllowedDomains matches Kettu's official sync domain whitelist 1:1.
var AllowedDomains = map[string]struct{}{
	"settings":       {},
	"themes":         {},
	"skills":         {},
	"mcp":            {},
	"workflows":      {},
	"commands-roles": {},
	"plugins":        {},
	"optional":       {},
	"memory":         {},
	"secrets":        {},
	"hosts-network":  {},
	"tasks-board":    {},
	"client-prefs":   {},
}

var (
	bearerPattern = regexp.MustCompile(`(?i)^Bearer\s+(\S+)$`)
)

// Authenticator authenticates a Bearer credential and returns a stable namespace identifier
// ("default" in access-key mode, or account ID in custom account-token mode).
type Authenticator interface {
	Authenticate(ctx context.Context, credential string) (namespace string, err error)
}

// Options configures a Store.
type Options struct {
	Dir               string
	Auth              Authenticator
	Address           func(*http.Request) string
	CORSOrigin        func(*http.Request) string
	QuotaBytes        int64 // 0 -> DefaultQuotaBytes; <0 -> unlimited
	MaxItems          int   // <=0 -> DefaultMaxItems
	RequestsPerMinute int   // <=0 -> defaultRequestsPerMinute
	Now               func() time.Time
	Logf              func(string, ...any)
}

type vaultIndex struct {
	Version      int                   `json:"version"`
	Generation   int                   `json:"generation"`
	NextRevision int                   `json:"nextRevision"`
	UpdatedAt    *int64                `json:"updatedAt"`
	Items        map[string]*itemEntry `json:"items"`
}

type itemEntry struct {
	Domain             string  `json:"domain"`
	ItemID             string  `json:"itemId"`
	BlobPath           string  `json:"blobPath,omitempty"`
	SchemaVersion      int     `json:"schemaVersion"`
	ETag               string  `json:"etag"`
	Revision           int     `json:"revision"`
	SizeBytes          int64   `json:"sizeBytes"`
	Deleted            bool    `json:"deleted"`
	TombstoneExpiresAt *int64  `json:"tombstoneExpiresAt,omitempty"`
	DeviceID           *string `json:"deviceId"`
	UpdatedAt          int64   `json:"updatedAt"`
}

type namespaceState struct {
	mu    sync.Mutex
	dir   string
	index *vaultIndex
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

// Store serves /v1/sync/* backed by owner-only files on disk.
type Store struct {
	dir        string
	auth       Authenticator
	address    func(*http.Request) string
	corsOrigin func(*http.Request) string
	quotaBytes int64 // <0 means unlimited
	maxItems   int
	rpm        int
	now        func() time.Time
	logf       func(string, ...any)
	limiter    *minuteLimiter

	mu         sync.Mutex
	namespaces map[string]*namespaceState
}

// New creates a zero-knowledge file-backed sync store rooted at opts.Dir.
func New(opts Options) (*Store, error) {
	if opts.Dir == "" {
		return nil, errors.New("syncstore: Dir is required")
	}
	if opts.Auth == nil {
		return nil, errors.New("syncstore: Auth is required")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	quota := opts.QuotaBytes
	if quota == 0 {
		quota = DefaultQuotaBytes
	}
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = DefaultMaxItems
	}
	rpm := opts.RequestsPerMinute
	if rpm <= 0 {
		rpm = defaultRequestsPerMinute
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	addrFn := opts.Address
	if addrFn == nil {
		addrFn = func(r *http.Request) string { return r.RemoteAddr }
	}
	return &Store{
		dir:        opts.Dir,
		auth:       opts.Auth,
		address:    addrFn,
		corsOrigin: opts.CORSOrigin,
		quotaBytes: quota,
		maxItems:   maxItems,
		rpm:        rpm,
		now:        nowFn,
		logf:       opts.Logf,
		limiter:    newMinuteLimiter(),
		namespaces: map[string]*namespaceState{},
	}, nil
}

// Handles reports whether path belongs to the sync store.
func Handles(path string) bool {
	return path == "/v1/sync" || strings.HasPrefix(path, "/v1/sync/")
}

func namespaceDirName(ns string) string {
	if ns == "default" {
		return "default"
	}
	sum := sha256.Sum256([]byte("ns:" + ns))
	return "acc-" + hex.EncodeToString(sum[:16])
}

func (s *Store) namespaceState(ns string) *namespaceState {
	s.mu.Lock()
	st, ok := s.namespaces[ns]
	if !ok {
		st = &namespaceState{
			dir: filepath.Join(s.dir, namespaceDirName(ns)),
		}
		s.namespaces[ns] = st
	}
	s.mu.Unlock()
	return st
}

func loadIndexLocked(st *namespaceState) error {
	if st.index != nil {
		return nil
	}
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return err
	}
	idxPath := filepath.Join(st.dir, "index.json")
	raw, err := os.ReadFile(idxPath)
	if errors.Is(err, os.ErrNotExist) {
		st.index = &vaultIndex{
			Version:    1,
			Generation: 1,
			Items:      map[string]*itemEntry{},
		}
		return nil
	}
	if err != nil {
		return err
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("%w %s: unexpected null JSON value", ErrCorruptIndex, idxPath)
	}
	var idx vaultIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return fmt.Errorf("%w %s: %w", ErrCorruptIndex, idxPath, err)
	}
	if idx.Generation <= 0 {
		idx.Generation = 1
	}
	if idx.Items == nil {
		idx.Items = map[string]*itemEntry{}
	}
	st.index = &idx
	return nil
}

func (s *Store) getNamespace(ns string) (*namespaceState, error) {
	st := s.namespaceState(ns)
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := loadIndexLocked(st); err != nil {
		return nil, err
	}
	return st, nil
}

func (st *namespaceState) writeIndexLocked(idx *vaultIndex) error {
	if err := os.MkdirAll(st.dir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(st.dir, "index.json"), raw)
}

func (st *namespaceState) saveIndexLocked() error {
	return st.writeIndexLocked(st.index)
}

func (st *namespaceState) pruneExpiredLocked(nowMs int64) bool {
	pruned := false
	for k, item := range st.index.Items {
		if isExpiredTombstone(item, nowMs) {
			delete(st.index.Items, k)
			pruned = true
		}
	}
	return pruned
}

func (st *namespaceState) statsLocked(nowMs int64) (itemCount int, usedBytes int64) {
	for _, item := range st.index.Items {
		if !item.Deleted && !isExpiredTombstone(item, nowMs) {
			itemCount++
			usedBytes += item.SizeBytes
		}
	}
	return itemCount, usedBytes
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Vary", "Origin")
	h.Set("Cache-Control", "no-store")
	var allowedOrigin string
	if s.corsOrigin != nil {
		allowedOrigin = s.corsOrigin(r)
	}
	if allowedOrigin != "" {
		h.Set("Access-Control-Allow-Origin", allowedOrigin)
		h.Set("Access-Control-Expose-Headers", "ETag, X-Sync-Revision, X-Sync-Schema-Version, X-Sync-Vault-Generation, X-Sync-Deleted, X-Sync-Updated-At")
	}
	if r.Method == http.MethodOptions {
		if allowedOrigin != "" {
			h.Set("Access-Control-Allow-Methods", "GET, PUT, DELETE, POST, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-Match, If-None-Match, X-Sync-Schema-Version, X-Sync-Vault-Generation, X-Sync-Device-Id")
			h.Set("Access-Control-Max-Age", "600")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	now := s.now()
	if !s.limiter.take("sync:"+s.address(r), s.rpm, now) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many sync requests.", nil)
		return
	}

	m := bearerPattern.FindStringSubmatch(r.Header.Get("Authorization"))
	if m == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Missing or invalid Bearer token.", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	ns, err := s.auth.Authenticate(ctx, m[1])
	cancel()
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		} else {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "Authentication service unavailable.", nil)
		}
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/v1/sync")
	if sub == "/reset" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST, OPTIONS")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", nil)
			return
		}
		s.handleReset(w, s.namespaceState(ns), now)
		return
	}

	st, err := s.getNamespace(ns)
	if err != nil {
		if s.logf != nil {
			s.logf("syncstore: %v", err)
		}
		if errors.Is(err, ErrCorruptIndex) {
			writeError(w, http.StatusInternalServerError, "internal", "Sync store index.json is corrupt. Call POST /v1/sync/reset to reinitialize or repair index.json on the server.", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "internal", "Failed to load sync store.", nil)
		}
		return
	}

	switch {
	case sub == "/status":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, OPTIONS")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", nil)
			return
		}
		s.handleStatus(w, st, now)
	case sub == "/items":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET, OPTIONS")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", nil)
			return
		}
		s.handleList(w, r, st, now)
	case strings.HasPrefix(sub, "/items/"):
		rest := strings.TrimPrefix(sub, "/items/")
		parts := strings.Split(rest, "/")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			writeError(w, http.StatusNotFound, "not_found", "Sync item not found.", nil)
			return
		}
		domain, itemID := parts[0], parts[1]
		if !isValidDomain(domain) {
			writeError(w, http.StatusBadRequest, "invalid_request", "Unsupported sync domain: "+domain, nil)
			return
		}
		if !isValidItemID(itemID) {
			writeError(w, http.StatusBadRequest, "invalid_request", "Invalid sync itemId.", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.handleGet(w, st, domain, itemID, now)
		case http.MethodPut:
			s.handlePut(w, r, st, domain, itemID, now)
		case http.MethodDelete:
			s.handleDelete(w, r, st, domain, itemID, now)
		default:
			w.Header().Set("Allow", "GET, PUT, DELETE, OPTIONS")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", nil)
		}
	default:
		writeError(w, http.StatusNotFound, "not_found", "Not found.", nil)
	}
}

func (s *Store) handleStatus(w http.ResponseWriter, st *namespaceState, now time.Time) {
	nowMs := now.UnixMilli()
	st.mu.Lock()
	if st.pruneExpiredLocked(nowMs) {
		_ = st.saveIndexLocked()
	}
	count, used := st.statsLocked(nowMs)
	gen := st.index.Generation
	updatedAt := st.index.UpdatedAt
	st.mu.Unlock()

	quotaOut := any(s.quotaBytes)
	if s.quotaBytes < 0 {
		quotaOut = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":         true,
		"pro":             true,
		"vaultGeneration": gen,
		"usedBytes":       used,
		"quotaBytes":      quotaOut,
		"itemCount":       count,
		"updatedAt":       updatedAt,
	})
}

func (s *Store) handleList(w http.ResponseWriter, r *http.Request, st *namespaceState, now time.Time) {
	q := r.URL.Query()
	domainFilter := q.Get("domain")
	if domainFilter != "" && !isValidDomain(domainFilter) {
		writeError(w, http.StatusBadRequest, "invalid_request", "Unsupported sync domain: "+domainFilter, nil)
		return
	}

	var since *int
	if sinceRaw := q.Get("since"); sinceRaw != "" {
		n, err := strconv.Atoi(sinceRaw)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "Query parameter `since` must be a non-negative integer.", nil)
			return
		}
		since = &n
	}

	includeDeleted := since != nil
	if incRaw := q.Get("includeDeleted"); incRaw != "" {
		switch incRaw {
		case "1", "true":
			includeDeleted = true
		case "0", "false":
			includeDeleted = false
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "Query parameter `includeDeleted` must be 0 or 1.", nil)
			return
		}
	}

	nowMs := now.UnixMilli()
	st.mu.Lock()
	if st.pruneExpiredLocked(nowMs) {
		_ = st.saveIndexLocked()
	}
	gen := st.index.Generation
	nextCursor := st.index.NextRevision
	matched := make([]*itemEntry, 0, len(st.index.Items))
	for _, item := range st.index.Items {
		if domainFilter != "" && item.Domain != domainFilter {
			continue
		}
		if since != nil && item.Revision <= *since {
			continue
		}
		if item.Deleted {
			if !includeDeleted || isExpiredTombstone(item, nowMs) {
				continue
			}
		}
		cp := *item
		matched = append(matched, &cp)
	}
	st.mu.Unlock()

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Revision != matched[j].Revision {
			return matched[i].Revision < matched[j].Revision
		}
		return itemKey(matched[i].Domain, matched[i].ItemID) < itemKey(matched[j].Domain, matched[j].ItemID)
	})

	itemsOut := make([]map[string]any, 0, len(matched))
	for _, item := range matched {
		itemsOut = append(itemsOut, map[string]any{
			"domain":        item.Domain,
			"itemId":        item.ItemID,
			"schemaVersion": item.SchemaVersion,
			"etag":          item.ETag,
			"revision":      item.Revision,
			"sizeBytes":     item.SizeBytes,
			"updatedAt":     item.UpdatedAt,
			"deleted":       item.Deleted,
			"deviceId":      item.DeviceID,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"vaultGeneration": gen,
		"nextCursor":      nextCursor,
		"items":           itemsOut,
	})
}

func (s *Store) handleGet(w http.ResponseWriter, st *namespaceState, domain, itemID string, now time.Time) {
	nowMs := now.UnixMilli()
	st.mu.Lock()
	gen := st.index.Generation
	item := st.index.Items[itemKey(domain, itemID)]
	var cp itemEntry
	var raw []byte
	var readErr error
	found := false
	if item != nil && !isExpiredTombstone(item, nowMs) {
		cp = *item
		found = true
		// Read under the lock: a concurrent save, delete or reset removes the blob right after it
		// swaps the index, and a client takes the 404 for an item that does not exist.
		if !cp.Deleted && cp.BlobPath != "" {
			raw, readErr = os.ReadFile(filepath.Join(st.dir, cp.BlobPath))
		}
	}
	st.mu.Unlock()

	if !found {
		writeError(w, http.StatusNotFound, "not_found", "Sync item not found.", nil)
		return
	}

	h := w.Header()
	h.Set("ETag", `"`+cp.ETag+`"`)
	h.Set("X-Sync-Revision", strconv.Itoa(cp.Revision))
	h.Set("X-Sync-Schema-Version", strconv.Itoa(cp.SchemaVersion))
	h.Set("X-Sync-Vault-Generation", strconv.Itoa(gen))
	if cp.Deleted {
		h.Set("X-Sync-Deleted", "true")
	} else {
		h.Set("X-Sync-Deleted", "false")
	}
	h.Set("X-Sync-Updated-At", strconv.FormatInt(cp.UpdatedAt, 10))

	if cp.Deleted {
		writeJSON(w, http.StatusGone, map[string]any{
			"error":              "item_deleted",
			"domain":             cp.Domain,
			"itemId":             cp.ItemID,
			"deleted":            true,
			"etag":               cp.ETag,
			"revision":           cp.Revision,
			"schemaVersion":      cp.SchemaVersion,
			"updatedAt":          cp.UpdatedAt,
			"tombstoneExpiresAt": cp.TombstoneExpiresAt,
			"deviceId":           cp.DeviceID,
			"vaultGeneration":    gen,
		})
		return
	}

	if cp.BlobPath == "" || readErr != nil {
		writeError(w, http.StatusNotFound, "not_found", "Sync item not found.", nil)
		return
	}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Store) commitTimeLocked(st *namespaceState) int64 {
	nowMs := s.now().UnixMilli()
	if previous := st.index.UpdatedAt; previous != nil {
		nowMs = max(nowMs, *previous)
	}
	return nowMs
}

func (s *Store) handlePut(w http.ResponseWriter, r *http.Request, st *namespaceState, domain, itemID string, now time.Time) {
	schemaVersion, ok := parsePositiveIntHeader(r.Header.Get("X-Sync-Schema-Version"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "Header X-Sync-Schema-Version must be a positive integer.", nil)
		return
	}
	requestedGen, ok := parsePositiveIntHeader(r.Header.Get("X-Sync-Vault-Generation"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "Header X-Sync-Vault-Generation must be a positive integer.", nil)
		return
	}
	deviceID, validDevice := parseDeviceIDHeader(r.Header.Get("X-Sync-Device-Id"))
	if !validDevice {
		writeError(w, http.StatusBadRequest, "invalid_request", "Header X-Sync-Device-Id is invalid.", nil)
		return
	}
	ifMatch := parseETagCondition(r.Header.Get("If-Match"))
	ifNoneMatch := parseETagCondition(r.Header.Get("If-None-Match"))

	if r.ContentLength > MaxItemBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "item_too_large", fmt.Sprintf("Sync item exceeds the %d byte limit.", MaxItemBytes), nil)
		return
	}
	raw, withinLimit := readBounded(r.Body, MaxItemBytes)
	if !withinLimit {
		writeError(w, http.StatusRequestEntityTooLarge, "item_too_large", fmt.Sprintf("Sync item exceeds the %d byte limit.", MaxItemBytes), nil)
		return
	}

	nowMs := now.UnixMilli()
	sizeBytes := int64(len(raw))
	etag := generateETag(raw)
	relBlobPath := filepath.Join("blobs", strconv.Itoa(requestedGen), domain, itemID, etag)

	st.mu.Lock()
	defer st.mu.Unlock()

	if st.index.Generation != requestedGen {
		writeError(w, http.StatusConflict, "vault_generation_mismatch", "Sync vault generation does not match the current vault.", map[string]any{
			"vaultGeneration": st.index.Generation,
		})
		return
	}

	key := itemKey(domain, itemID)
	existing := st.index.Items[key]
	var effective *itemEntry
	if existing != nil && !isExpiredTombstone(existing, nowMs) {
		effective = existing
	}

	if errInfo := checkPutPreconditions(effective, ifMatch, ifNoneMatch); errInfo != nil {
		writeError(w, http.StatusPreconditionFailed, "etag_mismatch", "Sync item ETag precondition failed.", errInfo)
		return
	}

	activeCount, usedBytes := st.statsLocked(nowMs)
	addsActive := effective == nil || effective.Deleted
	if addsActive && activeCount >= s.maxItems {
		writeError(w, http.StatusRequestEntityTooLarge, "item_limit_exceeded", fmt.Sprintf("Sync vault reached the limit of %d active items.", s.maxItems), nil)
		return
	}

	prevBytes := int64(0)
	if effective != nil && !effective.Deleted {
		prevBytes = effective.SizeBytes
	}
	if s.quotaBytes > 0 && usedBytes-prevBytes+sizeBytes > s.quotaBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "storage_quota_exceeded", "The sync store has exceeded its storage quota.", map[string]any{
			"usedBytes":  usedBytes,
			"quotaBytes": s.quotaBytes,
		})
		return
	}

	fullBlobPath := filepath.Join(st.dir, relBlobPath)
	if err := writeFileAtomic(fullBlobPath, raw); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "Failed to write sync ciphertext.", nil)
		return
	}

	oldBlob := ""
	if existing != nil && existing.BlobPath != "" && existing.BlobPath != relBlobPath {
		oldBlob = filepath.Join(st.dir, existing.BlobPath)
	}

	nowMs = s.commitTimeLocked(st)
	st.index.NextRevision++
	rev := st.index.NextRevision
	updatedAt := nowMs
	st.index.UpdatedAt = &updatedAt
	st.index.Items[key] = &itemEntry{
		Domain:        domain,
		ItemID:        itemID,
		BlobPath:      relBlobPath,
		SchemaVersion: schemaVersion,
		ETag:          etag,
		Revision:      rev,
		SizeBytes:     sizeBytes,
		Deleted:       false,
		DeviceID:      deviceID,
		UpdatedAt:     nowMs,
	}
	if err := st.saveIndexLocked(); err != nil {
		_ = os.Remove(fullBlobPath)
		writeError(w, http.StatusInternalServerError, "internal", "Failed to persist sync index.", nil)
		return
	}
	if oldBlob != "" {
		_ = os.Remove(oldBlob)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":          domain,
		"itemId":          itemID,
		"etag":            etag,
		"revision":        rev,
		"sizeBytes":       sizeBytes,
		"updatedAt":       nowMs,
		"vaultGeneration": requestedGen,
	})
}

func (s *Store) handleDelete(w http.ResponseWriter, r *http.Request, st *namespaceState, domain, itemID string, now time.Time) {
	var requestedGen *int
	if rawGen := strings.TrimSpace(r.Header.Get("X-Sync-Vault-Generation")); rawGen != "" {
		g, ok := parsePositiveIntHeader(rawGen)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "Header X-Sync-Vault-Generation must be a positive integer.", nil)
			return
		}
		requestedGen = &g
	}
	ifMatch := parseETagCondition(r.Header.Get("If-Match"))
	deviceID, validDevice := parseDeviceIDHeader(r.Header.Get("X-Sync-Device-Id"))
	if !validDevice {
		writeError(w, http.StatusBadRequest, "invalid_request", "Header X-Sync-Device-Id is invalid.", nil)
		return
	}

	nowMs := now.UnixMilli()
	st.mu.Lock()
	defer st.mu.Unlock()

	if requestedGen != nil && st.index.Generation != *requestedGen {
		writeError(w, http.StatusConflict, "vault_generation_mismatch", "Sync vault generation does not match the current vault.", map[string]any{
			"vaultGeneration": st.index.Generation,
		})
		return
	}

	key := itemKey(domain, itemID)
	existing := st.index.Items[key]
	var effective *itemEntry
	if existing != nil && !isExpiredTombstone(existing, nowMs) {
		effective = existing
	}

	if ifMatch != nil {
		if ifMatch.wildcard {
			if effective == nil || effective.Deleted {
				writeError(w, http.StatusPreconditionFailed, "etag_mismatch", "Sync item ETag precondition failed.", etagInfo(effective))
				return
			}
		} else if effective == nil || !containsString(ifMatch.tags, effective.ETag) {
			writeError(w, http.StatusPreconditionFailed, "etag_mismatch", "Sync item ETag precondition failed.", etagInfo(effective))
			return
		}
	}

	if effective == nil {
		writeError(w, http.StatusNotFound, "not_found", "Sync item not found.", nil)
		return
	}

	if effective.Deleted {
		writeJSON(w, http.StatusOK, map[string]any{
			"domain":          domain,
			"itemId":          itemID,
			"deleted":         true,
			"revision":        effective.Revision,
			"updatedAt":       effective.UpdatedAt,
			"vaultGeneration": st.index.Generation,
		})
		return
	}

	oldBlob := ""
	if effective.BlobPath != "" {
		oldBlob = filepath.Join(st.dir, effective.BlobPath)
	}

	nowMs = s.commitTimeLocked(st)
	st.index.NextRevision++
	rev := st.index.NextRevision
	expiresAt := nowMs + TombstoneTTL.Milliseconds()
	updatedAt := nowMs
	st.index.UpdatedAt = &updatedAt
	effective.BlobPath = ""
	effective.ETag = generateTombstoneETag()
	effective.Revision = rev
	effective.SizeBytes = 0
	effective.Deleted = true
	effective.TombstoneExpiresAt = &expiresAt
	if deviceID != nil {
		effective.DeviceID = deviceID
	}
	effective.UpdatedAt = nowMs

	if err := st.saveIndexLocked(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "Failed to persist sync delete.", nil)
		return
	}
	if oldBlob != "" {
		_ = os.Remove(oldBlob)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"domain":          domain,
		"itemId":          itemID,
		"deleted":         true,
		"revision":        rev,
		"updatedAt":       nowMs,
		"vaultGeneration": st.index.Generation,
	})
}

func (s *Store) handleReset(w http.ResponseWriter, st *namespaceState, now time.Time) {
	nowMs := now.UnixMilli()
	st.mu.Lock()
	defer st.mu.Unlock()

	idxPath := filepath.Join(st.dir, "index.json")
	nextGen := 1
	var corruptErr error
	if st.index != nil {
		nextGen = st.index.Generation + 1
	} else if err := loadIndexLocked(st); err == nil {
		nextGen = st.index.Generation + 1
	} else if errors.Is(err, ErrCorruptIndex) {
		corruptErr = err
		// The old generation is unknown, and reusing it would leave other devices with a cursor past
		// every new item. Unix seconds are above any generation counted up from 1, and above the one
		// an earlier recovery picked.
		nextGen = max(int(now.Unix()), 2)
	} else {
		if s.logf != nil {
			s.logf("syncstore: %v", err)
		}
		writeError(w, http.StatusInternalServerError, "internal", "Failed to load sync store.", nil)
		return
	}

	aside := ""
	if corruptErr != nil {
		// Copy instead of rename, so index.json is never missing: a crash in between would otherwise
		// start an empty vault at generation 1.
		aside = corruptAsidePath(idxPath, nowMs)
		raw, err := os.ReadFile(idxPath)
		if err == nil {
			err = writeFileAtomic(aside, raw)
		}
		if err != nil {
			if s.logf != nil {
				s.logf("syncstore: failed to preserve corrupt index %s: %v", idxPath, err)
			}
			writeError(w, http.StatusInternalServerError, "internal", "Failed to reset sync vault.", nil)
			return
		}
	}

	updatedAt := nowMs
	nextIndex := &vaultIndex{
		Version:    1,
		Generation: nextGen,
		UpdatedAt:  &updatedAt,
		Items:      map[string]*itemEntry{},
	}
	if err := st.writeIndexLocked(nextIndex); err != nil {
		if aside != "" {
			_ = os.Remove(aside)
		}
		writeError(w, http.StatusInternalServerError, "internal", "Failed to reset sync vault.", nil)
		return
	}

	if corruptErr != nil && s.logf != nil {
		s.logf("syncstore: recovered corrupt index %s during reset (preserved at %s): %v", idxPath, aside, corruptErr)
	}
	_ = os.RemoveAll(filepath.Join(st.dir, "blobs"))
	st.index = nextIndex

	writeJSON(w, http.StatusOK, map[string]any{
		"vaultGeneration": st.index.Generation,
		"usedBytes":       0,
	})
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

func itemKey(domain, itemID string) string { return domain + "\x00" + itemID }

func isValidDomain(domain string) bool {
	_, ok := AllowedDomains[domain]
	return ok
}

// Item ids become blob path segments, so they must stay within common
// filesystem limits: NAME_MAX is 255 bytes on ext4/APFS.
const (
	maxItemIDRunes = 128
	maxItemIDBytes = 240
)

// isValidItemID accepts any non-empty valid UTF-8 id that is safe as a single
// path segment: no separators, no "." or ".." (or any ".." run), no control
// characters, within the rune and byte bounds above.
func isValidItemID(id string) bool {
	if id == "" || id == "." || id == ".." || strings.Contains(id, "..") {
		return false
	}
	if strings.ContainsAny(id, `/\`) || !utf8.ValidString(id) {
		return false
	}
	if len(id) > maxItemIDBytes || utf8.RuneCountInString(id) > maxItemIDRunes {
		return false
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func isExpiredTombstone(item *itemEntry, nowMs int64) bool {
	return item.Deleted && item.TombstoneExpiresAt != nil && *item.TombstoneExpiresAt <= nowMs
}

func parsePositiveIntHeader(raw string) (int, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	return n, err == nil && n > 0
}

func parseDeviceIDHeader(raw string) (*string, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, true
	}
	if len(v) > maxDeviceIDLen {
		return nil, false
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return nil, false
		}
	}
	return &v, true
}

type etagCondition struct {
	wildcard bool
	tags     []string
}

func parseETagCondition(header string) *etagCondition {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	var tags []string
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if p == "*" {
			return &etagCondition{wildcard: true}
		}
		p = strings.TrimPrefix(p, "W/")
		if len(p) >= 2 && strings.HasPrefix(p, `"`) && strings.HasSuffix(p, `"`) {
			p = p[1 : len(p)-1]
		}
		tags = append(tags, p)
	}
	if len(tags) == 0 {
		return nil
	}
	return &etagCondition{tags: tags}
}

func checkPutPreconditions(effective *itemEntry, ifMatch, ifNoneMatch *etagCondition) map[string]any {
	isActive := effective != nil && !effective.Deleted
	if ifNoneMatch != nil {
		if ifNoneMatch.wildcard {
			if isActive {
				return etagInfo(effective)
			}
		} else if effective != nil && containsString(ifNoneMatch.tags, effective.ETag) {
			return etagInfo(effective)
		}
	}
	if ifMatch != nil {
		if ifMatch.wildcard {
			if !isActive {
				return etagInfo(effective)
			}
		} else if effective == nil || !containsString(ifMatch.tags, effective.ETag) {
			return etagInfo(effective)
		}
	}
	return nil
}

func etagInfo(item *itemEntry) map[string]any {
	if item == nil {
		return map[string]any{"etag": nil, "revision": 0}
	}
	return map[string]any{"etag": item.ETag, "revision": item.Revision}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func readBounded(body io.ReadCloser, maxBytes int64) ([]byte, bool) {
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

func generateETag(raw []byte) string {
	sum := sha256.Sum256(raw)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return hex.EncodeToString(sum[:8]) + "-" + hex.EncodeToString(nonce)
}

func generateTombstoneETag() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "del-" + hex.EncodeToString(b)
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sync-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, message string, extra map[string]any) {
	payload := map[string]any{
		"error":   code,
		"message": message,
	}
	for k, v := range extra {
		payload[k] = v
	}
	writeJSON(w, status, payload)
}

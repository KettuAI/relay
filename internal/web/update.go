// Package web keeps and serves the Kettu web client built for relays, so a browser reaches a
// computer through this relay without any hosted page. The client comes from the latest Kettu
// release on GitHub, or from Kettu's download service when GitHub cannot be reached, and is used
// only when its SHA-256 matches the release's checksum file.
package web

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Asset names in a Kettu release.
const (
	Archive   = "kettu-web-relay.tar.gz"
	Checksums = "kettu-web-sha256sums.txt"
)

const (
	// DefaultRelease is the latest release of the Kettu code repository.
	DefaultRelease = "https://api.github.com/repos/KettuAI/Kettu/releases/latest"
	// downloadPrefix is where the release's assets must be.
	downloadPrefix = "https://github.com/KettuAI/Kettu/releases/download/"
	// DefaultMirror is Kettu's download service, laid out as the releases on GitHub.
	DefaultMirror = "https://download.kettu.sh"

	maxArchive   = 64 << 20
	maxFiles     = 5000
	maxChecksums = 1 << 20
	maxRelease   = 4 << 20
	maxRedirects = 5

	currentFile = "current"
)

// Variables so tests can make them small.
var (
	maxUnpacked int64 = 256 << 20
	// maxStream bounds everything gzip gives, tar headers and skipped bytes included.
	maxStream     int64 = maxUnpacked + 16<<20
	unpackTimeout       = 2 * time.Minute
)

// ErrNoClient means the latest release has no web client for relays.
var ErrNoClient = errors.New("the latest Kettu release has no web client for relays")

// UpdateResult describes the outcome of a web client update check.
type UpdateResult struct {
	// Updated reports whether the web client switched to a newer release.
	Updated bool `json:"updated"`
	// From is the release served before the check, or "" when none was present.
	From string `json:"from,omitempty"`
	// To is the release served after the check, or "" when none is present.
	To string `json:"to,omitempty"`
	// ViaRelay reports whether a running relay performed the update in place.
	ViaRelay bool `json:"-"`
}

// Updater downloads the web client into Dir and knows which copy to serve.
type Updater struct {
	// Dir holds the unpacked copies and the name of the current one.
	Dir string
	// Release is the GitHub API URL of the release to read; DefaultRelease when "".
	Release string
	// AllowedPrefix is where asset downloads may point; the Kettu releases when "".
	AllowedPrefix string
	// Mirror is the download service tried when GitHub fails; DefaultMirror when "".
	Mirror string
	// Hosts are the https hosts a request or its redirects may reach; GitHub's release hosts and
	// the download service's when nil.
	Hosts  []string
	Client *http.Client

	// Coordination timings for TriggerUpdate and watchTriggers; zero uses the defaults.
	pollInterval      time.Duration
	ackTimeout        time.Duration
	heartbeatInterval time.Duration
	staleTimeout      time.Duration
	resultTimeout     time.Duration
	orphanMaxAge      time.Duration

	gateOnce sync.Once
	gate     chan struct{}

	mu      sync.Mutex
	current string
	tag     string
}

// Load finds the copy a previous run kept, so the relay serves it before any download.
func (u *Updater) Load() {
	name, err := os.ReadFile(filepath.Join(u.Dir, currentFile))
	if err != nil {
		return
	}
	// The copy may sit one folder down, where its archive wrapped it.
	rel := filepath.FromSlash(strings.TrimSpace(string(name)))
	if !filepath.IsLocal(rel) || !strings.HasPrefix(rel, "client-") || strings.Count(filepath.ToSlash(rel), "/") > 1 {
		return
	}
	dir := filepath.Join(u.Dir, rel)
	if info, err := os.Lstat(filepath.Join(dir, "index.html")); err != nil || !info.Mode().IsRegular() {
		return
	}
	tag, _ := os.ReadFile(filepath.Join(dir, ".release"))
	u.set(dir, strings.TrimSpace(string(tag)))
}

func (u *Updater) set(dir, tag string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.current, u.tag = dir, tag
}

// Current is the directory of the copy being served and its release, or "" with none.
func (u *Updater) Current() (dir, tag string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.current, u.tag
}

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// acquire serializes updates so concurrent periodic ticks and manual triggers never race on the
// data directory or pruning.
func (u *Updater) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	u.gateOnce.Do(func() { u.gate = make(chan struct{}, 1) })
	select {
	case u.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (u *Updater) release() { <-u.gate }

// Update fetches the latest release's client unless it is the one served, and switches to it
// once checked and unpacked. It reports whether it switched; on any failure the copy served
// before stays. GitHub comes first, so a relay that reaches it never asks the download service.
func (u *Updater) Update(ctx context.Context) (bool, error) {
	res, err := u.UpdateDetail(ctx)
	return res.Updated, err
}

// UpdateDetail performs Update and returns the release tags before and after the check.
func (u *Updater) UpdateDetail(ctx context.Context) (UpdateResult, error) {
	return u.updateDetail(ctx, nil)
}

func (u *Updater) updateDetail(ctx context.Context, beforeCommit func() error) (UpdateResult, error) {
	if err := u.acquire(ctx); err != nil {
		_, tag := u.Current()
		return UpdateResult{From: tag, To: tag}, err
	}
	defer u.release()

	_, before := u.Current()
	updated, err := u.updateUnlocked(ctx, beforeCommit)
	_, after := u.Current()
	return UpdateResult{
		Updated: updated,
		From:    before,
		To:      after,
	}, err
}

func (u *Updater) updateUnlocked(ctx context.Context, beforeCommit func() error) (bool, error) {
	ok, err := u.updateFrom(ctx, u.fromGitHub, beforeCommit)
	if err == nil || errors.Is(err, ErrNoClient) || errors.Is(err, errOfflineLockLost) || ctx.Err() != nil {
		return ok, err
	}
	ok, mirrorErr := u.updateFrom(ctx, u.fromMirror, beforeCommit)
	if mirrorErr != nil {
		return false, fmt.Errorf("%w; and from the download service: %w", err, mirrorErr)
	}
	return ok, nil
}

// latest finds the latest release's tag and the addresses of its client and checksums.
type latest func(context.Context) (tag, archiveURL, sumsURL string, err error)

func (u *Updater) fromGitHub(ctx context.Context) (string, string, string, error) {
	var rel release
	if err := u.getJSON(ctx, or(u.Release, DefaultRelease), &rel); err != nil {
		return "", "", "", err
	}
	var archiveURL, sumsURL string
	for _, a := range rel.Assets {
		switch a.Name {
		case Archive:
			archiveURL = a.URL
		case Checksums:
			sumsURL = a.URL
		}
	}
	if archiveURL == "" || sumsURL == "" {
		return "", "", "", ErrNoClient
	}
	prefix := or(u.AllowedPrefix, downloadPrefix)
	if !strings.HasPrefix(archiveURL, prefix) || !strings.HasPrefix(sumsURL, prefix) {
		return "", "", "", errors.New("the release's assets are not where Kettu releases are")
	}
	return rel.Tag, archiveURL, sumsURL, nil
}

var mirrorTag = regexp.MustCompile(`/tag/(v[0-9A-Za-z.+-]{1,64})$`)

// fromMirror reads the latest tag from where the download service's /latest redirects, and takes
// that release's files from the service, as laid out on GitHub.
func (u *Updater) fromMirror(ctx context.Context) (string, string, string, error) {
	base := strings.TrimRight(or(u.Mirror, DefaultMirror), "/")
	location, err := u.redirectTarget(ctx, base+"/latest")
	if err != nil {
		return "", "", "", err
	}
	m := mirrorTag.FindStringSubmatch(location)
	if m == nil {
		return "", "", "", fmt.Errorf("the download service named no release: %q", location)
	}
	files := base + "/download/" + m[1] + "/"
	return m[1], files + Archive, files + Checksums, nil
}

func (u *Updater) updateFrom(ctx context.Context, find latest, beforeCommit func() error) (bool, error) {
	tag, archiveURL, sumsURL, err := find(ctx)
	if err != nil {
		return false, err
	}
	if _, current := u.Current(); current != "" && current == tag {
		return false, nil
	}
	sums, err := u.get(ctx, sumsURL, maxChecksums)
	if err != nil {
		return false, err
	}
	want, err := checksum(sums, Archive)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(u.Dir, 0o700); err != nil {
		return false, err
	}
	archive, err := u.download(ctx, archiveURL, want)
	if err != nil {
		return false, err
	}
	defer os.Remove(archive)

	dir, err := os.MkdirTemp(u.Dir, "client-")
	if err != nil {
		return false, err
	}
	if err := Unpack(archive, dir); err != nil {
		os.RemoveAll(dir)
		return false, err
	}
	root, err := clientRoot(dir)
	if err != nil {
		os.RemoveAll(dir)
		return false, err
	}
	if err := os.WriteFile(filepath.Join(root, ".release"), []byte(tag+"\n"), 0o600); err != nil {
		os.RemoveAll(dir)
		return false, err
	}
	if beforeCommit != nil {
		if err := beforeCommit(); err != nil {
			os.RemoveAll(dir)
			return false, err
		}
	}
	stored, _ := filepath.Rel(u.Dir, root)
	if err := writeAtomic(filepath.Join(u.Dir, currentFile), []byte(filepath.ToSlash(stored)+"\n")); err != nil {
		os.RemoveAll(dir)
		return false, err
	}
	before, _ := u.Current()
	u.set(root, tag)
	u.prune(dir, before)
	return true, nil
}

// prune removes copies other than the one just unpacked and the one served until now, which a
// request may still be reading.
func (u *Updater) prune(keep, before string) {
	entries, err := os.ReadDir(u.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		p := filepath.Join(u.Dir, e.Name())
		if strings.HasPrefix(e.Name(), ".download-") {
			// A download a stopped run left behind.
			os.Remove(p)
			continue
		}
		within := func(dir string) bool { return dir == p || strings.HasPrefix(dir, p+string(filepath.Separator)) }
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "client-") || within(keep) || (before != "" && within(before)) {
			continue
		}
		os.RemoveAll(p)
	}
}

// Run updates at once and then every interval until ctx is done, logging what changed. While it
// runs it also watches for manual update requests from `kettu-relay web update` so updates happen
// in place without restarting the relay.
func (u *Updater) Run(ctx context.Context, interval time.Duration, logf func(string, ...any)) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		u.watchTriggers(ctx, logf)
	}()
	defer wg.Wait()

	for {
		res, err := u.UpdateDetail(ctx)
		u.logResult(logf, res, err, false)
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (u *Updater) logResult(logf func(string, ...any), res UpdateResult, err error, manual bool) {
	if logf == nil {
		return
	}
	switch {
	case err != nil && res.To != "":
		logf("web client: update failed (%v); still serving %s", err, res.To)
	case errors.Is(err, ErrNoClient):
		logf("web client: not served, since the latest Kettu release has none for relays yet")
	case err != nil:
		logf("web client: not served, since the download failed: %v", err)
	case res.Updated && res.From != "":
		logf("web client: updated from %s to %s", res.From, res.To)
	case res.Updated:
		logf("web client: serving %s", res.To)
	case manual && res.To != "":
		logf("web client: already up to date (%s)", res.To)
	}
}

var sumLine = regexp.MustCompile(`^([0-9a-fA-F]{64}) [ *](.+)$`)

func checksum(sums []byte, name string) ([]byte, error) {
	for _, line := range strings.Split(string(sums), "\n") {
		m := sumLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m != nil && path.Base(m[2]) == name {
			return hex.DecodeString(m[1])
		}
	}
	return nil, fmt.Errorf("%s does not list %s", Checksums, name)
}

// 允许的 HTTPS 发布与镜像下载域名白名单（含 GitHub、官方下载服务及 CNB 区域加速跳转域名）
var defaultHosts = []string{
	"api.github.com",
	"github.com",
	"objects.githubusercontent.com",
	"release-assets.githubusercontent.com",
	"download.kettu.sh",
	"cnb.cool",
	"asset.cnb.cool",
}

func (u *Updater) allowed(target *url.URL) bool {
	hosts := u.Hosts
	if hosts == nil {
		if target.Scheme != "https" {
			return false
		}
		hosts = defaultHosts
	}
	for _, h := range hosts {
		if strings.EqualFold(target.Host, h) {
			return true
		}
	}
	return false
}

func (u *Updater) client() *http.Client {
	base := u.Client
	if base == nil {
		base = &http.Client{Timeout: 5 * time.Minute}
	}
	c := *base
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("too many redirects")
		}
		if !u.allowed(req.URL) {
			return fmt.Errorf("a redirect to %s, which is not where Kettu releases are", req.URL.Host)
		}
		return nil
	}
	return &c
}

func (u *Updater) request(ctx context.Context, target string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if !u.allowed(req.URL) {
		return nil, fmt.Errorf("%s is not where Kettu releases are", req.URL.Host)
	}
	req.Header.Set("User-Agent", "kettu-relay")
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	return resp, nil
}

// redirectTarget is where target redirects to, without following it.
func (u *Updater) redirectTarget(ctx context.Context, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	if !u.allowed(req.URL) {
		return "", fmt.Errorf("%s is not where Kettu releases are", req.URL.Host)
	}
	req.Header.Set("User-Agent", "kettu-relay")
	c := u.client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return "", fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	location, err := resp.Location()
	if err != nil {
		return "", err
	}
	return location.String(), nil
}

func (u *Updater) get(ctx context.Context, target string, limit int64) ([]byte, error) {
	resp, err := u.request(ctx, target)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("the answer is too large")
	}
	return b, nil
}

func (u *Updater) getJSON(ctx context.Context, target string, v any) error {
	b, err := u.get(ctx, target, maxRelease)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// download writes the archive to a temporary file and keeps it only when its SHA-256 is want.
func (u *Updater) download(ctx context.Context, target string, want []byte) (string, error) {
	resp, err := u.request(ctx, target)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp(u.Dir, ".download-*")
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, maxArchive+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
	case n > maxArchive:
		err = errors.New("the web client archive is too large")
	case !equal(hash.Sum(nil), want):
		err = errors.New("the web client archive does not match its checksum")
	}
	if err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func equal(a, b []byte) bool { return hex.EncodeToString(a) == hex.EncodeToString(b) }

// Unpack writes a gzipped tar of plain files and folders into dir. It refuses the whole archive
// for any entry that would land outside dir, a link or another special file, or one too large.
func Unpack(archive, dir string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	stream := &bounded{r: gz, left: maxStream, until: time.Now().Add(unpackTimeout)}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	tr := tar.NewReader(stream)
	var total int64
	for files := 0; ; files++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if files >= maxFiles {
			return errors.New("the web client archive has too many files")
		}
		name, err := entryName(h.Name)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			total += h.Size
			if h.Size < 0 || total > maxUnpacked {
				return errors.New("the web client archive is too large unpacked")
			}
			if parent := path.Dir(name); parent != "." {
				if err := root.MkdirAll(parent, 0o700); err != nil {
					return err
				}
			}
			out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("the web client archive has %q, which is not a plain file or folder", h.Name)
		}
	}
}

// bounded stops a reader past a byte count or a time, whatever the tar reader asks it for.
type bounded struct {
	r     io.Reader
	left  int64
	until time.Time
}

func (b *bounded) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errors.New("the web client archive is too large unpacked")
	}
	if time.Now().After(b.until) {
		return 0, errors.New("the web client archive takes too long to unpack")
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// entryName is an archive entry's path inside the folder, "" for the folder itself.
func entryName(name string) (string, error) {
	if strings.Contains(name, "\\") || strings.ContainsRune(name, 0) || path.IsAbs(name) {
		return "", fmt.Errorf("the web client archive has the path %q", name)
	}
	clean := path.Clean(strings.TrimPrefix(name, "./"))
	if clean == "." {
		return "", nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || !fs.ValidPath(clean) {
		return "", fmt.Errorf("the web client archive has the path %q", name)
	}
	return clean, nil
}

// clientRoot is the folder with index.html: dir itself, or the one folder the archive wrapped
// its files in.
func clientRoot(dir string) (string, error) {
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err == nil {
		return dir, nil
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 1 && entries[0].IsDir() {
		inner := filepath.Join(dir, entries[0].Name())
		if _, err := os.Stat(filepath.Join(inner, "index.html")); err == nil {
			return inner, nil
		}
	}
	return "", errors.New("the web client archive has no index.html")
}

func writeAtomic(name string, data []byte) error {
	if err := writeAtomicFileSync(name, ".current-*", data, true); err != nil {
		return err
	}
	syncDir(filepath.Dir(name))
	return nil
}

func writeAtomicFile(name, pattern string, data []byte) error {
	return writeAtomicFileSync(name, pattern, data, false)
}

func writeAtomicFileSync(name, pattern string, data []byte, fsync bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(name), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if fsync {
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), name)
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func or(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

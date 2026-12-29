package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// keyAdmission takes hosts whose credential is key and every device; a grant names its key.
type keyAdmission struct {
	mu  sync.Mutex
	key string
}

type keyGrant string

func (keyGrant) Deadline() time.Time { return time.Time{} }

func (a *keyAdmission) Host(_ context.Context, _ string, credential string) (Grant, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if credential != a.key {
		return nil, ErrUnauthorized
	}
	return keyGrant(credential), nil
}

func (a *keyAdmission) Renew(ctx context.Context, id string, _ Grant, credential string) (Grant, error) {
	return a.Host(ctx, id, credential)
}

func (a *keyAdmission) Device(context.Context, string, DeviceMessage, Grant) error { return nil }

type harness struct {
	t      *testing.T
	relay  *Relay
	server *httptest.Server
	origin string
	key    ed25519.PrivateKey
	id     string
}

func newHarness(t *testing.T, opts Options) *harness {
	t.Helper()
	h := &harness{t: t}
	if opts.Admission == nil {
		opts.Admission = &keyAdmission{key: "secret"}
	}
	opts.Origin = func(r *http.Request) string { return "http://" + r.Host }
	if opts.Address == nil {
		opts.Address = func(r *http.Request) string {
			if a := r.Header.Get("X-Test-Address"); a != "" {
				return a
			}
			return "test"
		}
	}
	opts.Features = func() []string { return []string{FeatureAccessKey, FeatureDrain} }
	opts.Version = "test"
	r, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	h.relay = r
	h.server = httptest.NewServer(r)
	t.Cleanup(h.server.Close)
	h.origin = h.server.URL
	_, h.key, _ = ed25519.GenerateKey(nil)
	h.id = HostID(h.key.Public().(ed25519.PublicKey))
	return h
}

func (h *harness) dial(path string) *websocket.Conn {
	h.t.Helper()
	c, status, err := h.dialFrom("test", path)
	if err != nil {
		h.t.Fatalf("dial %s: %d %v", path, status, err)
	}
	return c
}

// dialFrom opens a socket as if from address, returning the HTTP status of a refused upgrade.
func (h *harness) dialFrom(address, path string) (*websocket.Conn, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, strings.Replace(h.origin, "http", "ws", 1)+path, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Test-Address": {address}},
	})
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		return nil, status, err
	}
	c.SetReadLimit(1 << 20)
	h.t.Cleanup(func() { c.CloseNow() })
	return c, 0, nil
}

func read(t *testing.T, c *websocket.Conn) (websocket.MessageType, []byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Read(ctx)
}

func readText(t *testing.T, c *websocket.Conn) map[string]string {
	t.Helper()
	typ, data, err := read(t, c)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("binary where text was due")
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("not a message: %s", data)
	}
	return m
}

func send(t *testing.T, c *websocket.Conn, typ websocket.MessageType, data []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Write(ctx, typ, data); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func sendJSON(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	send(t, c, websocket.MessageText, b)
}

// expectClose reads until the socket closes and checks its code.
func expectClose(t *testing.T, c *websocket.Conn, code int) {
	t.Helper()
	for {
		_, _, err := read(t, c)
		if err == nil {
			continue
		}
		if got := int(websocket.CloseStatus(err)); got != code {
			t.Fatalf("closed with %d (%v), want %d", got, err, code)
		}
		return
	}
}

func (h *harness) signIn(credential string) *websocket.Conn {
	h.t.Helper()
	c := h.dial("/v1/hosts/" + h.id)
	challenge := readText(h.t, c)
	if challenge["type"] != "challenge" || !IsToken(challenge["nonce"]) {
		h.t.Fatalf("no challenge: %v", challenge)
	}
	signature := ed25519.Sign(h.key, SignInText(h.origin, h.id, challenge["nonce"]))
	sendJSON(h.t, c, map[string]string{
		"type":      "sign-in",
		"publicKey": Encode(h.key.Public().(ed25519.PublicKey)),
		"signature": Encode(signature),
		"token":     credential,
	})
	return c
}

func (h *harness) ready() *websocket.Conn {
	h.t.Helper()
	c := h.signIn("secret")
	if m := readText(h.t, c); m["type"] != "ready" {
		h.t.Fatalf("not ready: %v", m)
	}
	return c
}

// join connects a device with connect, has the host accept it and returns both data sockets.
func (h *harness) join(host *websocket.Conn, connect any) (device, accept *websocket.Conn) {
	h.t.Helper()
	device = h.dial("/v1/hosts/" + h.id + "/connect")
	sendJSON(h.t, device, connect)
	incoming := readText(h.t, host)
	if incoming["type"] != "incoming" || !IsToken(incoming["token"]) {
		h.t.Fatalf("no incoming: %v", incoming)
	}
	accept = h.dial("/v1/hosts/" + h.id + "/accept/" + incoming["token"])
	if m := readText(h.t, device); m["type"] != "joined" {
		h.t.Fatalf("not joined: %v", m)
	}
	return device, accept
}

func TestInfo(t *testing.T) {
	h := newHarness(t, Options{})
	resp, err := http.Get(h.origin + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info["relay"] != "kettu" || info["protocol"] != float64(1) || info["version"] != "test" {
		t.Fatalf("info %v", info)
	}
	if regions, ok := info["regions"].([]any); !ok || len(regions) != 0 {
		t.Fatalf("regions %v, want an empty array", info["regions"])
	}
	features, _ := json.Marshal(info["features"])
	if string(features) != `["access-key","drain"]` {
		t.Fatalf("features %s", features)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("GET /v1 is not readable from other origins")
	}
	for path, status := range map[string]int{"/v1/ping": 204, "/v1/hosts": 404, "/v1/hosts/" + h.id: 426} {
		resp, err := http.Get(h.origin + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, status)
		}
	}
}

func TestHostAndDeviceExchangeBinary(t *testing.T) {
	h := newHarness(t, Options{})
	host := h.ready()
	device, accept := h.join(host, map[string]any{"type": "connect", "features": []string{"drain"}})

	big := bytes.Repeat([]byte{0xa5}, MaxMessage)
	for i, message := range [][]byte{{0, 1, 2}, big, []byte("not text, bytes")} {
		send(t, device, websocket.MessageBinary, message)
		typ, got, err := read(t, accept)
		if err != nil || typ != websocket.MessageBinary || !bytes.Equal(got, message) {
			t.Fatalf("device to host %d: %v %v", i, typ, err)
		}
		reply := append([]byte("re:"), message[:3]...)
		send(t, accept, websocket.MessageBinary, reply)
		typ, got, err = read(t, device)
		if err != nil || typ != websocket.MessageBinary || !bytes.Equal(got, reply) {
			t.Fatalf("host to device %d: %v %v", i, typ, err)
		}
	}
	for _, c := range []*websocket.Conn{host, device, accept} {
		send(t, c, websocket.MessageText, []byte(Ping))
		if typ, got, err := read(t, c); err != nil || typ != websocket.MessageText || string(got) != Pong {
			t.Fatalf("ping got %q %v", got, err)
		}
	}
	// The device going closes the host's side of the pair, and the host stays signed in.
	device.Close(websocket.StatusNormalClosure, "")
	expectClose(t, accept, CloseNormal)
	h.join(host, map[string]any{"type": "connect"})
}

func TestDeviceTokens(t *testing.T) {
	h := newHarness(t, Options{})
	host := h.ready()
	for _, connect := range []any{
		map[string]any{"type": "connect"},
		map[string]any{"type": "connect", "token": ""},
		map[string]any{"type": "connect", "token": "anything", "features": []string{"drain", "unknown"}},
	} {
		h.join(host, connect)
	}
	for connect, code := range map[string]int{
		`{"type":"connect","token":7}`:          CloseForbidden,
		`{"type":"connect","features":"drain"}`: CloseForbidden,
		`{"type":"hello"}`:                      CloseMalformed,
		`ping-not`:                              CloseMalformed,
	} {
		device := h.dial("/v1/hosts/" + h.id + "/connect")
		send(t, device, websocket.MessageText, []byte(connect))
		expectClose(t, device, code)
	}
}

func TestRefusals(t *testing.T) {
	h := newHarness(t, Options{})

	device := h.dial("/v1/hosts/" + h.id + "/connect")
	sendJSON(t, device, map[string]any{"type": "connect"})
	expectClose(t, device, CloseOffline)

	wrong := h.signIn("not the key")
	expectClose(t, wrong, CloseUnauthorized)

	c := h.dial("/v1/hosts/" + h.id)
	readText(t, c)
	sendJSON(t, c, map[string]string{"type": "token", "token": "secret"})
	expectClose(t, c, CloseMalformed)

	// A signature for another id's key.
	otherKey, _, _ := ed25519.GenerateKey(nil)
	other := h.dial("/v1/hosts/" + HostID(otherKey))
	challenge := readText(t, other)
	sendJSON(t, other, map[string]string{
		"type":      "sign-in",
		"publicKey": Encode(h.key.Public().(ed25519.PublicKey)),
		"signature": Encode(ed25519.Sign(h.key, SignInText(h.origin, h.id, challenge["nonce"]))),
		"token":     "secret",
	})
	expectClose(t, other, CloseUnauthorized)

	accept := h.dial("/v1/hosts/" + h.id + "/accept/" + NewToken())
	expectClose(t, accept, CloseOffline)
	notToken := h.dial("/v1/hosts/" + h.id + "/accept/short")
	expectClose(t, notToken, CloseOffline)
}

func TestReplaced(t *testing.T) {
	h := newHarness(t, Options{})
	first := h.ready()
	device, accept := h.join(first, map[string]any{"type": "connect"})
	waiting := h.dial("/v1/hosts/" + h.id + "/connect")
	sendJSON(t, waiting, map[string]any{"type": "connect"})
	readText(t, first)

	second := h.ready()
	if m := readText(t, first); m["type"] != "replaced" {
		t.Fatalf("no replaced: %v", m)
	}
	expectClose(t, first, CloseReplaced)
	expectClose(t, waiting, CloseOffline)
	// A pair already joined is the host's data socket and stays.
	send(t, device, websocket.MessageBinary, []byte{9})
	if _, got, err := read(t, accept); err != nil || !bytes.Equal(got, []byte{9}) {
		t.Fatalf("the joined pair broke: %v", err)
	}
	h.join(second, map[string]any{"type": "connect"})
}

func TestJoinedSocketRules(t *testing.T) {
	h := newHarness(t, Options{})
	host := h.ready()

	device, accept := h.join(host, map[string]any{"type": "connect"})
	send(t, device, websocket.MessageText, []byte(`{"type":"connect"}`))
	expectClose(t, device, CloseMalformed)
	expectClose(t, accept, CloseMalformed)

	device, accept = h.join(host, map[string]any{"type": "connect"})
	send(t, accept, websocket.MessageBinary, bytes.Repeat([]byte{1}, MaxMessage+1))
	expectClose(t, accept, CloseTooBig)
	expectClose(t, device, CloseTooBig)
}

func TestLimits(t *testing.T) {
	if DefaultMaxDevicesPerHost != 32 || MaxDevices != 32 || DefaultMaxPendingDevices != 32 {
		t.Fatalf("unexpected defaults: devices=%d protocol=%d pending=%d", DefaultMaxDevicesPerHost, MaxDevices, DefaultMaxPendingDevices)
	}
	h := newHarness(t, Options{ConnectionsPerMinute: 1000, DevicesPerMinute: 1000, MaxConnectionsPerAddress: 1000})
	host := h.ready()
	for range DefaultMaxDevicesPerHost {
		h.join(host, map[string]any{"type": "connect"})
	}
	// Joined devices fill the host's slots; one more is refused once it asks.
	extra := h.dial("/v1/hosts/" + h.id + "/connect")
	sendJSON(t, extra, map[string]any{"type": "connect"})
	expectClose(t, extra, CloseTooMany)

	h2 := newHarness(t, Options{ConnectionsPerMinute: 2, DevicesPerMinute: 1000})
	h2.dial("/v1/hosts/" + h2.id + "/connect")
	h2.dial("/v1/hosts/" + h2.id + "/connect")
	third := h2.dial("/v1/hosts/" + h2.id + "/connect")
	expectClose(t, third, CloseTooMany)

	h3 := newHarness(t, Options{ConnectionsPerMinute: 1000, DevicesPerMinute: 1})
	h3.dial("/v1/hosts/" + h3.id + "/connect")
	again := h3.dial("/v1/hosts/" + h3.id + "/connect")
	expectClose(t, again, CloseTooMany)
}

func TestMaxDevicesPerHostOptions(t *testing.T) {
	// Custom lower cap is enforced and frees slots as pairs close.
	custom := newHarness(t, Options{
		ConnectionsPerMinute:     1000,
		DevicesPerMinute:         1000,
		MaxConnectionsPerAddress: 1000,
		MaxDevicesPerHost:        3,
	})
	host := custom.ready()
	first, firstAccept := custom.join(host, map[string]any{"type": "connect"})
	custom.join(host, map[string]any{"type": "connect"})
	custom.join(host, map[string]any{"type": "connect"})
	fourth := custom.dial("/v1/hosts/" + custom.id + "/connect")
	sendJSON(t, fourth, map[string]any{"type": "connect"})
	expectClose(t, fourth, CloseTooMany)

	first.Close(websocket.StatusNormalClosure, "")
	expectClose(t, firstAccept, CloseNormal)
	waitFor(t, "freed slot", func() bool { return custom.relay.Stats().Pairs == 2 })
	custom.join(host, map[string]any{"type": "connect"})

	// Custom higher cap allows more than the default 32 slots.
	higher := newHarness(t, Options{
		ConnectionsPerMinute:     1000,
		DevicesPerMinute:         1000,
		MaxConnectionsPerAddress: 1000,
		MaxDevicesPerHost:        36,
	})
	higherHost := higher.ready()
	for range 36 {
		higher.join(higherHost, map[string]any{"type": "connect"})
	}
	overHigher := higher.dial("/v1/hosts/" + higher.id + "/connect")
	sendJSON(t, overHigher, map[string]any{"type": "connect"})
	expectClose(t, overHigher, CloseTooMany)

	// Negative values fall back to the defaults of 32 joined slots and 32 pending devices.
	fallback := newHarness(t, Options{
		ConnectionsPerMinute:     1000,
		DevicesPerMinute:         1000,
		MaxConnectionsPerAddress: 1000,
		MaxDevicesPerHost:        -5,
		MaxPendingDevices:        -1,
	})
	if fallback.relay.opts.MaxDevicesPerHost != DefaultMaxDevicesPerHost || fallback.relay.opts.MaxPendingDevices != DefaultMaxPendingDevices {
		t.Fatalf("fallback opts: devices=%d pending=%d", fallback.relay.opts.MaxDevicesPerHost, fallback.relay.opts.MaxPendingDevices)
	}
	fallbackHost := fallback.ready()
	for range DefaultMaxDevicesPerHost {
		fallback.join(fallbackHost, map[string]any{"type": "connect"})
	}
	overFallback := fallback.dial("/v1/hosts/" + fallback.id + "/connect")
	sendJSON(t, overFallback, map[string]any{"type": "connect"})
	expectClose(t, overFallback, CloseTooMany)

	// Default pending queue holds 32 idle device sockets before evicting the oldest.
	pending := newHarness(t, Options{
		ConnectionsPerMinute:     1000,
		DevicesPerMinute:         1000,
		MaxConnectionsPerAddress: 1000,
	})
	firstPending := pending.dial("/v1/hosts/" + pending.id + "/connect")
	expectPong(t, firstPending)
	for range DefaultMaxPendingDevices - 1 {
		pending.dial("/v1/hosts/" + pending.id + "/connect")
	}
	waitFor(t, "pending devices registered", func() bool { return pending.relay.Sockets() == DefaultMaxPendingDevices })
	expectPong(t, firstPending)
	pending.dial("/v1/hosts/" + pending.id + "/connect")
	expectClose(t, firstPending, CloseTooMany)
}

func TestRevokeAndDrain(t *testing.T) {
	admission := &keyAdmission{key: "secret"}
	h := newHarness(t, Options{Admission: admission})
	host := h.ready()
	plain, plainAccept := h.join(host, map[string]any{"type": "connect"})
	drained, _ := h.join(host, map[string]any{"type": "connect", "features": []string{"drain"}})

	h.relay.Drain()
	if m := readText(t, host); m["type"] != "drain" {
		t.Fatalf("host got %v, want drain", m)
	}
	if m := readText(t, drained); m["type"] != "drain" {
		t.Fatalf("device got %v, want drain", m)
	}
	send(t, plain, websocket.MessageBinary, []byte{1})
	if _, got, err := read(t, plainAccept); err != nil || !bytes.Equal(got, []byte{1}) {
		t.Fatal("a device that did not ask was told to drain")
	}

	admission.mu.Lock()
	admission.key = "new"
	admission.mu.Unlock()
	h.relay.Revoke(func(g Grant) bool { return g != keyGrant("new") })
	expectClose(t, host, CloseUnauthorized)
	expectClose(t, plain, CloseForbidden)
	expectClose(t, plainAccept, CloseNormal)

	if h.relay.Sockets() != 0 {
		time.Sleep(200 * time.Millisecond)
	}
	if n := h.relay.Sockets(); n != 0 {
		t.Fatalf("%d sockets left", n)
	}
}

func TestSignInTimeout(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the sign-in timeout")
	}
	h := newHarness(t, Options{})
	c := h.dial("/v1/hosts/" + h.id)
	readText(t, c)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), SignInTimeout+5*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	if code := websocket.CloseStatus(err); int(code) != CloseTimeout || time.Since(start) < SignInTimeout-time.Second {
		t.Fatalf("closed with %d after %v", code, time.Since(start))
	}
}

func TestShutdown(t *testing.T) {
	h := newHarness(t, Options{})
	host := h.ready()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { h.relay.Shutdown(ctx); close(done) }()
	if m := readText(t, host); m["type"] != "drain" {
		t.Fatalf("host got %v, want drain", m)
	}
	expectClose(t, host, CloseGoingAway)
	<-done
	if _, status, err := h.dialFrom("test", "/v1/hosts/"+h.id); err == nil || status != http.StatusServiceUnavailable {
		t.Fatalf("a socket after shutdown: %d %v", status, err)
	}
}

// live has the host's side of a pair answer, as a host that took the device does.
func live(t *testing.T, accept *websocket.Conn) {
	t.Helper()
	send(t, accept, websocket.MessageBinary, []byte{0})
}

func TestFloodOfOneHostLeavesRoomForARealDevice(t *testing.T) {
	h := newHarness(t, Options{ConnectionsPerMinute: 10000, DevicesPerMinute: 10000, MaxConnectionsPerAddress: 1000, JoinTimeout: 300 * time.Millisecond})
	host := h.ready()

	// Idle sockets from many addresses that never send their connect.
	for i := range 3 * DefaultMaxPendingDevices {
		h.dialFrom("idle-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "/v1/hosts/"+h.id+"/connect")
	}
	// Devices that join but that the host never takes, which cannot speak the channel.
	var silent []*websocket.Conn
	for range DefaultMaxDevicesPerHost {
		device, _ := h.join(host, map[string]any{"type": "connect"})
		silent = append(silent, device)
	}
	for _, device := range silent {
		expectClose(t, device, CloseTimeout)
	}

	device, accept := h.join(host, map[string]any{"type": "connect", "features": []string{"drain"}})
	live(t, accept)
	time.Sleep(500 * time.Millisecond)
	send(t, device, websocket.MessageBinary, []byte("hello"))
	if _, got, err := read(t, accept); err != nil || string(got) != "hello" {
		t.Fatalf("the real device did not get through: %v", err)
	}
}

func TestFloodOfTheRelayLeavesRoomForARealDevice(t *testing.T) {
	h := newHarness(t, Options{ConnectionsPerMinute: 10000, DevicesPerMinute: 10000, MaxConnections: 24, MaxConnectionsPerAddress: 8})
	host := h.ready()

	// One address holds no more than its share, refused before any upgrade.
	for range 8 {
		if _, _, err := h.dialFrom("attacker", "/v1/hosts/"+h.id+"/connect"); err != nil {
			t.Fatal(err)
		}
	}
	if _, status, err := h.dialFrom("attacker", "/v1/hosts/"+h.id+"/connect"); err == nil || status != http.StatusTooManyRequests {
		t.Fatalf("past the address's share: %d %v", status, err)
	}
	device, accept := h.join(host, map[string]any{"type": "connect"})
	live(t, accept)

	// Many addresses fill the relay; past its cap requests are refused before the upgrade.
	var held []*websocket.Conn
	for i := 0; ; i++ {
		c, status, err := h.dialFrom("many-"+string(rune('a'+i)), "/v1/hosts/"+h.id+"/connect")
		if err != nil {
			if status != http.StatusServiceUnavailable {
				t.Fatalf("past the relay's cap: %d %v", status, err)
			}
			break
		}
		held = append(held, c)
	}
	// The pair joined before keeps working.
	send(t, device, websocket.MessageBinary, []byte{1})
	if _, got, err := read(t, accept); err != nil || !bytes.Equal(got, []byte{1}) {
		t.Fatal("a joined pair broke under the flood")
	}
	// Once some go, a real device gets in.
	for _, c := range held[:4] {
		c.CloseNow()
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.relay.Connections() > 24-4 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	next, nextAccept := h.join(host, map[string]any{"type": "connect"})
	live(t, nextAccept)
	send(t, next, websocket.MessageBinary, []byte{2})
	if _, got, err := read(t, nextAccept); err != nil || !bytes.Equal(got, []byte{2}) {
		t.Fatal("a real device did not get in after the flood eased")
	}
}

func TestJoinTimeoutSparesALivePair(t *testing.T) {
	h := newHarness(t, Options{JoinTimeout: 200 * time.Millisecond})
	host := h.ready()
	silent, silentAccept := h.join(host, map[string]any{"type": "connect"})
	device, accept := h.join(host, map[string]any{"type": "connect"})
	live(t, accept)
	if _, got, err := read(t, device); err != nil || !bytes.Equal(got, []byte{0}) {
		t.Fatal("the host's answer did not pass")
	}
	expectClose(t, silent, CloseTimeout)
	expectClose(t, silentAccept, CloseTimeout)
	time.Sleep(300 * time.Millisecond)
	send(t, device, websocket.MessageBinary, []byte{5})
	if _, got, err := read(t, accept); err != nil || !bytes.Equal(got, []byte{5}) {
		t.Fatal("a live pair was closed")
	}
}

// gatedAdmission holds each host check until it is let through, to order it against a rotation.
type gatedAdmission struct {
	keyAdmission
	entered chan struct{}
	release chan struct{}
}

func (a *gatedAdmission) Host(ctx context.Context, id, credential string) (Grant, error) {
	grant, err := a.keyAdmission.Host(ctx, id, credential)
	a.entered <- struct{}{}
	<-a.release
	return grant, err
}

func TestRotationDuringASignIn(t *testing.T) {
	admission := &gatedAdmission{keyAdmission: keyAdmission{key: "old"}, entered: make(chan struct{}), release: make(chan struct{})}
	h := newHarness(t, Options{Admission: admission})
	stale := func(g Grant) bool { return g == keyGrant("old") }

	// The key changes after the check took the old key and before its grant is installed.
	c := h.signIn("old")
	<-admission.entered
	admission.mu.Lock()
	admission.key = "new"
	admission.mu.Unlock()
	h.relay.Revoke(stale)
	admission.release <- struct{}{}
	expectClose(t, c, CloseUnauthorized)

	// The key changes before the check starts: the old key is refused by the check itself.
	c = h.signIn("old")
	<-admission.entered
	admission.release <- struct{}{}
	expectClose(t, c, CloseUnauthorized)

	// A sign-in with the new key is not held to the earlier rotation.
	c = h.signIn("new")
	<-admission.entered
	admission.release <- struct{}{}
	if m := readText(t, c); m["type"] != "ready" {
		t.Fatalf("the new key: %v", m)
	}
}

// pipeListener serves in-memory net.Pipe connections so server writes block deterministically
// whenever the peer stops reading, independent of OS TCP socket buffer sizes.
type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.ch <- server:
		return client, nil
	case <-l.closed:
		client.Close()
		server.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		client.Close()
		server.Close()
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type pipeHarness struct {
	t         *testing.T
	relay     *Relay
	ln        *pipeListener
	transport *http.Transport
	id        string
}

func newPipeHarness(t *testing.T, wt time.Duration) *pipeHarness {
	t.Helper()
	r, err := New(Options{
		Admission:                &keyAdmission{key: "secret"},
		Origin:                   func(req *http.Request) string { return "http://" + req.Host },
		Address:                  func(*http.Request) string { return "test" },
		ConnectionsPerMinute:     1000,
		DevicesPerMinute:         1000,
		MaxConnectionsPerAddress: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.writeTimeout = wt
	ln := newPipeListener()
	srv := &http.Server{Handler: r}
	go srv.Serve(ln)
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return ln.dial(ctx) },
	}
	t.Cleanup(func() {
		transport.CloseIdleConnections()
		srv.Close()
		ln.Close()
	})
	pub, _, _ := ed25519.GenerateKey(nil)
	return &pipeHarness{
		t:         t,
		relay:     r,
		ln:        ln,
		transport: transport,
		id:        HostID(pub),
	}
}

func (p *pipeHarness) dial(path string) *websocket.Conn {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws://pipe"+path, &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: p.transport},
	})
	if err != nil {
		p.t.Fatalf("pipe dial %s: %v", path, err)
	}
	p.t.Cleanup(func() { c.CloseNow() })
	return c
}

func TestStatsQueueDrops(t *testing.T) {
	t.Run("full queue closes socket and increments once", func(t *testing.T) {
		h := newHarness(t, Options{})
		if got := h.relay.Stats().QueueDrops; got != 0 {
			t.Fatalf("initial QueueDrops = %d, want 0", got)
		}
		s := &socket{
			out:        make(chan frame, queueLength),
			dead:       make(chan struct{}),
			queueDrops: &h.relay.queueDrops,
		}
		for range queueLength {
			s.trySend(websocket.MessageText, []byte(Pong))
		}
		if got := h.relay.Stats().QueueDrops; got != 0 {
			t.Fatalf("QueueDrops while filling = %d, want 0", got)
		}
		select {
		case <-s.dead:
			t.Fatal("socket closed before queue overflowed")
		default:
		}

		// Overflowing s.out triggers the default branch and closes the socket.
		s.trySend(websocket.MessageText, []byte(Pong))
		select {
		case <-s.dead:
		default:
			t.Fatal("socket not closed on full queue")
		}
		if s.code != CloseGoingAway {
			t.Fatalf("close code = %d, want %d", s.code, CloseGoingAway)
		}
		if got := h.relay.Stats().QueueDrops; got != 1 {
			t.Fatalf("QueueDrops after overflow = %d, want 1", got)
		}

		// Subsequent sends on an already closed socket do not count as new drops.
		s.trySend(websocket.MessageText, []byte(Pong))
		if got := h.relay.Stats().QueueDrops; got != 1 {
			t.Fatalf("QueueDrops after closed send = %d, want 1", got)
		}
	})

	t.Run("stalled peer overflows send queue end to end", func(t *testing.T) {
		p := newPipeHarness(t, 0)
		c := p.dial("/v1/hosts/" + p.id)
		// Drain the initial challenge so the writer goroutine is active and idle.
		readText(t, c)

		// Stop reading on the client so the first pong blocks writeFrame on the pipe
		// and subsequent pings fill s.out until trySend drops and closes the socket.
		for range queueLength + 2 {
			if p.relay.Stats().QueueDrops >= 1 {
				break
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			err := c.Write(ctx, websocket.MessageText, []byte(Ping))
			cancel()
			if err != nil {
				break
			}
		}
		waitFor(t, "queue drop", func() bool { return p.relay.Stats().QueueDrops == 1 })
		if got := p.relay.Stats().WriteTimeouts; got != 0 {
			t.Fatalf("WriteTimeouts = %d, want 0", got)
		}

		// Closing the client unblocks the stalled pipe write cleanly without timing out.
		c.CloseNow()
		waitFor(t, "socket cleanup", func() bool { return p.relay.Sockets() == 0 })
		if st := p.relay.Stats(); st.QueueDrops != 1 || st.WriteTimeouts != 0 {
			t.Fatalf("final stats = %+v, want QueueDrops=1 WriteTimeouts=0", st)
		}
	})

	t.Run("concurrent drops and stats reads", func(t *testing.T) {
		h := newHarness(t, Options{})
		const n = 16
		sockets := make([]*socket, n)
		for i := range n {
			s := &socket{
				out:        make(chan frame, queueLength),
				dead:       make(chan struct{}),
				queueDrops: &h.relay.queueDrops,
			}
			for range queueLength {
				s.out <- frame{typ: websocket.MessageText, data: []byte(Pong)}
			}
			sockets[i] = s
		}

		stopStats := make(chan struct{})
		statsDone := make(chan struct{})
		go func() {
			defer close(statsDone)
			for {
				_ = h.relay.Stats()
				select {
				case <-stopStats:
					return
				default:
				}
			}
		}()

		var wg sync.WaitGroup
		wg.Add(n)
		for _, s := range sockets {
			go func(s *socket) {
				defer wg.Done()
				s.trySend(websocket.MessageText, []byte(Pong))
			}(s)
		}
		wg.Wait()
		close(stopStats)
		<-statsDone

		if st := h.relay.Stats(); st.QueueDrops != n || st.WriteTimeouts != 0 {
			t.Fatalf("stats = %+v, want QueueDrops=%d WriteTimeouts=0", st, n)
		}
	})
}

func TestStatsWriteTimeouts(t *testing.T) {
	t.Run("blocked write exceeds deadline", func(t *testing.T) {
		p := newPipeHarness(t, 40*time.Millisecond)
		if st := p.relay.Stats(); st.WriteTimeouts != 0 || st.QueueDrops != 0 {
			t.Fatalf("initial stats = %+v, want zero counters", st)
		}
		c := p.dial("/v1/hosts/" + p.id)
		readText(t, c)

		// Stop reading and trigger one outbound pong; the pipe blocks until writeTimeout expires.
		send(t, c, websocket.MessageText, []byte(Ping))
		waitFor(t, "write timeout", func() bool { return p.relay.Stats().WriteTimeouts == 1 })
		waitFor(t, "socket cleanup", func() bool { return p.relay.Sockets() == 0 })
		if st := p.relay.Stats(); st.WriteTimeouts != 1 || st.QueueDrops != 0 {
			t.Fatalf("stats = %+v, want WriteTimeouts=1 QueueDrops=0", st)
		}
	})

	t.Run("non-timeout write error does not increment", func(t *testing.T) {
		h := newHarness(t, Options{})
		ln := newPipeListener()
		accepted := make(chan *websocket.Conn, 1)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				c, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				accepted <- c
			}),
		}
		go srv.Serve(ln)
		transport := &http.Transport{
			DisableKeepAlives: true,
			DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return ln.dial(ctx) },
		}
		t.Cleanup(func() {
			transport.CloseIdleConnections()
			srv.Close()
			ln.Close()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		client, _, err := websocket.Dial(ctx, "ws://pipe/", &websocket.DialOptions{
			HTTPClient: &http.Client{Transport: transport},
		})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		serverConn := <-accepted
		t.Cleanup(func() { serverConn.CloseNow() })
		client.CloseNow()

		s := &socket{
			conn:          serverConn,
			dead:          make(chan struct{}),
			bytes:         &h.relay.bytes,
			writeTimeouts: &h.relay.writeTimeouts,
			queueDrops:    &h.relay.queueDrops,
			writeTimeout:  2 * time.Second,
		}
		if s.writeFrame(frame{typ: websocket.MessageText, data: []byte(Pong)}) {
			t.Fatal("writeFrame on closed pipe succeeded")
		}
		select {
		case <-s.dead:
		default:
			t.Fatal("socket not closed after write error")
		}
		if st := h.relay.Stats(); st.WriteTimeouts != 0 || st.QueueDrops != 0 {
			t.Fatalf("stats = %+v, want WriteTimeouts=0 QueueDrops=0", st)
		}
	})

	t.Run("concurrent write timeouts and stats reads", func(t *testing.T) {
		p := newPipeHarness(t, 40*time.Millisecond)
		const n = 8
		conns := make([]*websocket.Conn, n)
		for i := range n {
			c := p.dial("/v1/hosts/" + p.id)
			readText(t, c)
			conns[i] = c
		}

		stopStats := make(chan struct{})
		statsDone := make(chan struct{})
		go func() {
			defer close(statsDone)
			for {
				_ = p.relay.Stats()
				select {
				case <-stopStats:
					return
				default:
				}
			}
		}()

		errCh := make(chan error, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for _, c := range conns {
			go func(c *websocket.Conn) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := c.Write(ctx, websocket.MessageText, []byte(Ping)); err != nil {
					errCh <- err
				}
			}(c)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("ping write: %v", err)
		}

		waitFor(t, "concurrent write timeouts", func() bool { return p.relay.Stats().WriteTimeouts == n })
		waitFor(t, "concurrent sockets cleanup", func() bool { return p.relay.Sockets() == 0 })
		close(stopStats)
		<-statsDone

		if st := p.relay.Stats(); st.WriteTimeouts != n || st.QueueDrops != 0 {
			t.Fatalf("stats = %+v, want WriteTimeouts=%d QueueDrops=0", st, n)
		}
	})
}

func TestMaxDevicesPerHostCountsWaitingDevices(t *testing.T) {
	t.Run("waiting devices occupy slots at connect", func(t *testing.T) {
		const cap = 4
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        cap,
			MaxPendingDevices:        16,
		})
		host := h.ready()

		for range cap - 1 {
			_, accept := h.join(host, map[string]any{"type": "connect"})
			live(t, accept)
		}

		// One waiting device fills the remaining slot.
		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, waitingDev, map[string]any{"type": "connect"})
		incoming := readText(t, host)
		if incoming["type"] != "incoming" || !IsToken(incoming["token"]) {
			t.Fatalf("expected incoming for last slot, got %v", incoming)
		}

		// A further connect must be refused with 4429 while that slot is held by a waiting device.
		over := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, over, map[string]any{"type": "connect"})
		expectClose(t, over, CloseTooMany)

		// Accepting the waiting device succeeds and reaches the exact cap.
		accept := h.dial("/v1/hosts/" + h.id + "/accept/" + incoming["token"])
		if m := readText(t, waitingDev); m["type"] != "joined" {
			t.Fatalf("waiting device not joined: %v", m)
		}
		live(t, accept)
		if st := h.relay.Stats(); st.Pairs != cap || st.Devices != cap {
			t.Fatalf("stats = %+v, want Pairs=%d Devices=%d", st, cap, cap)
		}
	})

	t.Run("waiting device disconnect frees slot", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        2,
			MaxPendingDevices:        8,
		})
		host := h.ready()
		_, accept1 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept1)

		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, waitingDev, map[string]any{"type": "connect"})
		readText(t, host)

		over := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, over, map[string]any{"type": "connect"})
		expectClose(t, over, CloseTooMany)

		// Closing the waiting device frees its slot immediately.
		waitingDev.Close(websocket.StatusNormalClosure, "")
		waitFor(t, "waiting device removed", func() bool { return h.relay.Stats().Devices == 1 })

		_, accept2 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept2)
		if st := h.relay.Stats(); st.Pairs != 2 {
			t.Fatalf("Pairs = %d, want 2", st.Pairs)
		}
	})

	t.Run("host replacement frees old waiting devices and allows reconnect", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        2,
			MaxPendingDevices:        8,
		})
		firstHost := h.ready()
		dev1, accept1 := h.join(firstHost, map[string]any{"type": "connect"})
		live(t, accept1)

		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, waitingDev, map[string]any{"type": "connect"})
		readText(t, firstHost)

		// Replacing the host closes its waiting devices and releases their slots while keeping joined pairs.
		secondHost := h.ready()
		if m := readText(t, firstHost); m["type"] != "replaced" {
			t.Fatalf("expected replaced, got %v", m)
		}
		expectClose(t, firstHost, CloseReplaced)
		expectClose(t, waitingDev, CloseOffline)
		waitFor(t, "replaced waiting slot freed", func() bool { return h.relay.Stats().Devices == 1 })

		// Existing joined pair still works.
		send(t, dev1, websocket.MessageBinary, []byte{42})
		if _, got, err := read(t, accept1); err != nil || !bytes.Equal(got, []byte{42}) {
			t.Fatalf("joined pair failed after host replacement: %v", err)
		}

		// A new device can connect through the replacement host using the freed slot.
		_, accept2 := h.join(secondHost, map[string]any{"type": "connect"})
		live(t, accept2)
		if st := h.relay.Stats(); st.Pairs != 2 {
			t.Fatalf("Pairs = %d, want 2", st.Pairs)
		}
	})

	t.Run("concurrent connects respect cap", func(t *testing.T) {
		const cap = 4
		const racers = 8
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        cap,
			MaxPendingDevices:        16,
		})
		host := h.ready()
		for range cap - 1 {
			_, accept := h.join(host, map[string]any{"type": "connect"})
			live(t, accept)
		}

		conns := make([]*websocket.Conn, racers)
		for i := range racers {
			conns[i] = h.dial("/v1/hosts/" + h.id + "/connect")
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, c := range conns {
			wg.Add(1)
			go func(c *websocket.Conn) {
				defer wg.Done()
				<-start
				sendJSON(t, c, map[string]any{"type": "connect"})
			}(c)
		}
		close(start)
		wg.Wait()

		incoming := readText(t, host)
		if incoming["type"] != "incoming" || !IsToken(incoming["token"]) {
			t.Fatalf("expected one incoming, got %v", incoming)
		}
		accept := h.dial("/v1/hosts/" + h.id + "/accept/" + incoming["token"])
		live(t, accept)

		joinedCount := 0
		tooManyCount := 0
		for _, c := range conns {
			typ, data, err := read(t, c)
			if err == nil {
				if typ == websocket.MessageText && strings.Contains(string(data), `"joined"`) {
					joinedCount++
					continue
				}
				t.Fatalf("unexpected message: %s", data)
			}
			if got := int(websocket.CloseStatus(err)); got == CloseTooMany {
				tooManyCount++
			} else {
				t.Fatalf("unexpected close status %d (%v)", got, err)
			}
		}
		if joinedCount != 1 || tooManyCount != racers-1 {
			t.Fatalf("joined=%d tooMany=%d, want 1 and %d", joinedCount, tooManyCount, racers-1)
		}
		if st := h.relay.Stats(); st.Pairs != cap || st.Devices != cap {
			t.Fatalf("stats = %+v, want Pairs=%d Devices=%d", st, cap, cap)
		}
	})

	t.Run("waiting device accept timeout frees slot", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        2,
			MaxPendingDevices:        8,
		})
		h.relay.acceptTimeout = 80 * time.Millisecond
		host := h.ready()
		_, accept1 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept1)

		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, waitingDev, map[string]any{"type": "connect"})
		readText(t, host)

		over := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, over, map[string]any{"type": "connect"})
		expectClose(t, over, CloseTooMany)

		// Host never accepts; once acceptTimeout elapses, waitingDev closes with 4404 and frees its slot.
		expectClose(t, waitingDev, CloseOffline)
		waitFor(t, "timed-out waiting slot freed", func() bool { return h.relay.Stats().Devices == 1 })

		_, accept2 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept2)
		if st := h.relay.Stats(); st.Pairs != 2 {
			t.Fatalf("Pairs = %d, want 2", st.Pairs)
		}
	})

	t.Run("revoked waiting device frees slot and full cap allows host reconnect", func(t *testing.T) {
		admission := &keyAdmission{key: "secret"}
		h := newHarness(t, Options{
			Admission:                admission,
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        2,
			MaxPendingDevices:        8,
		})
		host := h.ready()
		_, accept1 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept1)

		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, waitingDev, map[string]any{"type": "connect"})
		readText(t, host)

		// Rotate key and revoke old grant: host and waiting device close, slots are released.
		admission.mu.Lock()
		admission.key = "next"
		admission.mu.Unlock()
		h.relay.Revoke(func(g Grant) bool { return g == keyGrant("secret") })
		expectClose(t, host, CloseUnauthorized)
		expectClose(t, waitingDev, CloseForbidden)
		waitFor(t, "revoked slots freed", func() bool { return h.relay.Stats().Devices == 0 })

		// New host connects and fills both slots; a subsequent legitimate host reconnect still succeeds.
		host2 := h.signIn("next")
		if m := readText(t, host2); m["type"] != "ready" {
			t.Fatalf("host2 not ready: %v", m)
		}
		_, a1 := h.join(host2, map[string]any{"type": "connect"})
		live(t, a1)
		_, a2 := h.join(host2, map[string]any{"type": "connect"})
		live(t, a2)

		host3 := h.signIn("next")
		if m := readText(t, host3); m["type"] != "ready" {
			t.Fatalf("host3 not ready at full device cap: %v", m)
		}
		expectClose(t, host2, CloseReplaced)
	})

	t.Run("accept refuses when joined already at cap", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        1,
			MaxPendingDevices:        8,
		})
		host := h.ready()
		_, accept1 := h.join(host, map[string]any{"type": "connect"})
		live(t, accept1)

		// Register a waiting device directly under the lock to exercise the defensive accept check.
		waitingDev := h.dial("/v1/hosts/" + h.id + "/connect")
		waitFor(t, "opened device registered", func() bool {
			h.relay.mu.Lock()
			defer h.relay.mu.Unlock()
			rm := h.relay.rooms[h.id]
			return rm != nil && len(rm.devices) == 2
		})
		token := NewToken()
		h.relay.mu.Lock()
		rm := h.relay.rooms[h.id]
		for d := range rm.devices {
			if d.state == opened {
				d.state = waiting
				d.token = token
				rm.waiting[token] = d
				break
			}
		}
		h.relay.mu.Unlock()

		accept2 := h.dial("/v1/hosts/" + h.id + "/accept/" + token)
		expectClose(t, accept2, CloseTooMany)
		expectClose(t, waitingDev, CloseTooMany)
		if st := h.relay.Stats(); st.Pairs != 1 || st.Devices != 1 {
			t.Fatalf("stats = %+v, want Pairs=1 Devices=1", st)
		}
	})
}

type gatedDeviceAdmission struct {
	keyAdmission
	entered chan struct{}
	release chan struct{}
}

func (a *gatedDeviceAdmission) Device(ctx context.Context, _ string, _ DeviceMessage, _ Grant) error {
	a.entered <- struct{}{}
	select {
	case <-a.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestPendingQueueDoesNotCountWaitingDevices(t *testing.T) {
	t.Run("waiting devices do not shrink MaxDevicesPerHost", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        8,
			MaxPendingDevices:        2,
		})
		host := h.ready()

		// Fill all 8 host slots with waiting devices even though MaxPendingDevices is 2.
		tokens := make([]string, 0, 8)
		devs := make([]*websocket.Conn, 0, 8)
		for i := range 8 {
			d := h.dial("/v1/hosts/" + h.id + "/connect")
			sendJSON(t, d, map[string]any{"type": "connect"})
			incoming := readText(t, host)
			if incoming["type"] != "incoming" || !IsToken(incoming["token"]) {
				t.Fatalf("device %d: expected incoming, got %v", i+1, incoming)
			}
			devs = append(devs, d)
			tokens = append(tokens, incoming["token"])
		}

		// A 9th device is still refused with 4429 at connect because all 8 host slots are occupied.
		over := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, over, map[string]any{"type": "connect"})
		expectClose(t, over, CloseTooMany)

		// Accepting all 8 waiting devices succeeds.
		for i, tok := range tokens {
			accept := h.dial("/v1/hosts/" + h.id + "/accept/" + tok)
			if m := readText(t, devs[i]); m["type"] != "joined" {
				t.Fatalf("device %d not joined: %v", i+1, m)
			}
			live(t, accept)
		}
		if st := h.relay.Stats(); st.Pairs != 8 || st.Devices != 8 {
			t.Fatalf("stats = %+v, want Pairs=8 Devices=8", st)
		}
	})

	t.Run("waiting devices do not interfere with opened queue eviction", func(t *testing.T) {
		h := newHarness(t, Options{
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        8,
			MaxPendingDevices:        2,
		})
		host := h.ready()

		// Put 2 devices into waiting state (slots 1 and 2 of 8).
		waitingTokens := make([]string, 0, 2)
		waitingDevs := make([]*websocket.Conn, 0, 2)
		for range 2 {
			d := h.dial("/v1/hosts/" + h.id + "/connect")
			sendJSON(t, d, map[string]any{"type": "connect"})
			incoming := readText(t, host)
			if incoming["type"] != "incoming" {
				t.Fatalf("expected incoming, got %v", incoming)
			}
			waitingDevs = append(waitingDevs, d)
			waitingTokens = append(waitingTokens, incoming["token"])
		}

		// Queue 2 idle opened sockets (filling MaxPendingDevices=2).
		idle1 := h.dial("/v1/hosts/" + h.id + "/connect")
		expectPong(t, idle1)
		idle2 := h.dial("/v1/hosts/" + h.id + "/connect")
		expectPong(t, idle2)

		// A 3rd pre-connect socket evicts idle1 (oldest opened), not either waiting device.
		third := h.dial("/v1/hosts/" + h.id + "/connect")
		expectClose(t, idle1, CloseTooMany)
		sendJSON(t, third, map[string]any{"type": "connect"})
		incoming := readText(t, host)
		if incoming["type"] != "incoming" {
			t.Fatalf("expected incoming for third device, got %v", incoming)
		}
		expectPong(t, idle2)

		// Earlier waiting devices are still intact and joinable.
		for i, tok := range waitingTokens {
			accept := h.dial("/v1/hosts/" + h.id + "/accept/" + tok)
			if m := readText(t, waitingDevs[i]); m["type"] != "joined" {
				t.Fatalf("waiting device %d not joined: %v", i, m)
			}
			live(t, accept)
		}
	})

	t.Run("verifying devices still count toward MaxPendingDevices", func(t *testing.T) {
		adm := &gatedDeviceAdmission{
			keyAdmission: keyAdmission{key: "secret"},
			entered:      make(chan struct{}, 4),
			release:      make(chan struct{}),
		}
		h := newHarness(t, Options{
			Admission:                adm,
			ConnectionsPerMinute:     10000,
			DevicesPerMinute:         10000,
			MaxConnectionsPerAddress: 1000,
			MaxDevicesPerHost:        8,
			MaxPendingDevices:        2,
		})
		host := h.ready()

		// Two devices enter verifying and hold both pending slots.
		for range 2 {
			d := h.dial("/v1/hosts/" + h.id + "/connect")
			sendJSON(t, d, map[string]any{"type": "connect"})
			<-adm.entered
		}

		// While both pending slots are verifying (no opened socket to evict), a 3rd socket is refused.
		refused := h.dial("/v1/hosts/" + h.id + "/connect")
		expectClose(t, refused, CloseTooMany)

		// Releasing one verifying device moves it to waiting, freeing a pending slot.
		adm.release <- struct{}{}
		if m := readText(t, host); m["type"] != "incoming" {
			t.Fatalf("expected incoming after first verify release, got %v", m)
		}

		// Now a 3rd device is admitted and can connect once verifying finishes.
		third := h.dial("/v1/hosts/" + h.id + "/connect")
		sendJSON(t, third, map[string]any{"type": "connect"})
		<-adm.entered
		close(adm.release)
		for range 2 {
			if m := readText(t, host); m["type"] != "incoming" {
				t.Fatalf("expected incoming after releasing remaining verifies, got %v", m)
			}
		}
	})
}

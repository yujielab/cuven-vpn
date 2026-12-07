package cuventransport

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/chacha20"
)

// The relay's speed test routes (SPEC11 §5). The app measures the segment
// from the phone through the tunnel to the relay against them; the relay
// serves them on its HTTPS ports (HTTP/3, and HTTP/2 on the TCP carrier
// port), so there is no listening socket of their own. Each relay key has its
// own path prefix, SpeedPathForKey, and a request is authorized with the same
// exporter-bound bearer as the key's carrier on that connection
// (HTTPS3Authorization, HTTPS2Authorization). A request with another path,
// method or authorization is left to the decoy, as before, so the routes add
// no fingerprint.
//
//	GET  <prefix>/speed/ping          204 and no body
//	GET  <prefix>/speed/down?bytes=N  200 and N bytes of a ChaCha20 keystream
//	POST <prefix>/speed/up            200 and the decimal count of body bytes received
//	GET  <prefix>/speed/witness?n=…   200 and the leak self-check's witness answer (leak_witness.go)
//
// Every authorized answer carries Server-Timing "cuven;dur=<ms>" (the
// relay's own time on the request until its answer's header: for an upload
// that includes reading the body), RelayHeader with speed=1, and
// Cache-Control no-store. After authorization the relay answers 400 to a
// malformed bytes parameter, 413 to more than SpeedMaxBytes, 503 with
// Retry-After when the key already has SpeedConcurrentPerKey requests
// running, and 429 with Retry-After when the key's hourly budget would be
// exceeded. Answers stop at relay shutdown, when the key is removed, and
// after speedRequestTimeout.
const (
	// SpeedMaxBytes bounds one download or upload.
	SpeedMaxBytes = 100_000_000
	// SpeedConcurrentPerKey bounds the speed test requests of one relay key
	// in progress at once: a transfer and a loaded-latency ping.
	SpeedConcurrentPerKey = 2
	// SpeedHourlyBudget bounds the bytes one relay key may download and
	// upload in any hour, so a leaked key costs at most this much traffic.
	SpeedHourlyBudget = 2_000_000_000
	// SpeedTimingMetric names the Server-Timing metric of every answer.
	SpeedTimingMetric = "cuven"
	// The routes below a key's prefix.
	SpeedPingRoute = "/speed/ping"
	SpeedDownRoute = "/speed/down"
	SpeedUpRoute   = "/speed/up"

	// speedPrefixLength is the length of SpeedPathForKey's result.
	speedPrefixLength = 1 + 24
	// speedChunk is the unit of the keystream and of body reads.
	speedChunk = 64 << 10
	// speedBudgetSlots counts the hourly budget in one-minute slots.
	speedBudgetSlots = 60
	// speedReceiveWindow is the largest QUIC receive window of a connection
	// that carries an authorized speed test upload, as large as the TCP
	// carrier's HTTP/2 window, so the relay's window does not cap the upload
	// it measures (allowWindowIncrease).
	speedReceiveWindow = relayCarrierWindow
)

// Tests change these.
var (
	// speedRequestTimeout bounds one request from its authorization.
	speedRequestTimeout = 60 * time.Second
	// speedHourlyBudget is SpeedHourlyBudget.
	speedHourlyBudget int64 = SpeedHourlyBudget
	// speedClock is the clock of the hourly budget.
	speedClock = time.Now
)

// speedEpoch numbers the budget's minutes on the monotonic clock.
var speedEpoch = time.Now()

// SpeedPathForKey returns the path prefix of the speed test routes for one
// relay key, such as "/0123…/speed/ping". Like StreamPathForKey it names
// neither Cuven nor the key, and lets a relay with several keys select the
// key before it checks the authorization header.
func SpeedPathForKey(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/speed-path"))
	return "/" + hex.EncodeToString(mac.Sum(nil)[:12])
}

// speedService serves the speed test routes of one HTTPS relay.
type speedService struct {
	ring *KeyRing
	// relayHeader is the RelayHeader value of every answer.
	relayHeader string
	// ctx ends at relay shutdown (close).
	ctx    context.Context
	cancel context.CancelFunc
}

func newSpeedService(ring *KeyRing, tcpCarrier bool) *speedService {
	ctx, cancel := context.WithCancel(context.Background())
	return &speedService{
		ring:        ring,
		relayHeader: RelayFeatures{TCP: tcpCarrier, Takeover: true, Speed: true}.Header(),
		ctx:         ctx,
		cancel:      cancel,
	}
}

// close ends every answer in progress, and those that start later at once.
// It is idempotent; a nil service does nothing.
func (s *speedService) close() {
	if s != nil {
		s.cancel()
	}
}

// serve answers an authorized speed test request and reports whether r was
// one. Any other request, including one with a wrong path, method or
// authorization, is left to the caller. A nil service serves nothing.
func (s *speedService) serve(w http.ResponseWriter, r *http.Request) bool {
	if s == nil || r.TLS == nil {
		return false
	}
	entry, route := s.route(r)
	if entry == nil || !speedAuthorized(entry, r) {
		return false
	}
	start := time.Now()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(entry.ctx, cancel)()
	defer context.AfterFunc(s.ctx, cancel)()
	controller := http.NewResponseController(w)
	deadline := start.Add(speedRequestTimeout)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	// Cancelling expires both deadlines, so a blocked read or write returns
	// at once. The handler waits for that before it returns.
	expired := make(chan struct{})
	stopExpiry := context.AfterFunc(ctx, func() {
		defer close(expired)
		now := time.Now()
		_ = controller.SetReadDeadline(now)
		_ = controller.SetWriteDeadline(now)
	})
	defer func() {
		if !stopExpiry() {
			<-expired
		}
	}()
	quota := &entry.speed
	if !quota.enter() {
		s.refuse(w, start, http.StatusServiceUnavailable, time.Second)
		return true
	}
	defer quota.leave()
	switch route {
	case SpeedPingRoute:
		s.header(w, start)
		w.WriteHeader(http.StatusNoContent)
	case SpeedDownRoute:
		s.down(ctx, w, r, quota, start)
	case SpeedUpRoute:
		if slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot); slot != nil {
			slot.speedUpload.Store(true)
		}
		s.up(ctx, w, r, quota, start)
	case SpeedWitnessRoute:
		s.witness(w, r, start)
	}
	return true
}

// route returns the key entry and route of a request shaped like a speed
// test request, or nil. The bytes parameter of a download is checked after
// authorization.
func (s *speedService) route(r *http.Request) (*keyEntry, string) {
	path := r.URL.EscapedPath()
	if len(path) <= speedPrefixLength {
		return nil, ""
	}
	prefix, route := path[:speedPrefixLength], path[speedPrefixLength:]
	noQuery := r.URL.RawQuery == "" && !r.URL.ForceQuery
	switch {
	case route == SpeedPingRoute && r.Method == http.MethodGet && noQuery:
	case route == SpeedDownRoute && r.Method == http.MethodGet:
	case route == SpeedUpRoute && r.Method == http.MethodPost && noQuery && !isCarrierShaped(r):
	case route == SpeedWitnessRoute && r.Method == http.MethodGet: // leak_witness.go; its query is checked after authorization
	default:
		return nil, ""
	}
	return s.ring.lookupSpeed(prefix), route
}

// speedAuthorized checks the bearer of the carrier of entry's key on r's
// connection: HTTP/3's on QUIC, HTTP/2's on TCP.
func speedAuthorized(entry *keyEntry, r *http.Request) bool {
	key, ok := entry.copyKey()
	if !ok {
		return false
	}
	defer clear(key)
	var authorization string
	var err error
	switch r.TLS.NegotiatedProtocol {
	case http3.NextProtoH3:
		authorization, err = HTTPS3Authorization(key, *r.TLS)
	case h2Protocol:
		authorization, err = HTTPS2Authorization(key, TLSSessionFromState(*r.TLS))
	default:
		return false
	}
	return err == nil && r.TLS.Version == tls.VersionTLS13 &&
		hmac.Equal([]byte(authorization), []byte(r.Header.Get("Authorization")))
}

// header sets the headers of every answer.
func (s *speedService) header(w http.ResponseWriter, start time.Time) {
	header := w.Header()
	header.Set(RelayHeader, s.relayHeader)
	header.Set("Cache-Control", "no-store")
	header.Set("Server-Timing", SpeedServerTiming(time.Since(start)))
}

// SpeedServerTiming formats the Server-Timing value of an answer that took
// the relay d: "cuven;dur=<milliseconds with three decimals>".
func SpeedServerTiming(d time.Duration) string {
	return SpeedTimingMetric + ";dur=" + strconv.FormatFloat(max(0, d.Seconds()*1000), 'f', 3, 64)
}

// refuse answers status without a body; retryAfter, rounded up to whole
// seconds, is sent when positive.
func (s *speedService) refuse(w http.ResponseWriter, start time.Time, status int, retryAfter time.Duration) {
	s.header(w, start)
	if retryAfter > 0 {
		seconds := (retryAfter + time.Second - 1) / time.Second
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
	}
	w.WriteHeader(status)
}

// down streams the requested number of keystream bytes.
func (s *speedService) down(ctx context.Context, w http.ResponseWriter, r *http.Request, quota *speedQuota, start time.Time) {
	n, ok := parseSpeedBytes(r.URL.RawQuery)
	switch {
	case !ok:
		s.refuse(w, start, http.StatusBadRequest, 0)
		return
	case n > SpeedMaxBytes:
		s.refuse(w, start, http.StatusRequestEntityTooLarge, 0)
		return
	}
	minute, wait, ok := quota.reserve(speedClock(), n)
	if !ok {
		s.refuse(w, start, http.StatusTooManyRequests, wait)
		return
	}
	var sent int64
	defer func() { quota.refund(minute, n-sent) }()
	stream, err := newSpeedKeystream()
	if err != nil {
		s.refuse(w, start, http.StatusServiceUnavailable, time.Second)
		return
	}
	s.header(w, start)
	header := w.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Length", strconv.FormatInt(n, 10))
	w.WriteHeader(http.StatusOK)
	buffer := make([]byte, min(n, speedChunk))
	for sent < n && ctx.Err() == nil {
		chunk := buffer[:min(int64(len(buffer)), n-sent)]
		clear(chunk)
		stream.XORKeyStream(chunk, chunk)
		written, err := w.Write(chunk)
		sent += int64(written)
		if err != nil {
			return
		}
	}
}

// up reads and discards the body, then answers with the number of bytes
// received.
func (s *speedService) up(ctx context.Context, w http.ResponseWriter, r *http.Request, quota *speedQuota, start time.Time) {
	if r.ContentLength > SpeedMaxBytes {
		s.refuse(w, start, http.StatusRequestEntityTooLarge, 0)
		return
	}
	reserved := r.ContentLength
	if reserved < 0 {
		reserved = SpeedMaxBytes
	}
	minute, wait, ok := quota.reserve(speedClock(), reserved)
	if !ok {
		s.refuse(w, start, http.StatusTooManyRequests, wait)
		return
	}
	var received int64
	defer func() { quota.refund(minute, reserved-min(received, reserved)) }()
	buffer := make([]byte, speedChunk)
	for {
		n, err := r.Body.Read(buffer)
		received += int64(n)
		if received > reserved {
			// More than announced, or more than SpeedMaxBytes.
			s.refuse(w, start, http.StatusRequestEntityTooLarge, 0)
			return
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || ctx.Err() != nil {
			return
		}
	}
	s.header(w, start)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, strconv.FormatInt(received, 10))
}

// parseSpeedBytes parses the query of a download: exactly "bytes=N" with N
// a plain decimal number of at most 18 digits.
func parseSpeedBytes(query string) (int64, bool) {
	const name = "bytes="
	if len(query) <= len(name) || query[:len(name)] != name {
		return 0, false
	}
	digits := query[len(name):]
	if len(digits) > 18 || (len(digits) > 1 && digits[0] == '0') {
		return 0, false
	}
	var n int64
	for i := range len(digits) {
		c := digits[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// newSpeedKeystream returns a ChaCha20 keystream under a fresh random key:
// incompressible, never zeros, and cheap.
func newSpeedKeystream() (*chacha20.Cipher, error) {
	var key [chacha20.KeySize]byte
	var nonce [chacha20.NonceSize]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	defer clear(key[:])
	return chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
}

// speedQuota is one relay key's speed test allowance: SpeedConcurrentPerKey
// requests at a time, and speedHourlyBudget bytes in any hour, counted in
// one-minute slots. The zero value is ready.
type speedQuota struct {
	mu     sync.Mutex
	active int
	slots  [speedBudgetSlots]speedSlot
}

// speedSlot holds the bytes charged in one minute of speedEpoch.
type speedSlot struct {
	minute int64
	bytes  int64
}

// enter starts a request, unless the key has SpeedConcurrentPerKey running.
// leave ends it.
func (q *speedQuota) enter() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.active >= SpeedConcurrentPerKey {
		return false
	}
	q.active++
	return true
}

func (q *speedQuota) leave() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.active--
}

// reserve charges n bytes to the budget at now. It returns the minute
// charged, or false and how long until n bytes fit.
func (q *speedQuota) reserve(now time.Time, n int64) (minute int64, wait time.Duration, ok bool) {
	minute = speedMinute(now)
	q.mu.Lock()
	defer q.mu.Unlock()
	var used int64
	var live []speedSlot
	for _, slot := range q.slots {
		if slot.bytes > 0 && slot.minute > minute-speedBudgetSlots {
			used += slot.bytes
			live = append(live, slot)
		}
	}
	if used+n <= speedHourlyBudget {
		slot := &q.slots[minute%speedBudgetSlots]
		if slot.minute != minute {
			*slot = speedSlot{minute: minute}
		}
		slot.bytes += n
		return minute, 0, true
	}
	// Wait until the oldest slots that free enough room leave the hour.
	wait = time.Hour
	excess := used + n - speedHourlyBudget
	slices.SortFunc(live, func(a, b speedSlot) int { return cmp.Compare(a.minute, b.minute) })
	var freed int64
	for _, slot := range live {
		if freed += slot.bytes; freed >= excess {
			wait = speedEpoch.Add(time.Duration(slot.minute+speedBudgetSlots) * time.Minute).Sub(now)
			break
		}
	}
	return 0, max(wait, time.Second), false
}

// refund returns n unused bytes of a reservation charged at minute.
func (q *speedQuota) refund(minute, n int64) {
	if n <= 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if slot := &q.slots[minute%speedBudgetSlots]; slot.minute == minute {
		slot.bytes = max(0, slot.bytes-n)
	}
}

// speedMinute numbers the minute of now since speedEpoch; it is never
// negative.
func speedMinute(now time.Time) int64 {
	return max(0, int64(now.Sub(speedEpoch)/time.Minute))
}

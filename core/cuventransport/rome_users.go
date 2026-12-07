package cuventransport

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// The Rome users file (ROME-v1 §10.4): one user per line,
//
//	<key ID, base64url of 16 bytes> <Ed25519 public key, base64url of 32 bytes> [sessions=N] [flows=N] [rate=B] [turbo=B] [disabled]
//
// sessions is the user's concurrent sessions (default 4), flows the flows per session (default 96), rate the user's
// downlink in bytes per second across its sessions (default 0, unlimited), turbo the user's turbo cap in bytes per
// second (default 0, no turbo). Blank lines and text after '#' are ignored; cuvenctl writes each user's name there,
// and the relay never reads or logs it. The file holds no private keys and no addresses.
const (
	romeUsersMaxBytes       = 8 << 20
	romeUsersMax            = 100_000
	romeDefaultUserSessions = 4
)

type romeUser struct {
	id       rome.KeyID
	public   ed25519.PublicKey
	sessions int
	flows    int
	rate     uint64
	turbo    uint64
	disabled bool
	// limiter is the user's downlink limit across its sessions; nil without one. Reloads keep a user's limiter
	// when the rate is unchanged.
	limiter *byteLimiter
	// keySince is when this public key took effect for the key ID in this process (a reload that added the user or
	// changed its key); tickets issued until then were the earlier key's and are refused. Zero for the users of the
	// first load: no ticket of this process is older.
	keySince time.Time
}

type romeUsers struct {
	byID map[rome.KeyID]*romeUser
	// digest is the SHA-256 of the file's contents in lowercase hex.
	digest string
}

func (u *romeUsers) lookup(id rome.KeyID) *romeUser {
	if u == nil {
		return nil
	}
	return u.byID[id]
}

// ErrRomeUsersUnreadable wraps the errors of reading the users file, as opposed to parsing it.
var ErrRomeUsersUnreadable = errors.New("cannot read the Rome users file")

// loadRomeUsers reads and parses a users file. It returns the SHA-256 of the file's contents in lowercase hex, or "-"
// when the file could not be read, also on error. Whoever can write the file can add users, so a file that group or
// others may write is refused.
func loadRomeUsers(path string) (*romeUsers, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "-", fmt.Errorf("%w: %w", ErrRomeUsersUnreadable, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "-", fmt.Errorf("%w: %w", ErrRomeUsersUnreadable, err)
	}
	if !info.Mode().IsRegular() {
		return nil, "-", fmt.Errorf("%w: not a regular file", ErrRomeUsersUnreadable)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, "-", fmt.Errorf("%w: mode %04o lets group or others write it; restrict it, for example with chmod 640",
			ErrRomeUsersUnreadable, info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, romeUsersMaxBytes+1))
	if err != nil {
		return nil, "-", fmt.Errorf("%w: %w", ErrRomeUsersUnreadable, err)
	}
	if len(data) > romeUsersMaxBytes {
		return nil, "-", fmt.Errorf("%w: larger than %d bytes", ErrRomeUsersUnreadable, romeUsersMaxBytes)
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	users, err := parseRomeUsers(data)
	if err != nil {
		return nil, digest, err
	}
	users.digest = digest
	return users, digest, nil
}

func parseRomeUsers(data []byte) (*romeUsers, error) {
	users := &romeUsers{byID: map[rome.KeyID]*romeUser{}}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 4096)
	for line := 1; scanner.Scan(); line++ {
		text, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(text)
		if len(fields) == 0 {
			continue
		}
		u, err := parseRomeUser(fields)
		if err != nil {
			return nil, fmt.Errorf("Rome users file, line %d: %w", line, err)
		}
		if _, dup := users.byID[u.id]; dup {
			return nil, fmt.Errorf("Rome users file, line %d: key ID repeated", line)
		}
		if len(users.byID) == romeUsersMax {
			return nil, fmt.Errorf("Rome users file holds more than %d users", romeUsersMax)
		}
		users.byID[u.id] = u
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("Rome users file: %w", err)
	}
	return users, nil
}

func parseRomeUser(fields []string) (*romeUser, error) {
	if len(fields) < 2 {
		return nil, errors.New("needs a key ID and a public key")
	}
	u := &romeUser{sessions: romeDefaultUserSessions, flows: rome.DefaultMaxFlows}
	id, err := base64.RawURLEncoding.Strict().DecodeString(fields[0])
	if err != nil || len(id) != rome.KeyIDSize {
		return nil, errors.New("key ID is not base64url of 16 bytes")
	}
	copy(u.id[:], id)
	public, err := base64.RawURLEncoding.Strict().DecodeString(fields[1])
	if err != nil || len(public) != rome.PublicKeySize {
		return nil, errors.New("public key is not base64url of 32 bytes")
	}
	u.public = public
	seen := map[string]bool{}
	for _, f := range fields[2:] {
		name, value, hasValue := strings.Cut(f, "=")
		if seen[name] {
			return nil, fmt.Errorf("option %q repeated", name)
		}
		seen[name] = true
		if name == "disabled" && !hasValue {
			u.disabled = true
			continue
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if !hasValue || err != nil {
			return nil, fmt.Errorf("option %q needs a number", name)
		}
		switch name {
		case "sessions":
			if n < 1 || n > 64 {
				return nil, errors.New("sessions must be 1–64")
			}
			u.sessions = int(n)
		case "flows":
			if n < 1 || n > 1024 {
				return nil, errors.New("flows must be 1–1024")
			}
			u.flows = int(n)
		case "rate":
			u.rate = n
		case "turbo":
			u.turbo = n
		default:
			return nil, fmt.Errorf("unknown option %q", name)
		}
	}
	return u, nil
}

// byteLimiter is a token bucket in bytes: rate per second, a burst of a quarter second (at least 64 KiB).
type byteLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newByteLimiter(rate uint64) *byteLimiter {
	if rate == 0 {
		return nil
	}
	burst := max(float64(rate)/4, 64<<10)
	return &byteLimiter{rate: float64(rate), burst: burst, tokens: burst, last: time.Now()}
}

// wait blocks until n bytes may pass or done closes; it reports false when done closed first.
func (l *byteLimiter) wait(n int, done <-chan struct{}) bool {
	if l == nil {
		return true
	}
	for {
		l.mu.Lock()
		now := time.Now()
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
		need := float64(n)
		if l.tokens >= need || l.tokens >= l.burst {
			l.tokens -= need
			l.mu.Unlock()
			return true
		}
		delay := time.Duration((need - l.tokens) / l.rate * float64(time.Second))
		l.mu.Unlock()
		timer := time.NewTimer(min(delay, 250*time.Millisecond))
		select {
		case <-done:
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}

// sameLimits reports whether u has o's per-user limits (sessions, flows, rate and turbo).
func (u *romeUser) sameLimits(o *romeUser) bool {
	return u.sessions == o.sessions && u.flows == o.flows && u.rate == o.rate && u.turbo == o.turbo
}

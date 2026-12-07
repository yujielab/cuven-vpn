package main

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// state is what the client keeps between runs with -state: TLS session tickets (for 0-RTT), the newest Rome ticket and
// the server's HTTP/3 SETTINGS (for an Extended CONNECT in 0-RTT data). It is the TLS session cache too. Without a
// path it lives in memory only.
type state struct {
	path string

	mu       sync.Mutex
	sessions map[string]*tls.ClientSessionState
	ticket   *rome.TicketCapsule
	expires  time.Time
	settings *http3.Settings
}

type stateFile struct {
	TLS      map[string]tlsSession `json:"tls,omitempty"`
	Ticket   []byte                `json:"ticket,omitempty"`
	Secret   []byte                `json:"secret,omitempty"`
	Expires  int64                 `json:"expires,omitempty"`
	Settings *http3.Settings       `json:"settings,omitempty"`
}

type tlsSession struct {
	Ticket []byte `json:"ticket"`
	State  []byte `json:"state"`
}

func loadState(path string) *state {
	s := &state{path: path, sessions: map[string]*tls.ClientSessionState{}}
	if path == "" {
		return s
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return s
	}
	var f stateFile
	if json.Unmarshal(data, &f) != nil {
		return s
	}
	for key, t := range f.TLS {
		st, err := tls.ParseSessionState(t.State)
		if err != nil {
			continue
		}
		if cs, err := tls.NewResumptionState(t.Ticket, st); err == nil {
			s.sessions[key] = cs
		}
	}
	if len(f.Ticket) > 0 && len(f.Secret) == rome.TicketSecretSize && time.Unix(f.Expires, 0).After(time.Now()) {
		t := &rome.TicketCapsule{Ticket: f.Ticket}
		copy(t.Secret[:], f.Secret)
		s.ticket, s.expires = t, time.Unix(f.Expires, 0)
	}
	s.settings = f.Settings
	return s
}

// save writes the state file; it is called with mu held.
func (s *state) save() {
	if s.path == "" {
		return
	}
	f := stateFile{TLS: map[string]tlsSession{}, Settings: s.settings}
	for key, cs := range s.sessions {
		ticket, st, err := cs.ResumptionState()
		if err != nil || st == nil {
			continue
		}
		b, err := st.Bytes()
		if err != nil {
			continue
		}
		f.TLS[key] = tlsSession{Ticket: ticket, State: b}
	}
	if s.ticket != nil {
		f.Ticket, f.Secret, f.Expires = s.ticket.Ticket, s.ticket.Secret[:], s.expires.Unix()
	}
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, s.path)
	}
}

// Get and Put make state a tls.ClientSessionCache.
func (s *state) Get(key string) (*tls.ClientSessionState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, ok := s.sessions[key]
	return cs, ok
}

func (s *state) Put(key string, cs *tls.ClientSessionState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cs == nil {
		delete(s.sessions, key)
	} else {
		s.sessions[key] = cs
	}
	s.save()
}

// takeTicket removes and returns the stored Rome ticket: a ticket is used once (ROME-v1 §8.1).
func (s *state) takeTicket() *rome.TicketCapsule {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.ticket
	if t != nil && time.Now().After(s.expires) {
		t = nil
	}
	s.ticket = nil
	s.save()
	return t
}

// putTicket stores a ticket from a ROME_TICKET capsule, or one that was never used.
func (s *state) putTicket(t *rome.TicketCapsule) {
	if t == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ticket = t
	s.expires = time.Now().Add(time.Duration(t.Lifetime) * time.Second)
	s.save()
}

func (s *state) remember(set *http3.Settings) {
	if set == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = settingsOf(set)
	s.save()
}

func (s *state) remembered() *http3.Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return settingsOf(s.settings)
}

var _ tls.ClientSessionCache = (*state)(nil)

// events writes one JSON object per line: the client's attaches, losses, resumes and turbo answers.
type events struct {
	mu    sync.Mutex
	f     *os.File
	start time.Time
}

func openEvents(path string) *events {
	e := &events{start: time.Now()}
	if path != "" {
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			e.f = f
		}
	}
	return e
}

func (e *events) log(event string, fields map[string]any) {
	if e == nil || e.f == nil {
		return
	}
	m := map[string]any{"event": event, "unix_ms": time.Now().UnixMilli()}
	for k, v := range fields {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = e.f.Write(append(b, '\n'))
}

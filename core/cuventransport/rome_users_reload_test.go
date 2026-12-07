package cuventransport

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// Review item 8: a ticket issued while the user had one public key stops working when a reload changes the key, so
// the holder of a stolen key cannot keep access by chaining tickets; a reload that keeps the key keeps the tickets.
func TestRomeTicketsEndWithKeyChange(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	c1 := f.dialQ(t)
	_, _, _, ticket1, _ := openSessionQ(t, c1, u)

	// The same users again: the ticket works and gives another.
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	c2 := f.dialQ(t)
	session, rsp := c2.request(t, sessionRequest(ticketValue(t, c2, ticket1)))
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("ticket login after a reload that kept the key: %d", rsp.StatusCode)
	}
	ticket2 := readTicket(t, session)

	// The key changes (same key ID): the ticket issued under the old key is refused.
	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	changed := romeUserKey{id: u.id, key: newKey}
	if err := os.WriteFile(f.server.opts.UsersFile, []byte(changed.line("")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	c3 := f.dialQ(t)
	if _, rsp := c3.request(t, sessionRequest(ticketValue(t, c3, ticket2))); rsp.StatusCode == http.StatusOK {
		t.Fatal("a ticket issued under the old key logged in after the key changed")
	}
	// The new key logs in.
	c4 := f.dialQ(t)
	openSessionQ(t, c4, changed)
}

// Review item 7: a login looks its user up before verifying; a reload that removes the user meanwhile must not let
// the session start (it would never end).
func TestRomeNewSessionRechecksUser(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	stale := f.server.users.Load().lookup(u.id)
	if err := os.WriteFile(f.server.opts.UsersFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	if sess, _ := f.server.newSession(stale, &romeConn{}); sess != nil {
		t.Fatal("a session started for a user removed after its lookup")
	}
	if f.server.Sessions() != 0 {
		t.Fatalf("%d sessions", f.server.Sessions())
	}
}

// readTicket reads a session's capsules up to its ROME_TICKET.
func readTicket(t *testing.T, session io.Reader) rome.TicketCapsule {
	t.Helper()
	capsules := rome.NewCapsuleReader(session)
	for {
		typ, value := readCapsule(t, capsules)
		if typ == rome.CapsuleTicket {
			ticket, err := rome.ParseTicket(value)
			if err != nil {
				t.Fatal(err)
			}
			return ticket
		}
	}
}

// A reload that changes a user's limits ends its live sessions (they hold the limits from their start); one that
// keeps them keeps the sessions.
func TestRomeReloadLimitsEndSessions(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line("flows=10"))
	c := f.dialQ(t)
	_, capsules, _, _, _ := openSessionQ(t, c, u)
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := f.server.Sessions(); n != 1 {
		t.Fatalf("a reload without changes left %d sessions, want 1", n)
	}
	if err := os.WriteFile(f.server.opts.UsersFile, []byte(u.line("flows=2")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	// Not final for the client (hs): maintenance, with a retry_after spread over [0, romeLimitsRetrySpreadMS], after
	// which it logs in again with its ticket.
	typ, value := readCapsule(t, capsules)
	reason, retry, err := rome.ParseGoAway(value)
	if typ != rome.CapsuleGoAway || err != nil || reason != rome.GoAwayMaintenance || retry > romeLimitsRetrySpreadMS {
		t.Fatalf("capsule %#x: reason %d, retry_after %d ms, %v; want maintenance within %d ms", typ, reason, retry, err,
			romeLimitsRetrySpreadMS)
	}
	deadline := time.Now().Add(romeGoAwayWait + 2*time.Second)
	for f.server.Sessions() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.server.Sessions(); n != 0 {
		t.Fatalf("%d sessions kept their old limits after the reload", n)
	}
}

// A removed user's session gets ROME_GOAWAY disabled (1), final for the client (§5).
func TestRomeReloadRemovedGoAwayDisabled(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	c := f.dialQ(t)
	_, capsules, _, _, _ := openSessionQ(t, c, u)
	if err := os.WriteFile(f.server.opts.UsersFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules)
	if reason, _, err := rome.ParseGoAway(value); typ != rome.CapsuleGoAway || err != nil || reason != rome.GoAwayDisabled {
		t.Fatalf("capsule %#x: reason %d %v, want disabled", typ, reason, err)
	}
}

// Fix-check MINOR: tickets carry whole seconds and login refuses one issued in keySince's second, so the first ticket
// of a key changed (or a user added) in the same second was refused. It is dated to the next second.
func TestRomeTicketInKeySinceSecond(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	_, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	changed := romeUserKey{id: u.id, key: newKey}
	if err := os.WriteFile(f.server.opts.UsersFile, []byte(changed.line("")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Early in a second, so the reload, the login and its ticket share it.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 10*time.Millisecond)))
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	_, _, _, ticket, _ := openSessionQ(t, f.dialQ(t), changed)
	c := f.dialQ(t)
	if _, rsp := c.request(t, sessionRequest(ticketValue(t, c, ticket))); rsp.StatusCode != http.StatusOK {
		t.Fatalf("the new key's first ticket, issued in the reload's second: %d", rsp.StatusCode)
	}
}

// Fix-check NIT: newSession builds the session from the current user record, so limits a reload changed between
// the login's lookup and the session's start apply.
func TestRomeNewSessionCurrentLimits(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line("flows=10"))
	stale := f.server.users.Load().lookup(u.id)
	if err := os.WriteFile(f.server.opts.UsersFile, []byte(u.line("flows=2")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	sess, _ := f.server.newSession(stale, &romeConn{})
	if sess == nil {
		t.Fatal("no session")
	}
	defer sess.close()
	if sess.user.flows != 2 {
		t.Fatalf("session flows %d, want the reloaded 2", sess.user.flows)
	}
}

// Fix-check 2, item 3: keySince strictly increases in whole seconds. With two key changes in one second, a ticket of
// the intermediate key (dated keySince + 1 s by issueTicket) is refused once the key changes again, and the latest
// key's own first ticket still logs in.
func TestRomeKeySinceStrictlyIncreases(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	newKey := func() romeUserKey {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return romeUserKey{id: u.id, key: key}
	}
	reload := func(k romeUserKey) {
		if err := os.WriteFile(f.server.opts.UsersFile, []byte(k.line("")), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := f.server.ReloadUsers(); err != nil {
			t.Fatal(err)
		}
	}
	b, c := newKey(), newKey()
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 10*time.Millisecond)))
	reload(b)
	_, _, _, ticketB, _ := openSessionQ(t, f.dialQ(t), b)
	reload(c)
	c1 := f.dialQ(t)
	if _, rsp := c1.request(t, sessionRequest(ticketValue(t, c1, ticketB))); rsp.StatusCode == http.StatusOK {
		t.Fatal("a ticket of a key replaced within the same second logged in")
	}
	_, _, _, ticketC, _ := openSessionQ(t, f.dialQ(t), c)
	c2 := f.dialQ(t)
	if _, rsp := c2.request(t, sessionRequest(ticketValue(t, c2, ticketC))); rsp.StatusCode != http.StatusOK {
		t.Fatalf("the latest key's first ticket: %d", rsp.StatusCode)
	}
}

package cuventransport

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"os"
	"testing"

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

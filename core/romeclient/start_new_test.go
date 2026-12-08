package romeclient

import (
	"context"
	"io"
	"testing"
	"time"
)

// A new process that starts with the keychain's tickets while the server still keeps the earlier process's session
// (it died without a clean close, within the resume grace) resumes that session, and its flow IDs start at 1 again:
// the server refuses them as reused. With start-new, Start asks for a new session and the first flow works.
func TestStartNewAfterUncleanExit(t *testing.T) {
	lab := startConnectLab(t, 5*time.Millisecond)
	for _, switches := range []string{"", "start-new", "start-new,pipeline"} {
		withExp(t, switches)
		store := NewTicketStore(lab.link)
		s1 := New(Config{Link: lab.link, Tickets: store, Order: []CarrierKind{CarrierQ}})
		if err := s1.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		probe := func(s *Session) error {
			c, err := s.OpenTCP(context.Background(), lab.dest)
			if err != nil {
				return err
			}
			go func() { _, _ = c.Write([]byte("GET 1\n")) }()
			_, err = io.ReadFull(c, make([]byte, 1))
			return err
		}
		if err := probe(s1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // the tickets arrive
		state := store.Export()
		// The process dies: the connection goes without the session stream's FIN.
		s1.mu.Lock()
		a := s1.att
		s1.mu.Unlock()
		s1.cancel()
		a.kill()
		_ = s1.Close()
		time.Sleep(100 * time.Millisecond)

		next := NewTicketStore(lab.link)
		if err := next.Import(state); err != nil {
			t.Fatal(err)
		}
		s2 := New(Config{Link: lab.link, Tickets: next, Order: []CarrierKind{CarrierQ}})
		if err := s2.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		err := probe(s2)
		resumed := s2.Stats().Resumed
		_ = s2.Close()
		if switches == "" {
			// The defect as it stands (the switch is off by default): this documents it, and fails once it is fixed.
			if err == nil || resumed != 1 {
				t.Fatalf("without start-new: first flow %v, resumed %d; the defect this switch works around is gone", err, resumed)
			}
			continue
		}
		if err != nil || resumed != 0 {
			t.Fatalf("[%s] first flow of the new process: %v (resumed %d)", switches, err, resumed)
		}
	}
}

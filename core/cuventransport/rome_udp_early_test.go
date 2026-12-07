package cuventransport

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestRomeUDPDatagramBeforeOpen (hs's E0 finding): on carrier Q a flow's first HTTP Datagram can be read before its
// ROME_UDP_OPEN; the server keeps it and sends it once the flow is open (§7.1), so a DNS query needs no retry. The
// datagram goes first here so the order is certain.
func TestRomeUDPDatagramBeforeOpen(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	udpEcho := echoUDP(t)
	c := f.dialQ(t)
	session, capsules, _, _, _ := openSessionQ(t, c, u)
	if err := session.SendDatagram(rome.AppendDatagramPayload(nil, 5, []byte("early"))); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // the datagram is read before the open
	if _, err := session.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 5, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules)
	if status, err := rome.ParseUDPStatus(value); typ != rome.CapsuleUDPStatus || err != nil || status.Status != 200 {
		t.Fatalf("udp status %#x %+v %v", typ, status, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	dg, err := session.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("the datagram sent before ROME_UDP_OPEN was not echoed: %v", err)
	}
	if id, payload, err := rome.ParseDatagramPayload(dg); err != nil || id != 5 || string(payload) != "echo:early" {
		t.Fatalf("udp echo %d %q %v", id, payload, err)
	}
}

// Early datagrams are bounded: a flow ID already used is not held, and at most romeUDPEarlyFlows IDs,
// romeUDPPendingMax datagrams each and romeUDPPendingBytes in all are kept, for romeUDPEarlyWait.
func TestRomeUDPEarlyBounds(t *testing.T) {
	s := &romeSession{ids: map[uint64]bool{3: true}}
	s.holdEarlyLocked(3, []byte("x"))
	if len(s.early) != 0 {
		t.Fatal("a datagram for a used flow ID was held")
	}
	for id := uint64(10); id < 10+romeUDPEarlyFlows+2; id++ {
		s.holdEarlyLocked(id, []byte("x"))
	}
	if len(s.early) != romeUDPEarlyFlows {
		t.Fatalf("%d flow IDs held, want %d", len(s.early), romeUDPEarlyFlows)
	}
	for range romeUDPPendingMax + 3 {
		s.holdEarlyLocked(10, []byte("x"))
	}
	if n := len(s.early[10].payloads); n != romeUDPPendingMax {
		t.Fatalf("%d datagrams held for one flow, want %d", n, romeUDPPendingMax)
	}
	big := make([]byte, romeUDPPendingBytes)
	s.holdEarlyLocked(11, big)
	if s.earlyBytes > romeUDPPendingBytes {
		t.Fatalf("%d bytes held, over %d", s.earlyBytes, romeUDPPendingBytes)
	}
	if got := s.takeEarlyLocked(10); len(got) != romeUDPPendingMax || s.early[10] != nil {
		t.Fatalf("take: %d payloads", len(got))
	}
	s.early[12].at = time.Now().Add(-2 * romeUDPEarlyWait)
	if got := s.takeEarlyLocked(12); got != nil {
		t.Fatal("an expired early datagram was handed to its flow")
	}
	before := s.earlyBytes
	s.early[13].at = time.Now().Add(-2 * romeUDPEarlyWait)
	s.holdEarlyLocked(20, nil) // any hold prunes expired entries
	if s.early[13] != nil || s.earlyBytes >= before {
		t.Fatal("an expired entry was not pruned")
	}
}

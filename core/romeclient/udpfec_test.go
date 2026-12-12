package romeclient

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

func setExp(t *testing.T, csv string) {
	t.Helper()
	exp.Set(csv)
	t.Cleanup(func() { exp.Set("") })
}

// isFECSettings reports whether c is the client's ROME_SETTINGS taking udpfec up.
func isFECSettings(c sent) bool {
	if c.typ != rome.CapsuleSettings {
		return false
	}
	set, err := rome.ParseSettings(c.value)
	return err == nil && set.Get(rome.SettingUDPFEC, 0) == 1
}

// exp:udpfec: without the switch, or without the server's offer, or on carrier T, payloads go as before and no
// settings capsule is sent.
func TestUDPFECOff(t *testing.T) {
	for _, tc := range []struct {
		name, exp string
		kind      CarrierKind
		offer     bool
	}{
		{"switch off", "udpfec=off", CarrierQ, true},
		{"not offered", "udpfec", CarrierQ, false},
		{"carrier T", "udpfec", CarrierT, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setExp(t, tc.exp)
			m := newUDPFlows(nil)
			a := &fakeAttachment{kind: tc.kind, room: 1200}
			m.attach(a)
			if tc.offer {
				m.offerFEC(a)
			}
			u, _ := m.open()
			_ = u.Send([]byte("hello"), "192.0.2.1:9")
			caps, dgs := a.take()
			for _, c := range caps {
				if isFECSettings(c) {
					t.Fatal("took up FEC")
				}
			}
			if tc.kind == CarrierQ {
				if len(dgs) != 1 {
					t.Fatalf("%d datagrams", len(dgs))
				}
				if id, p := mustPayload(t, dgs[0]); id == rome.FECFlowID || p != "hello" {
					t.Fatalf("datagram flow %d payload %q", id, p)
				}
			}
			m.close()
		})
	}
}

// exp:udpfec: after taking up an offer, payloads go as envelopes on
// flow 0 (an FECSession decodes them back to the flow's HTTP Datagram payload), one over the room goes plain,
// and envelopes from the server reach the socket.
func TestUDPFECNegotiateAndCarry(t *testing.T) {
	setExp(t, "udpfec")
	m := newUDPFlows(nil)
	defer m.close()
	a := &fakeAttachment{kind: CarrierQ, room: 600}
	m.attach(a)
	m.offerFEC(a)
	caps, _ := a.take()
	if len(caps) != 1 || !isFECSettings(caps[0]) {
		t.Fatalf("capsules after the attach: %+v", caps)
	}
	u, _ := m.open()
	_ = u.Send([]byte("small"), "192.0.2.1:9")
	_ = u.Send(bytes.Repeat([]byte{7}, 700), "192.0.2.1:9")  // over the room: two pieces
	_ = u.Send(bytes.Repeat([]byte{8}, 6000), "192.0.2.1:9") // over MaxFragments pieces: plain
	caps, dgs := a.take()
	if len(dgs) != 3 {
		t.Fatalf("%d datagrams, want the payload and two pieces", len(dgs))
	}
	// The relay's side decodes the envelopes and joins the pieces.
	peer := cuventransport.NewFECSession(&nullPort{}, nil, nil, false)
	defer peer.Close()
	var join cuventransport.RomeFECJoiner
	type got struct {
		flow uint64
		p    string
	}
	var gots []got
	for _, d := range dgs {
		id, env, err := rome.ParseDatagramPayload(d)
		if err != nil || id != rome.FECFlowID || len(env) < 1 || env[0] != rome.FECKindData || len(d) > a.room {
			t.Fatalf("datagram of %d B on flow %d (%v), want the FEC data flow within the room", len(d), id, err)
		}
		if !peer.Receive(cuventransport.SeqData, env[1:], func(msg []byte) {
			join.Message(msg, func(flow uint64, p []byte) { gots = append(gots, got{flow, string(p)}) })
		}) {
			t.Fatal("envelope not decoded")
		}
	}
	if len(gots) != 2 || gots[0].p != "small" || gots[1].p != string(bytes.Repeat([]byte{7}, 700)) || gots[0].flow != gots[1].flow {
		t.Fatalf("decoded %d payloads", len(gots))
	}
	flow := gots[0].flow
	if st := m.counters(); st.FECSplit != 1 {
		t.Fatalf("split %d", st.FECSplit)
	}
	if len(caps) != 2 || caps[0].typ != rome.CapsuleUDPOpen || caps[1].typ != rome.CapsuleDatagram {
		t.Fatalf("capsules %+v: want the open and the 6000 B payload", caps)
	}

	// An envelope from the server: the relay's FECSession sends it through a port that captures it.
	cap := &capturePort{}
	srv := cuventransport.NewFECSession(cap, nil, nil, false)
	defer srv.Close()
	if !srv.Send(rome.AppendDatagramPayload(nil, flow, []byte("reply"))) || len(cap.out) != 1 {
		t.Fatal("server envelope not sent")
	}
	env := append([]byte{rome.FECKindData}, cap.out[0]...)
	m.datagram(a, rome.FECFlowID, env)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, from, err := u.Receive(ctx)
	if err != nil || string(b) != "reply" || from != "192.0.2.1:9" {
		t.Fatalf("received %q from %q (%v)", b, from, err)
	}
	// Envelopes after the detach are dropped (no FECSession), and payloads go nowhere.
	m.detach()
	if st := m.counters(); st.FECSplit != 1 {
		t.Fatalf("split counter after detach: %d", st.FECSplit)
	}
	m.datagram(a, rome.FECFlowID, env)
	select {
	case p := <-u.(*udpSocket).in:
		t.Fatalf("delivered %q while detached", p.b)
	default:
	}
}

// exp:udpfec: an offer on an attachment that is not the current one (an old connection's late settings) is not taken
// up on the current one; the next attachment starts without FEC until its own server's settings offer it.
func TestUDPFECPerAttachment(t *testing.T) {
	setExp(t, "udpfec")
	m := newUDPFlows(nil)
	defer m.close()
	a := &fakeAttachment{kind: CarrierQ, room: 600}
	m.attach(a)
	m.offerFEC(a)
	b := &fakeAttachment{kind: CarrierQ, room: 600}
	m.detach()
	m.attach(b)
	m.offerFEC(a) // late, from the old attachment
	u, _ := m.open()
	_ = u.Send([]byte("x"), "192.0.2.1:9")
	caps, dgs := b.take()
	for _, c := range caps {
		if isFECSettings(c) {
			t.Fatal("took up FEC on the new attachment from the old one's settings")
		}
	}
	if id, _ := mustPayload(t, dgs[0]); id == rome.FECFlowID {
		t.Fatal("sent an envelope without an offer")
	}
	m.offerFEC(b)
	_ = u.Send([]byte("y"), "192.0.2.1:9")
	caps, dgs = b.take()
	if len(caps) != 1 || !isFECSettings(caps[0]) {
		t.Fatalf("capsules %+v", caps)
	}
	if id, _ := mustPayload(t, dgs[0]); id != rome.FECFlowID {
		t.Fatalf("flow %d after the offer", id)
	}
}

// The settings value the client sends is a well-formed ROME_SETTINGS.
func TestUDPFECSettingsValue(t *testing.T) {
	set, err := rome.ParseSettings(udpFECSettings)
	if err != nil || len(set) != 1 || set[rome.SettingUDPFEC] != 1 {
		t.Fatalf("%v %v", set, err)
	}
	if quicvarint.Len(rome.FECFlowID)+1 != rome.FECEnvelopeHeader {
		t.Fatal("FEC envelope header size")
	}
}

type nullPort struct{}

func (nullPort) SendFEC(cuventransport.Kind, []byte) error { return nil }
func (nullPort) Room() int                                 { return cuventransport.MaxDatagramSize }
func (nullPort) RTT() (time.Duration, time.Duration)       { return 0, 0 }
func (nullPort) NoteFEC(int)                               {}

type capturePort struct {
	nullPort
	out [][]byte
}

func (p *capturePort) SendFEC(_ cuventransport.Kind, b []byte) error {
	p.out = append(p.out, append([]byte(nil), b...))
	return nil
}

// On resume the flow ID survives, but the relay's fragment IDs and FEC sequence
// numbers restart. A missing piece from the first connection must stay missing.
func TestUDPFECResumeFragments(t *testing.T) {
	m := newUDPFlows(nil)
	defer m.close()
	a := &fakeAttachment{kind: CarrierQ, room: 600}
	m.attach(a)
	m.offerFEC(a)
	u, _ := m.open()
	_ = u.Send([]byte("open"), "192.0.2.1:9")
	caps, _ := a.take()
	flow := mustOpen(t, caps[1]).FlowID
	pieces := func(fill byte) [][]byte {
		msg := rome.AppendDatagramPayload(nil, flow, bytes.Repeat([]byte{fill}, 700))
		return rome.Fragments(msg, 1, 500)
	}
	env := func(seq uint32, piece []byte) []byte {
		return cuventransport.AppendSeqData([]byte{rome.FECKindData}, seq, cuventransport.SeqTLVs{}, piece)
	}
	old, fresh := pieces(1), pieces(2)
	m.datagram(a, rome.FECFlowID, env(0, old[0]))
	m.detach()
	b := &fakeAttachment{kind: CarrierQ, room: 600, resumed: true}
	m.attach(b)
	m.offerFEC(b)
	// A late datagram from a must not fill b's first sequence slot either.
	m.datagram(a, rome.FECFlowID, env(0, old[0]))
	m.datagram(b, rome.FECFlowID, env(1, fresh[1]))
	in := u.(*udpSocket).in
	select {
	case <-in:
		t.Fatal("joined fragments from two different connections")
	default:
	}
	m.datagram(b, rome.FECFlowID, env(0, fresh[0]))
	select {
	case p := <-in:
		if !bytes.Equal(p.b, bytes.Repeat([]byte{2}, 700)) {
			t.Fatal("corrupt reassembled payload after resume")
		}
	default:
		t.Fatal("missing reassembled payload after resume")
	}
}

// readCapsules may see the offer before install. Even if an old reader makes
// another offer in between, only the new connection's own offer counts.
func TestUDPFECEarlyOffer(t *testing.T) {
	link, _ := testLink(t)
	s := New(Config{Link: link})
	defer s.Close()
	ctrl := newFakeStream(nil)
	a := &attachment{s: s, c: fakeQ{newFakeCarrier()}, ctrl: ctrl,
		dead: make(chan struct{}), ctrlq: make(chan []byte, ctrlQueue)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer ctrl.downR.Close()
		s.readCapsules(a)
	}()
	defer func() { ctrl.Reset(); <-done }()
	// The pipe's second write waits until the settings have been processed.
	for _, b := range [][]byte{
		rome.AppendCapsule(nil, rome.CapsuleSettings, udpFECSettings),
		rome.AppendCapsule(nil, rome.CapsulePadding, nil),
	} {
		if _, err := ctrl.downW.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	s.udp.offerFEC(&fakeAttachment{kind: CarrierQ})
	if !s.install(a) {
		t.Fatal("install failed")
	}
	s.udp.offerFEC(a) // a duplicate notification must be harmless
	if len(a.ctrlq) != 1 || !bytes.Equal(<-a.ctrlq, rome.AppendCapsule(nil, rome.CapsuleSettings, udpFECSettings)) {
		t.Fatal("expected exactly one FEC answer on the installed connection")
	}
}

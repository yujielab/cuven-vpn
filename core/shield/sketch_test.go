package shield

import (
	"bytes"
	"testing"
)

type recordingObserver struct {
	verdicts []FlowVerdict
	closes   []FlowClose
	panicOn  int
}

func (r *recordingObserver) FlowVerdict(v *FlowVerdict) {
	if r.panicOn > 0 && len(r.verdicts)+1 == r.panicOn {
		panic("observer")
	}
	r.verdicts = append(r.verdicts, *v)
}

func (r *recordingObserver) FlowClosed(c *FlowClose) { r.closes = append(r.closes, *c) }

var _ FlowSource = (*Shield)(nil)

func TestSketchFollowsAFlow(t *testing.T) {
	s, now := testShield(t, Config{})
	o := &recordingObserver{}
	s.SetFlowObserver(o)
	s.SetFeaturizer(func(name []byte, f *[MaxNameFeatures]uint16) uint8 {
		f[0] = uint16(len(name))
		return 1
	})
	hello := realHello(t, "www.example.org", false)
	up := func(flags uint8, payload []byte) {
		s.Outbound(tcpPacket(device4, server4, 52000, 443, 1, 1, flags, payload))
	}
	down := func(flags uint8, payload []byte) {
		s.Inbound(tcpPacket(server4, device4, 443, 52000, 1, 1, flags, payload))
	}
	up(tcpACK, hello)
	if len(o.verdicts) != 1 {
		t.Fatal("no verdict")
	}
	v := o.verdicts[0]
	if v.Proto != ProtoTLS || v.Decision != Passed || v.Name == 0 || v.Flow == 0 || v.HelloBytes != uint32(len(hello)-5) ||
		v.FeatureCount != 1 || v.Features[0] != uint16(len("www.example.org")) {
		t.Fatalf("%+v", v)
	}
	*now += 40
	down(tcpACK, make([]byte, 3000)) // server flight
	down(tcpACK, make([]byte, 1000))
	up(tcpACK, make([]byte, 80)) // request
	down(tcpACK, make([]byte, 500))
	up(tcpACK, make([]byte, 90)) // second request
	down(tcpACK, make([]byte, 600))
	*now += 100
	up(tcpFIN|tcpACK, nil)
	down(tcpFIN|tcpACK, nil)
	if len(o.closes) != 1 {
		t.Fatalf("%d closes", len(o.closes))
	}
	c := o.closes[0]
	if c.Flow != v.Flow || c.Name != v.Name || c.End != EndFin || c.FirstUpBytes != uint32(len(hello)) || c.FirstDownBytes != 4000 ||
		c.UpBytes != uint64(len(hello)+170) || c.DownBytes != 5100 || c.UpPackets != 3 || c.DownPackets != 4 || c.Exchanges != 2 ||
		c.DurationMillis != 140 {
		t.Fatalf("%+v", c)
	}
	// The same name in a new flow hashes the same; another name does not.
	up2 := tcpPacket(device4, server4, 52001, 443, 1, 1, tcpACK, realHello(t, "www.example.org", false))
	s.Outbound(up2)
	s.Outbound(tcpPacket(device4, server4, 52002, 443, 1, 1, tcpACK, realHello(t, "other.example.org", false)))
	if o.verdicts[1].Name != v.Name || o.verdicts[2].Name == v.Name || o.verdicts[1].Flow == v.Flow {
		t.Fatal("name hashes")
	}
	// Close ends open flows with EndSession.
	s.Close()
	if last := o.closes[len(o.closes)-1]; last.End != EndSession || len(o.closes) != 3 {
		t.Fatalf("%+v", o.closes)
	}
}

func TestSketchBlockedFlowEndsAtOnce(t *testing.T) {
	s, _ := testShield(t, Config{})
	o := &recordingObserver{}
	s.SetFlowObserver(o)
	s.Outbound(tcpPacket(device4, server4, 52010, 443, 1, 1, tcpACK, realHello(t, "inapps.appsflyer.com", false)))
	if len(o.verdicts) != 1 || o.verdicts[0].Decision != Blocked || o.verdicts[0].Service == 0 || len(o.closes) != 1 || o.closes[0].End != EndReset {
		t.Fatalf("%+v %+v", o.verdicts, o.closes)
	}
}

// A panicking observer is disabled for the session; the shield keeps judging.
func TestSketchObserverPanicIsolated(t *testing.T) {
	s, _ := testShield(t, Config{})
	o := &recordingObserver{panicOn: 1}
	s.SetFlowObserver(o)
	seg := tcpPacket(device4, server4, 52020, 443, 1, 1, tcpACK, realHello(t, "api.mixpanel.com", false))
	s.Outbound(seg)
	if s.fault.Load() || !s.sketch.faulted.Load() || s.sketch.on.Load() {
		t.Fatal("observer panic not isolated")
	}
	if seg[20+13]&tcpRST == 0 {
		t.Fatal("the gate stopped judging")
	}
}

func TestSketchOffCostsNothing(t *testing.T) {
	s, _ := testShield(t, Config{})
	data := tcpPacket(device4, server4, 52030, 443, 1, 1, tcpACK, bytes.Repeat([]byte{0x17}, 1000))
	if a := testing.AllocsPerRun(100, func() { s.Outbound(data); s.Inbound(data) }); a != 0 {
		t.Fatal(a)
	}
}

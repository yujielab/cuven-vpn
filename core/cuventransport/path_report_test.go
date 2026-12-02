package cuventransport

import (
	"testing"
	"time"
)

func TestPathReportRoundTrip(t *testing.T) {
	r := PathReport{PacketsSent: 1000, PacketsLost: 17, CwndBytes: 64000, PacingBps: 1_250_000, SRTT: 43 * time.Millisecond, CC: 3}
	b := AppendPathReport(nil, r)
	if len(b) != PathReportSize || PathReportSize > ReportMinPadding {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := ParsePathReport(append(b, 0xaa, 0xbb)) // trailing padding ignored
	if err != nil || got != r {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range [][]byte{nil, b[:10], append([]byte{2}, b[1:]...), AppendPathReport(nil, PathReport{PacketsSent: 1, PacketsLost: 2})} {
		if _, err := ParsePathReport(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
	// SRTT saturates instead of wrapping.
	big, _ := ParsePathReport(AppendPathReport(nil, PathReport{SRTT: 100 * time.Hour}))
	if big.SRTT != time.Duration(1<<32-1)*time.Microsecond {
		t.Fatalf("srtt %v", big.SRTT)
	}
}

func TestPathReporterPacing(t *testing.T) {
	var p PathReporter
	t0 := time.Unix(0, 0)
	if p.Take(t0, 100) {
		t.Fatal("report without a request")
	}
	p.Request(t0)
	if p.Take(t0.Add(time.Millisecond), ReportMinPadding-1) {
		t.Fatal("report in an envelope with too little padding")
	}
	if !p.Take(t0.Add(time.Second), ReportMinPadding) {
		t.Fatal("pending request not answered")
	}
	if p.Take(t0.Add(time.Second), 100) {
		t.Fatal("answered twice")
	}
	p.Request(t0.Add(5 * time.Second)) // inside the interval: ignored
	if p.Take(t0.Add(6*time.Second), 100) {
		t.Fatal("more than one report per interval")
	}
	p.Request(t0.Add(12 * time.Second))
	if p.Take(t0.Add(15*time.Second), 100) {
		t.Fatal("a stale request answered")
	}
	p.Request(t0.Add(20 * time.Second))
	if !p.Take(t0.Add(21*time.Second), 40) {
		t.Fatal("fresh request after the interval not answered")
	}
}

func FuzzParsePathReport(f *testing.F) {
	f.Add(AppendPathReport(nil, PathReport{PacketsSent: 9, PacketsLost: 1, CC: 1}))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParsePathReport(b)
		if err != nil {
			return
		}
		if again := AppendPathReport(nil, r); string(again) != string(b[:PathReportSize]) {
			t.Fatalf("round trip differs: %x vs %x", again, b[:PathReportSize])
		}
	})
}

package train

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestReadTargetCSV(t *testing.T) {
	input := "# capture of a test\nt_ms,dir,size\n\n 5.5 , DOWN , 1452 \n1,up,100\n# comment\n3,up,64\n"
	trace, err := ReadTargetCSV(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := Trace{
		{Time: time.Millisecond, Dir: Up, Size: 100, Kind: cuventransport.Data},
		{Time: 3 * time.Millisecond, Dir: Up, Size: 64, Kind: cuventransport.Data},
		{Time: 5500 * time.Microsecond, Dir: Down, Size: 1452, Kind: cuventransport.Data},
	}
	if !reflect.DeepEqual(trace, want) {
		t.Fatalf("trace = %+v", trace)
	}
	for name, input := range map[string]string{
		"empty":       "",
		"header only": "t_ms,dir,size\n",
		"fields":      "1,up\n",
		"kind column": "1,up,10,data\n",
		"time":        "x,up,10\n",
		"NaN time":    "NaN,up,10\n",
		"huge time":   "1e13,up,10\n",
		"direction":   "1,left,10\n",
		"zero size":   "1,up,0\n",
		"large size":  "1,up,70000\n",
		"size":        "1,up,ten\n",
		"long line":   "1,up," + strings.Repeat("1", 2000) + "\n",
		"late header": "1,up,10\nt_ms,dir,size\n",
	} {
		if _, err := ReadTargetCSV(strings.NewReader(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadWorkloadCSV(t *testing.T) {
	input := "t_ms,dir,size,kind\n0,up,148\n1,down,92,data\n2,up,16,probe\n3,down,16,PROBEACK\n4,up,1405\n"
	trace, err := ReadWorkloadCSV(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	kinds := []cuventransport.Kind{cuventransport.Data, cuventransport.Data, cuventransport.Probe, cuventransport.ProbeAck, cuventransport.Data}
	for i, p := range trace {
		if p.Kind != kinds[i] {
			t.Fatalf("packet %d kind %d", i, p.Kind)
		}
	}
	for name, input := range map[string]string{
		"too large":      "1,up,1406\n",
		"probe down":     "1,down,16,probe\n",
		"probe size":     "1,up,17,probe\n",
		"probeack up":    "1,up,16,probeack\n",
		"unknown kind":   "1,up,10,video\n",
		"five fields":    "1,up,10,data,x\n",
		"negative size":  "1,up,-1\n",
		"zero data size": "1,up,0\n",
	} {
		if _, err := ReadWorkloadCSV(strings.NewReader(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCSVRoundTrip(t *testing.T) {
	workload := SyntheticWireGuardWorkload(4, 3000)
	var buf bytes.Buffer
	if err := WriteCSV(&buf, workload, true); err != nil {
		t.Fatal(err)
	}
	read, err := ReadWorkloadCSV(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(read, workload) {
		t.Fatal("workload changed in a CSV round trip")
	}
	target := SyntheticQUICTarget(4, 3000)
	buf.Reset()
	if err := WriteCSV(&buf, target, false); err != nil {
		t.Fatal(err)
	}
	if read, err = ReadTargetCSV(&buf); err != nil || !reflect.DeepEqual(read, target) {
		t.Fatalf("target changed in a CSV round trip: %v", err)
	}
}

func FuzzReadCSV(f *testing.F) {
	f.Add("t_ms,dir,size\n1,up,100\n2,down,1452\n")
	f.Add("0,up,16,probe\n0.5,down,16,probeack\n#x\n")
	f.Add("1e3,UP,1\n")
	f.Fuzz(func(t *testing.T, input string) {
		for workload, read := range []func(*strings.Reader) (Trace, error){
			func(r *strings.Reader) (Trace, error) { return ReadTargetCSV(r) },
			func(r *strings.Reader) (Trace, error) { return ReadWorkloadCSV(r) },
		} {
			trace, err := read(strings.NewReader(input))
			if err != nil {
				continue
			}
			for i, p := range trace {
				if p.Dir > Down || (i > 0 && p.Time < trace[i-1].Time) {
					t.Fatalf("invalid packet %+v", p)
				}
				if workload == 1 && !validWorkload(p) {
					t.Fatalf("invalid workload packet %+v", p)
				}
				if workload == 0 && (p.Size < 1 || p.Size > MaxTargetSize) {
					t.Fatalf("invalid target packet %+v", p)
				}
			}
		}
	})
}

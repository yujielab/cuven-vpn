package clean

import (
	"reflect"
	"testing"

	"github.com/yujielab/cuven-vpn/core/exempt/capture"
	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
)

func embeddedReferenceFiles(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for _, file := range ReferenceFiles {
		content, err := data.ReadFile("data/" + file)
		if err != nil {
			t.Fatal(err)
		}
		files[file] = content
	}
	return files
}

func TestNewReferenceFromEmbeddedFilesMatchesBuiltin(t *testing.T) {
	model, err := dga.Default()
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewReference(model, embeddedReferenceFiles(t))
	if err != nil {
		t.Fatalf("the embedded lists fail validation: %v", err)
	}
	if !reflect.DeepEqual(r.l, BuiltinReference().l) {
		t.Fatal("a reference built from the embedded files differs from the built-in one")
	}
	for name, want := range map[string]string{
		"xk7qz9vbw2mtp4rj.com": "dga",
		"doubleclick.net":      "tracker",
		"home.duckdns.org":     "dynamic",
		"gooogle.com":          "typo",
		"xn--ggle-55da.com":    "lookalike",
	} {
		flags, _ := r.Risks(name)
		if len(flags) == 0 || flags[0].Code != want {
			t.Errorf("Risks(%q) = %+v, want %s", name, flags, want)
		}
	}
	if flags, label := r.Risks("www.google.com"); len(flags) != 0 || label != "" {
		t.Errorf("a well-known name: %+v, %q", flags, label)
	}
	if flags, label := r.Risks("api.mybank-online.com"); len(flags) != 0 || label != "mybank-online" {
		t.Errorf("an ordinary name: %+v, %q", flags, label)
	}
	if flags, label := r.Risks("not a name"); flags != nil || label != "" {
		t.Errorf("an invalid name: %+v, %q", flags, label)
	}
}

func TestNewReferenceValidation(t *testing.T) {
	model, _ := dga.Default()
	if _, err := NewReference(nil, embeddedReferenceFiles(t)); err == nil {
		t.Error("accepted a reference without a model")
	}
	for name, mutate := range map[string]func(map[string][]byte){
		"missing file":      func(f map[string][]byte) { delete(f, "trackers.txt") },
		"extra file":        func(f map[string][]byte) { f["extra.txt"] = []byte("a.example.com\n") },
		"uppercase":         func(f map[string][]byte) { f["trackers.txt"] = []byte("Ads.Example.com\n") },
		"single label":      func(f map[string][]byte) { f["dynamic.txt"] = []byte("localhost\n") },
		"bad confusable":    func(f map[string][]byte) { f["confusables.txt"] = []byte("ab\tx\n") },
		"confusable no tab": func(f map[string][]byte) { f["confusables.txt"] = []byte("а a\n") },
		"too many trackers": func(f map[string][]byte) {
			f["trackers.txt"] = []byte{}
			for range MaxReferenceList + 1 {
				f["trackers.txt"] = append(f["trackers.txt"], "ads.example.com\n"...)
			}
		},
	} {
		files := embeddedReferenceFiles(t)
		mutate(files)
		if _, err := NewReference(model, files); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUseReference(t *testing.T) {
	t.Cleanup(func() { UseReference(nil) })
	input := Input{Observations: []capture.Observation{
		obs("api.mybank-online.com", 12, 3, 45, 30, capture.SourceDNS|capture.SourceTLS, capture.BaselineRecent),
	}}
	if c := find(t, Run(input), "mybank-online.com"); len(c.Risks) != 0 {
		t.Fatalf("built-in reference flags the bank: %+v", c.Risks)
	}
	model, _ := dga.Default()
	files := embeddedReferenceFiles(t)
	files["trackers.txt"] = append(files["trackers.txt"], "\nmybank-online.com\n"...)
	r, err := NewReference(model, files)
	if err != nil {
		t.Fatal(err)
	}
	UseReference(r)
	if c := find(t, Run(input), "mybank-online.com"); len(c.Risks) != 1 || c.Risks[0].Code != "tracker" {
		t.Fatalf("the reference in effect is not used: %+v", c.Risks)
	}
	UseReference(nil)
	if c := find(t, Run(input), "mybank-online.com"); len(c.Risks) != 0 {
		t.Fatalf("UseReference(nil) did not restore the built-in reference: %+v", c.Risks)
	}
}

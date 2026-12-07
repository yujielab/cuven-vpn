package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestEnrollAdminRomeLink: -rome-link-file embeds the code's Rome link as "r"
// (2-in-1); code-show reprints it; a file without one link is refused with
// nothing changed.
func TestEnrollAdminRomeLink(t *testing.T) {
	f := newAdminFixture(t)
	l := rome.Link{Name: "office", Hosts: []netip.Addr{netip.MustParseAddr("203.0.113.10")}, Port: 443, Pin: make([]byte, 32)}
	l.KeyID[0], l.Seed[0], l.Pin[0] = 1, 2, 3
	link, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "link")
	if err := os.WriteFile(file, []byte(link+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := f.ok(append(append([]string{"code-add", "-rome-link-file", file}, serverArgs...), "office")...)
	p, err := cuvenpayload.DecodeEnroll(strings.TrimSpace(stdout))
	if err != nil || p.RomeLink != link {
		t.Fatalf("payload: %v, r %q", err, p.RomeLink)
	}
	if strings.Contains(stderr, strings.TrimPrefix(link, rome.LinkPrefix)[:20]) {
		t.Fatal("stderr holds the link")
	}
	shown, _ := f.ok(append(append([]string{"code-show", "-rome-link-file", file}, serverArgs...), "office")...)
	if shown != stdout {
		t.Fatal("code-show printed another payload")
	}
	plain, _ := f.ok(append(append([]string{"code-show"}, serverArgs...), "office")...)
	if p, err := cuvenpayload.DecodeEnroll(strings.TrimSpace(plain)); err != nil || p.RomeLink != "" {
		t.Fatalf("Solomon-only code-show: %v", err)
	}
	for name, content := range map[string]string{
		"two lines": link + "\n" + link + "\n",
		"not rome":  strings.TrimSpace(stdout) + "\n",
		"bad link":  link[:len(link)-3] + "\n",
	} {
		bad := filepath.Join(t.TempDir(), "bad")
		os.WriteFile(bad, []byte(content), 0o600)
		f.fails("", append(append([]string{"code-add", "-rome-link-file", bad}, serverArgs...), "x"+strings.ReplaceAll(name, " ", ""))...)
	}
	f.fails("", append(append([]string{"code-add", "-rome-link-file", filepath.Join(t.TempDir(), "missing")}, serverArgs...), "y")...)
}

//go:build fieldlab

package configs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every configuration renders, its JSON files parse, every doc it follows is quoted with a version, and nothing in
// any file names an address or host outside the lab: only the lab link (10.200.0.0/24), the tunnel (10.66.0.0/24),
// loopback and .test names.
func TestRenderStaysInTheLab(t *testing.T) {
	ipPattern := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	hostPattern := regexp.MustCompile(`\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
	for _, p := range All {
		t.Run(string(p), func(t *testing.T) {
			lab := DefaultLab(t.TempDir())
			setup, err := Render(p, lab)
			if err != nil {
				t.Fatal(err)
			}
			if setup.Protocol != p || setup.Server.Daemon.Binary == "" || setup.Client.Daemon.Binary == "" ||
				setup.Access.Target == "" || len(setup.Docs) == 0 {
				t.Fatalf("incomplete setup %+v", setup)
			}
			for _, d := range setup.Docs {
				if !strings.HasPrefix(d.URL, "https://") || d.Version == "" || d.Recommends == "" {
					t.Fatalf("doc %+v", d)
				}
			}
			files, _ := filepath.Glob(filepath.Join(lab.Dir, "*"))
			for _, f := range files {
				if fi, err := os.Stat(f); err != nil || fi.IsDir() || strings.HasSuffix(f, ".pem") {
					continue
				}
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasSuffix(f, ".json") {
					var v any
					if err := json.Unmarshal(data, &v); err != nil {
						t.Fatalf("%s: %v", f, err)
					}
				}
				for _, ip := range ipPattern.FindAllString(string(data), -1) {
					if !strings.HasPrefix(ip, "10.200.0.") && !strings.HasPrefix(ip, "10.66.0.") && ip != "127.0.0.1" && ip != "0.0.0.0" {
						t.Errorf("%s names %s, outside the lab", filepath.Base(f), ip)
					}
				}
				for _, host := range hostPattern.FindAllString(strings.ToLower(string(data)), -1) {
					if !strings.HasSuffix(host, ".test") && !strings.HasSuffix(host, ".json") && !strings.HasSuffix(host, ".yaml") &&
						!strings.HasSuffix(host, ".conf") && !strings.HasSuffix(host, ".pem") && !strings.HasSuffix(host, ".html") &&
						!strings.HasSuffix(host, ".log") && host != "http.log.error" {
						t.Errorf("%s names %s, outside the lab", filepath.Base(f), host)
					}
				}
			}
		})
	}
	if _, err := Render("nope", DefaultLab(t.TempDir())); err == nil {
		t.Fatal("an unknown protocol rendered")
	}
}

//go:build fieldlab

package configs

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every configuration renders, its JSON files parse, every doc it follows is quoted with a version, and nothing in
// any file (walked recursively) names an address or host outside the lab: only the lab link (10.200.0.0/24), the
// tunnel (10.66.0.0/24), loopback and .test names. The only exemptions are exact names: the files the render itself
// writes and Caddy's logger name.
func TestRenderStaysInTheLab(t *testing.T) {
	ipPattern := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	hostPattern := regexp.MustCompile(`\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b`)
	for _, p := range All {
		t.Run(string(p), func(t *testing.T) {
			lab := DefaultLab(t.TempDir())
			lab.UpMbps, lab.DownMbps = 20, 20
			setup, err := Render(p, lab)
			if err != nil {
				t.Fatal(err)
			}
			if setup.Protocol != p || setup.Label == "" || setup.Server.Daemon.Binary == "" || setup.Client.Daemon.Binary == "" ||
				setup.Access.Target == "" || len(setup.Docs) == 0 {
				t.Fatalf("incomplete setup %+v", setup)
			}
			for _, d := range setup.Docs {
				if !strings.HasPrefix(d.URL, "https://") || d.Version == "" || d.Recommends == "" {
					t.Fatalf("doc %+v", d)
				}
			}
			// Names the render writes (file names appear inside other files as paths) and Caddy's logger name.
			exempt := map[string]bool{"http.log.error": true}
			filepath.WalkDir(lab.Dir, func(path string, d fs.DirEntry, err error) error {
				if err == nil {
					exempt[strings.ToLower(d.Name())] = true
				}
				return nil
			})
			err = filepath.WalkDir(lab.Dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || strings.HasSuffix(path, ".pem") {
					return err
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				if strings.HasSuffix(path, ".json") {
					var v any
					if err := json.Unmarshal(data, &v); err != nil {
						t.Errorf("%s: %v", path, err)
					}
				}
				for _, ip := range ipPattern.FindAllString(string(data), -1) {
					if !strings.HasPrefix(ip, "10.200.0.") && !strings.HasPrefix(ip, "10.66.0.") && ip != "127.0.0.1" && ip != "0.0.0.0" {
						t.Errorf("%s names %s, outside the lab", path, ip)
					}
				}
				for _, host := range hostPattern.FindAllString(strings.ToLower(string(data)), -1) {
					if !strings.HasSuffix(host, ".test") && !exempt[host] {
						t.Errorf("%s names %s, outside the lab", path, host)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := Render("nope", DefaultLab(t.TempDir())); err == nil {
		t.Fatal("an unknown protocol rendered")
	}
}

// Brutal sends at the stated rate whatever the loss: without the cell's path rate it does not render.
func TestBrutalNeedsTheRate(t *testing.T) {
	lab := DefaultLab(t.TempDir())
	if _, err := Render(Hysteria2Brutal, lab); err == nil {
		t.Fatal("Brutal rendered without a rate")
	}
	lab.UpMbps = 20
	if _, err := Render(Hysteria2Brutal, lab); err == nil {
		t.Fatal("Brutal rendered without a down rate")
	}
	lab.DownMbps = 20
	setup, err := Render(Hysteria2Brutal, lab)
	if err != nil || !strings.Contains(setup.Label, "20/20 Mbit/s") || !strings.Contains(setup.Label, "best case for Brutal") {
		t.Fatalf("Brutal at the path rate: %v %+v", err, setup)
	}
	if _, err := Render(Hysteria2BBR, DefaultLab(t.TempDir())); err != nil {
		t.Fatalf("BBR needs no rate: %v", err)
	}
}

//go:build fieldlab && advlab && linux

package cost

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestLimitsHysteria measures Hysteria 2's counterparts of Rome's per-user limits (TestLimits), as its documentation
// offers them: the server's bandwidth up as a limit on each client's download, a user disconnected through the
// traffic statistics API's /kick, and how many sessions one user's credentials may hold (Hysteria 2 has no setting
// for it; four clients with the same credentials are tried).
func TestLimitsHysteria(t *testing.T) {
	binDir := bin(t)
	type rateRun struct {
		Client          configs.Protocol // BBR (states no bandwidth) or Brutal (states the path's)
		LimitMbit, Mbit float64
		Err             string `json:",omitempty"`
	}
	type kickRun struct {
		// DownloadEndsMs is from the /kick request to the last byte the download received.
		DownloadEndsMs          float64
		DownloadErr, KickAnswer string
		NewFlow                 string
	}
	type sessionRun struct {
		Clients []string
	}
	var res struct {
		Rate     []rateRun
		Kick     []kickRun
		Sessions []sessionRun
	}
	save := func() { writeJSON(t, "limits-hysteria.json", res) }
	const statsPort, secret = 9201, "limits-secret"
	session := func(seed uint64, tag string, proto configs.Protocol, adjust func(*configs.Lab), f func(b *speed.Bridge, r *row, dir string)) {
		b, _ := newBridge(t, clean20, seed)
		defer b.Close()
		stopOrigin, err := speed.StartOrigin(b, "cubic")
		if err != nil {
			t.Fatal(err)
		}
		defer stopOrigin()
		dir := filepath.Join(outDir(t), "work", "limits-hysteria-"+tag)
		os.RemoveAll(dir)
		r, err := startRow(b, speedrows.Rival{Protocol: proto, Bin: binDir, Lab: adjust}, dir)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Stop()
		f(b, r, dir)
	}
	runs := envInt("COST_RUNS", 3)

	// bandwidth up: the server's limit on each client's download, against a 20 s download's goodput on 20 Mbit/s,
	// for a client that states no bandwidth (BBR) and one that states the path's (Brutal).
	for _, proto := range []configs.Protocol{configs.Hysteria2BBR, configs.Hysteria2Brutal} {
		if only := os.Getenv("LIMITS_CLIENT"); only != "" && only != string(proto) {
			continue
		}
		for _, mbit := range []int{10, 5, 1} {
			for run := range runs {
				session(uint64(7000+run), fmt.Sprintf("rate-%s-%d-%d", proto, mbit, run), proto, func(l *configs.Lab) { l.HysteriaServerUpMbps = mbit },
					func(b *speed.Bridge, r *row, _ string) {
						rr := rateRun{Client: proto, LimitMbit: float64(mbit)}
						defer func() { res.Rate = append(res.Rate, rr); save(); t.Logf("%+v", rr) }()
						if err := speed.CheckVia(b, r.Session); err != nil {
							rr.Err = err.Error()
							return
						}
						o, err := speed.Run(b, r.Session, speed.Job{Kind: "down", Warm: 5 * time.Second, Measure: 20 * time.Second, Deadline: 90 * time.Second, Sender: "cubic"})
						if err != nil {
							rr.Err = err.Error()
							return
						}
						rr.Mbit = o.Mbit
					})
			}
		}
	}
	if os.Getenv("LIMITS_RATE_ONLY") != "" {
		save()
		return
	}

	// kick: how long a running download goes on after the traffic statistics API's /kick for its user.
	for run := range runs {
		session(uint64(7100+run), fmt.Sprintf("kick-%d", run), configs.Hysteria2BBR,
			func(l *configs.Lab) {
				l.HysteriaUsers, l.HysteriaStatsPort, l.HysteriaStatsSecret = 1, statsPort, secret
			},
			func(b *speed.Bridge, r *row, _ string) {
				kr := kickRun{}
				defer func() { res.Kick = append(res.Kick, kr); save(); t.Logf("%+v", kr) }()
				done := make(chan out, 1)
				go func() {
					o, err := role(b, b.ClientNS, "get", spec{Proxy: r.Proxy, Target: fmt.Sprintf("%s:%d", r.Target, speed.OriginBulk), N: 1 << 30})
					if err != nil {
						o.Err = err.Error()
					}
					done <- o
				}()
				time.Sleep(8 * time.Second)
				at := time.Now()
				answer, err := b.Command(b.ServerNS, "curl", "-s", "-m", "5", "-X", "POST", "-H", "Authorization: "+secret,
					"-d", `["user1"]`, fmt.Sprintf("http://127.0.0.1:%d/kick", statsPort)).CombinedOutput()
				kr.KickAnswer = strings.TrimSpace(string(answer))
				if err != nil {
					kr.KickAnswer += " (" + err.Error() + ")"
				}
				select {
				case o := <-done:
					kr.DownloadErr = o.Err
					kr.DownloadEndsMs = float64(o.LastNs-at.UnixNano()) / 1e6
				case <-time.After(60 * time.Second):
					kr.DownloadErr = "the download was still running 60 s after the kick"
				}
				if who, err := speed.Run(b, r.Session, speed.Job{Kind: "who", Deadline: 10 * time.Second}); err != nil {
					kr.NewFlow = "fails: " + err.Error()
				} else {
					kr.NewFlow = "answered (origin saw " + who.Who + "): the client reconnects with the same credentials"
				}
			})
	}

	// sessions: three more clients with the first one's credentials, each on its own SOCKS port.
	session(7200, "sessions", configs.Hysteria2BBR, func(l *configs.Lab) { l.HysteriaUsers = 1 }, func(b *speed.Bridge, r *row, dir string) {
		sr := sessionRun{}
		defer func() { res.Sessions = append(res.Sessions, sr); save(); t.Logf("%+v", sr) }()
		if err := speed.CheckVia(b, r.Session); err != nil {
			sr.Clients = append(sr.Clients, "first client: "+err.Error())
		}
		client, err := os.ReadFile(filepath.Join(dir, "hy-client.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 3; i++ {
			socks := fmt.Sprintf("127.0.0.1:%d", 1080+i)
			cfg := strings.Replace(string(client), "listen: "+r.Proxy, "listen: "+socks, 1)
			path := filepath.Join(dir, fmt.Sprintf("hy-client-%d.yaml", i))
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := b.Command(b.ClientNS, filepath.Join(binDir, "hysteria"), "client", "-c", path)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
			logFile, _ := os.Create(filepath.Join(dir, fmt.Sprintf("client-%d.log", i)))
			cmd.Stdout, cmd.Stderr = logFile, logFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); logFile.Close() }()
			time.Sleep(3 * time.Second)
			request := "answered"
			if _, err := speed.Run(b, speed.Session{Proxy: socks, Target: r.Target}, speed.Job{Kind: "who", Deadline: 10 * time.Second}); err != nil {
				request = "fails: " + err.Error()
			}
			sr.Clients = append(sr.Clients, fmt.Sprintf("client %d with the same credentials: a request %s", i+1, request))
		}
	})
	save()
}

package main

import (
	"errors"
	"flag"
	"net/netip"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// romeFlags are the relay flags of Cuven Rome (docs/protocol/ROME-v1.md, DESIGN20): Rome is served on the relay's
// HTTPS ports, next to Cuven Solomon, when -rome-users names a users file.
type romeFlags struct {
	users       string
	exit4       string
	exit6       string
	turboMbps   int
	earlyData   bool
	allowSMTP   bool
	maxSessions int
	resume      time.Duration
	resumeKB    int
	sessionKB   int
	totalMB     int
	quicSender  string
	experiments string
	// labAllowPrivate lets Rome flows reach private and own addresses: the field lab's origin runs in the relay's
	// network namespace. Only builds with the fieldlab tag register its flag (flags_rome_lab.go).
	labAllowPrivate bool
}

// romeLabRegister registers the field lab's Rome flags; nil outside fieldlab builds.
var romeLabRegister func(fs *flag.FlagSet, o *romeFlags)

func (o *romeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.users, "rome-users", "", "with -https3: serve Cuven Rome for the users in this file (one \"<key id> <public key> [options]\" per line); SIGHUP reloads it")
	fs.StringVar(&o.exit4, "rome-exit4", "", "IPv4 source address of Rome flows (entrance and exit separation); empty: the system's choice")
	fs.StringVar(&o.exit6, "rome-exit6", "", "IPv6 source address of Rome flows; empty: the system's choice")
	fs.IntVar(&o.turboMbps, "rome-turbo-max-mbps", 0, "highest Rome turbo (fixed-rate) downlink a user may be granted, Mbit/s; 0 offers no turbo. Turbo is detectable and unfair to other traffic")
	fs.BoolVar(&o.earlyData, "rome-0rtt", false, "accept Rome ticket logins in QUIC 0-RTT data (single-use tickets; the TLS ticket key stays in memory)")
	fs.BoolVar(&o.allowSMTP, "rome-allow-smtp", false, "let Rome flows reach TCP port 25")
	fs.IntVar(&o.maxSessions, "rome-max-sessions", 4096, "Rome sessions of all users together")
	fs.DurationVar(&o.resume, "rome-resume-grace", 30*time.Second, "how long a Rome session whose connection was lost keeps its flows for the client to resume (0: no resumption, at most 2m)")
	fs.IntVar(&o.resumeKB, "rome-resume-buffer-kb", 8192, "KiB of a Rome TCP flow's downlink the server keeps until the client acknowledges them, per flow; a flow with more than this unacknowledged goes on at full speed but cannot be resumed (64 to 65536). A flow stays resumable whatever its speed and its reader when this is at least the client's stream receive window plus what it acknowledges late")
	fs.IntVar(&o.sessionKB, "rome-resume-session-kb", 0, "KiB of resume buffers of one Rome session's flows together (at least -rome-resume-buffer-kb, at most 1048576); 0: 8192 or -rome-resume-buffer-kb, the larger")
	fs.IntVar(&o.totalMB, "rome-resume-total-mb", 0, "MiB of downlink data all Rome sessions together keep for resumption (16 to 65536); 0: an eighth of the host's memory (a quarter of GOMEMLIMIT when set), 16 to 256, and at least one session's. The allocations holding it add some more")
	fs.StringVar(&o.quicSender, "rome-quic-cc", "losstol", "QUIC sender of Rome connections in default mode: losstol (the default: bbrq that paces the path's random loss back, capped at 25 %), bbrq (BBRv1 with QUICHE's PROBE_RTT at 0.75 of the BDP), bbr1 (BBRv1 as Hysteria 2 has it) or newreno; Cuven Solomon's connections keep -quic-cc")
	fs.StringVar(&o.experiments, "rome-exp", "", "comma-separated Cuven Rome switches (core/rome/exp): research experiments, off unless named; name=off or builtin=off turns built-in ones off (lab only)")
	if romeLabRegister != nil {
		romeLabRegister(fs, o)
	}
}

// server returns the Rome server the flags describe, or nil without -rome-users.
func (o *romeFlags) server(https bool) (*cuventransport.RomeServer, error) {
	if o.users == "" {
		if o.exit4 != "" || o.exit6 != "" || o.turboMbps != 0 || o.earlyData || o.allowSMTP {
			return nil, errors.New("the -rome-* flags require -rome-users")
		}
		return nil, nil
	}
	if !https {
		return nil, errors.New("-rome-users requires -https3")
	}
	if o.turboMbps < 0 || o.turboMbps > 100_000 {
		return nil, errors.New("-rome-turbo-max-mbps must be between 0 and 100000")
	}
	if o.maxSessions < 1 || o.maxSessions > 1_000_000 {
		return nil, errors.New("-rome-max-sessions must be between 1 and 1000000")
	}
	if o.resume < 0 || o.resume > 2*time.Minute {
		return nil, errors.New("-rome-resume-grace must be between 0 and 2m")
	}
	if o.resumeKB < 64 || o.resumeKB > 65536 {
		return nil, errors.New("-rome-resume-buffer-kb must be between 64 and 65536")
	}
	if o.sessionKB == 0 {
		o.sessionKB = max(32768, o.resumeKB)
	}
	if o.sessionKB < o.resumeKB || o.sessionKB > 1<<20 {
		return nil, errors.New("-rome-resume-session-kb must be between -rome-resume-buffer-kb and 1048576")
	}
	// 0 stays 0: NewRomeServer sizes the total for the host (romeTotalBufferFor).
	if o.totalMB != 0 && (o.totalMB < 16 || o.totalMB > 65536 || o.totalMB<<10 < o.sessionKB) {
		return nil, errors.New("-rome-resume-total-mb must be between 16 and 65536 and hold -rome-resume-session-kb")
	}
	if !romecc.Valid(o.quicSender) {
		return nil, errors.New("-rome-quic-cc must be " + romecc.Names)
	}
	exp.Set(o.experiments)
	cuventransport.RomeProcessExperiments() // gc-relay (rome_cost.go)
	opts := cuventransport.RomeOptions{
		ResumeBuffer: o.resumeKB << 10, ResumeSessionBuffer: o.sessionKB << 10, ResumeTotalBuffer: o.totalMB << 20,
		QUICSender: o.quicSender,
		UsersFile:  o.users, AllowSMTP: o.allowSMTP, EarlyData: o.earlyData, MaxSessions: o.maxSessions,
		TurboMaxRate: uint64(o.turboMbps) * 1_000_000 / 8, ResumeGrace: o.resume, AllowPrivate: o.labAllowPrivate,
	}
	if o.exit4 != "" {
		addr, err := netip.ParseAddr(o.exit4)
		if err != nil || !addr.Is4() {
			return nil, errors.New("-rome-exit4 must be an IPv4 address")
		}
		opts.Exit4 = addr
	}
	if o.exit6 != "" {
		addr, err := netip.ParseAddr(o.exit6)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
			return nil, errors.New("-rome-exit6 must be an IPv6 address")
		}
		opts.Exit6 = addr
	}
	return cuventransport.NewRomeServer(opts)
}

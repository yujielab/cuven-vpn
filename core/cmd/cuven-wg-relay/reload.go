package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// reloadStatusName is the reload status file in $STATE_DIRECTORY (§7.3).
const reloadStatusName = "reload-status"

// keyReloader loads the relay's key files again and swaps them into the
// running relay: on SIGHUP and after every registration (§7.3; C A2, A3).
type keyReloader struct {
	// mu is held across reading, parsing, both Replace calls and the status
	// write, so a reload that starts later always applies files at least
	// as new as an earlier one.
	mu         sync.Mutex
	generation uint64

	sources keySources
	ring    *cuventransport.KeyRing
	router  *cuvenenroll.Router        // nil without -enroll-key-file.
	rome    *cuventransport.RomeServer // nil without -rome-users.
	// statusPath is the reload status file, or "" to write none.
	statusPath string
	logf       func(format string, args ...any)
	// afterRead runs once the files are read; tests block in it.
	afterRead func()
}

func newKeyReloader(sources keySources, ring *cuventransport.KeyRing, statusPath string) *keyReloader {
	return &keyReloader{sources: sources, ring: ring, statusPath: statusPath, logf: log.Printf}
}

// reloadStatusPath returns the status file in the first directory of
// $STATE_DIRECTORY, or "" when it is unset.
func reloadStatusPath(stateDirectory string) string {
	dir, _, _ := strings.Cut(stateDirectory, ":")
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, reloadStatusName)
}

// started records the keys the relay started with in the status file.
func (r *keyReloader) started(set keySet) {
	r.mu.Lock()
	defer r.mu.Unlock()
	romeDigest := ""
	if r.rome != nil {
		romeDigest = r.rome.UsersDigest()
	}
	r.writeStatus(set, romeDigest, "")
}

// reload reads the key files, the environment key, the credential and the
// Rome users file again and swaps them in. On error it keeps the previous
// keys and users.
func (r *keyReloader) reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	set, err := loadRelayKeys(r.sources)
	defer set.clear()
	var users *cuventransport.RomeUsers
	romeDigest := ""
	if r.rome != nil {
		var romeErr error
		users, romeDigest, romeErr = r.rome.LoadUsers()
		if err == nil && romeErr != nil {
			stage := stageParse
			if errors.Is(romeErr, cuventransport.ErrRomeUsersUnreadable) {
				stage = stageRead
			}
			err = stageError(stage, fmt.Errorf("-rome-users: %w", romeErr))
		}
	}
	if r.afterRead != nil {
		r.afterRead()
	}
	if err != nil {
		r.writeStatus(set, romeDigest, stageOf(err))
		r.logf("reload failed: %s; keeping %s", stageOf(err), r.describe(r.ring.Len(), r.codes()))
		return err
	}
	// loadRelayKeys checked every limit, so neither Replace fails.
	if _, _, err := r.ring.Replace(set.relay); err != nil {
		r.writeStatus(set, romeDigest, stageLimit)
		r.logf("reload failed: %s; keeping %s", stageLimit, r.describe(r.ring.Len(), r.codes()))
		return err
	}
	if r.router != nil {
		if err := r.router.Replace(set.enroll); err != nil {
			r.writeStatus(set, romeDigest, stageLimit)
			r.logf("reload failed: %s; keeping %d enrollment code(s)", stageLimit, r.codes())
			return err
		}
	}
	if users != nil {
		r.rome.ApplyUsers(users)
	}
	r.generation++
	r.writeStatus(set, romeDigest, "")
	r.logf("reloaded %s", r.describe(len(set.relay), len(set.enroll)))
	return nil
}

// describe counts the keys and codes, and the Rome users in use, for the log.
func (r *keyReloader) describe(keys, codes int) string {
	if r.rome == nil {
		return fmt.Sprintf("%d relay key(s) and %d enrollment code(s)", keys, codes)
	}
	return fmt.Sprintf("%d relay key(s), %d enrollment code(s) and %d Rome user(s)", keys, codes, r.rome.Users())
}

func (r *keyReloader) codes() int {
	if r.router == nil {
		return 0
	}
	return r.router.Len()
}

// serveHangups reloads on every SIGHUP until ctx ends. The signal channel
// holds one signal, so signals that arrive during a reload are coalesced.
func (r *keyReloader) serveHangups(ctx context.Context, signals <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			_ = r.reload()
		}
	}
}

// writeStatus rewrites the status file atomically with the outcome of a
// load: the digests of the files and the counts, or the failed stage. With
// Rome the line also holds the digest of the Rome users file (romeDigest)
// and, on success, the number of Rome users.
func (r *keyReloader) writeStatus(set keySet, romeDigest, failedStage string) {
	if r.statusPath == "" {
		return
	}
	files := fmt.Sprintf("relay-keys=%s enroll-keys=%s", set.relayDigest, set.enrollDigest)
	counts := fmt.Sprintf("keys=%d codes=%d", len(set.relay), len(set.enroll))
	if r.rome != nil {
		files += " rome-users=" + romeDigest
		counts += fmt.Sprintf(" users=%d", r.rome.Users())
	}
	line := fmt.Sprintf("v=1 gen=%d result=ok %s %s\n", r.generation, files, counts)
	if failedStage != "" {
		line = fmt.Sprintf("v=1 gen=%d result=failed %s stage=%s\n", r.generation, files, failedStage)
	}
	if err := writeFileAtomic(r.statusPath, []byte(line)); err != nil {
		r.logf("cannot write the reload status: %v", err)
	}
}

// writeFileAtomic replaces path with data through a temporary file in the
// same directory.
func writeFileAtomic(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := file.Name()
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}

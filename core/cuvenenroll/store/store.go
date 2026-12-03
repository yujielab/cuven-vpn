package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The files of the server state, relative to the root (§9.1).
const (
	relCodes      = "etc/cuven/codes"
	relEnrollKeys = "etc/cuven/enroll-keys"
	relRelayKeys  = "etc/cuven/relay-keys"
	relClients    = "etc/cuven/clients"
	relRevoked    = "etc/cuven/revoked"
	relLock       = "etc/cuven/lock"
	relTxnDir     = "etc/cuven/.txn"
	relWGTxnDir   = "etc/wireguard/.cuven-txn"
	relConf       = "etc/wireguard/wg-cuven.conf"
	relPasswd     = "etc/passwd"
	relGroup      = "etc/group"
	relManifest   = relTxnDir + "/manifest"
)

// RelayUser is the user and group the relay runs as.
const RelayUser = "cuven-relay"

// Paths locates the server state below Root.
type Paths struct{ Root string } // "" = "/"; every path is Root-prefixed

func (p Paths) path(rel string) string {
	root := p.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, rel)
}

// Lock returns the path of the lock file.
func (p Paths) Lock() string { return p.path(relLock) }

// Store reads and changes the server state.
type Store struct {
	paths Paths
	wg    WireGuard
	now   func() time.Time
	rand  io.Reader
	// lenient ignores failed chowns: with a root directory the tests run
	// without privileges.
	lenient bool
	// fault, if set, can fail a step of a transaction: "write <file>",
	// "apply" or "commit" (tests only).
	fault func(step string) error
}

// Open returns a Store for the state below p. now nil means time.Now.
func Open(p Paths, wg WireGuard, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{paths: p, wg: wg, now: now, rand: rand.Reader, lenient: p.Root != ""}
}

// ErrLocked means that another change holds the lock.
var ErrLocked = errors.New("another change to the Cuven configuration is in progress")

// Lock takes the lock /etc/cuven/lock, trying every 50 ms for at most wait.
// The returned function releases it.
func (s *Store) Lock(ctx context.Context, wait time.Duration) (unlock func(), err error) {
	file, err := os.OpenFile(s.paths.Lock(), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { file.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) || ctx.Err() != nil {
			file.Close()
			return nil, ErrLocked
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// CheckLockFD verifies that the descriptor fd refers to /etc/cuven/lock by
// comparing device and inode, before the caller's lock is trusted.
func (s *Store) CheckLockFD(fd int) error {
	var got, want syscall.Stat_t
	if err := syscall.Fstat(fd, &got); err != nil {
		return fmt.Errorf("-lock-fd %d is not an open descriptor", fd)
	}
	if err := syscall.Stat(s.paths.Lock(), &want); err != nil {
		return fmt.Errorf("cannot read %s", s.paths.Lock())
	}
	if uint64(got.Dev) != uint64(want.Dev) || uint64(got.Ino) != uint64(want.Ino) {
		return fmt.Errorf("-lock-fd %d is not %s", fd, s.paths.Lock())
	}
	return nil
}

// lookupID returns the numeric id of name in an /etc/passwd or /etc/group
// format file, parsed in pure Go.
func lookupID(path, name string) (int, bool) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) >= 3 && fields[0] == name {
			id, err := strconv.Atoi(fields[2])
			return id, err == nil && id >= 0
		}
	}
	return 0, false
}

// RelayUID returns the uid of the user cuven-relay from /etc/passwd.
func (p Paths) RelayUID() (int, bool) { return lookupID(p.path(relPasswd), RelayUser) }

// relayGID returns the gid of the group cuven-relay, or 0.
func (s *Store) relayGID() int {
	gid, _ := lookupID(s.paths.path(relGroup), RelayUser)
	return gid
}

// defaultMeta is the mode and owner of a file that does not exist yet.
func (s *Store) defaultMeta(rel string) fileMeta {
	switch rel {
	case relRelayKeys, relEnrollKeys:
		return fileMeta{mode: 0o640, gid: s.relayGID()}
	}
	return fileMeta{mode: 0o600}
}

// readFile returns the content and metadata of a file; a missing file is
// empty with the default metadata unless required.
func (s *Store) readFile(rel string, required bool) ([]byte, fileMeta, error) {
	path := s.paths.path(rel)
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return nil, s.defaultMeta(rel), nil
	}
	if err != nil {
		return nil, fileMeta{}, fmt.Errorf("cannot read %s", filepath.Base(path))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fileMeta{}, fmt.Errorf("%s is not a regular file", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return nil, fileMeta{}, fmt.Errorf("cannot read %s", filepath.Base(path))
	}
	return data, statMeta(info), nil
}

// state is the parsed server state.
type state struct {
	conf       *wgConf
	codes      []*code
	clients    *clientsFile
	relayKeys  *keyFile
	enrollKeys *keyFile
	revoked    []tombstone
	meta       map[string]fileMeta
}

// load reads and strictly parses every file before anything is written.
func (s *Store) load() (*state, error) {
	st := &state{meta: map[string]fileMeta{}}
	read := func(rel string, required bool) ([]byte, error) {
		data, meta, err := s.readFile(rel, required)
		st.meta[rel] = meta
		return data, err
	}
	data, err := read(relConf, true)
	if err == nil {
		st.conf, err = parseConf(data)
	}
	if err == nil {
		if data, err = read(relCodes, false); err == nil {
			st.codes, err = parseCodes(data)
		}
	}
	if err == nil {
		if data, err = read(relClients, false); err == nil {
			st.clients, err = parseClients(data)
		}
	}
	if err == nil {
		if data, err = read(relRelayKeys, false); err == nil {
			st.relayKeys, err = parseKeyFile("relay-keys", relayKeysHeader, data)
		}
	}
	if err == nil {
		if data, err = read(relEnrollKeys, false); err == nil {
			st.enrollKeys, err = parseKeyFile("enroll-keys", enrollKeysHeader, data)
		}
	}
	if err == nil {
		if data, err = read(relRevoked, false); err == nil {
			st.revoked, err = parseRevoked(data)
		}
	}
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (st *state) codeByName(name string) *code {
	for _, c := range st.codes {
		if c.name == name {
			return c
		}
	}
	return nil
}

// nameUsed reports whether name is a code, a client or the code of a device:
// codes and clients share one namespace.
func (st *state) nameUsed(name string) bool {
	if st.codeByName(name) != nil || st.clients.byName(name) != nil {
		return true
	}
	for _, c := range st.clients.rows {
		if c.code == name {
			return true
		}
	}
	return false
}

func (st *state) tombstones(codeName string) int {
	n := 0
	for _, t := range st.revoked {
		if t.code == codeName {
			n++
		}
	}
	return n
}

// ---- transactions (§9.3) ----------------------------------------------------

// txnTargets are the files a transaction may change, with the directory of
// their backups. The server private key never leaves /etc/wireguard.
var txnTargets = map[string]string{
	relCodes:      relTxnDir,
	relEnrollKeys: relTxnDir,
	relRelayKeys:  relTxnDir,
	relClients:    relTxnDir,
	relRevoked:    relTxnDir,
	relConf:       relWGTxnDir,
}

type txnTarget struct {
	rel     string
	backup  string // relative path of the backup
	existed bool
	meta    fileMeta
}

type txn struct {
	s       *Store
	targets []txnTarget
}

const manifestHeader = "# Cuven Solomon transaction manifest v1"

// rollbackTimeout bounds the rollback of a failed change, which runs on a
// context of its own. With the helper's 15 s deadline it stays within the
// helper unit's RuntimeMaxSec=20.
const rollbackTimeout = 4 * time.Second

func (s *Store) step(name string) error {
	if s.fault != nil {
		return s.fault(name)
	}
	return nil
}

// begin backs up every target beside its original, then writes the
// manifest. No target is written before the manifest exists.
func (s *Store) begin(ctx context.Context, rels ...string) (*txn, error) {
	if _, err := s.Recover(ctx); err != nil {
		return nil, err
	}
	t := &txn{s: s}
	var manifest bytes.Buffer
	manifest.WriteString(manifestHeader + "\n")
	for _, rel := range rels {
		dir, ok := txnTargets[rel]
		if !ok {
			return nil, fmt.Errorf("%s cannot be part of a change", rel)
		}
		if err := os.Mkdir(s.paths.path(dir), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("cannot create %s", filepath.Base(dir))
		}
		target := txnTarget{rel: rel, backup: dir + "/" + filepath.Base(rel)}
		data, meta, err := s.readFile(rel, false)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(s.paths.path(rel)); err == nil {
			target.existed = true
		}
		target.meta = meta
		if err := writeAtomic(s.paths.path(target.backup), data, fileMeta{mode: 0o600}, s.lenient); err != nil {
			return nil, fmt.Errorf("cannot back up %s", filepath.Base(rel))
		}
		existed := 0
		if target.existed {
			existed = 1
		}
		fmt.Fprintf(&manifest, "%d\t%04o\t%d\t%d\t%s\t%s\n", existed, uint32(meta.mode), meta.uid, meta.gid, rel, target.backup)
		t.targets = append(t.targets, target)
	}
	if err := writeAtomic(s.paths.path(relManifest), manifest.Bytes(), fileMeta{mode: 0o600}, s.lenient); err != nil {
		s.cleanup()
		return nil, errors.New("cannot write the transaction manifest")
	}
	return t, nil
}

func (t *txn) target(rel string) (txnTarget, bool) {
	for _, target := range t.targets {
		if target.rel == rel {
			return target, true
		}
	}
	return txnTarget{}, false
}

// write replaces a target with data, keeping its mode and owner.
func (t *txn) write(rel string, data []byte) error {
	target, ok := t.target(rel)
	if !ok {
		return fmt.Errorf("%s is not part of the change", rel)
	}
	if err := t.s.step("write " + filepath.Base(rel)); err != nil {
		return err
	}
	if err := writeAtomic(t.s.paths.path(rel), data, target.meta, t.s.lenient); err != nil {
		return fmt.Errorf("cannot write %s", filepath.Base(rel))
	}
	return nil
}

// apply makes a running interface equal to the configuration file.
func (t *txn) apply(ctx context.Context) error {
	if err := t.s.step("apply"); err != nil {
		return err
	}
	return t.s.syncConf(ctx)
}

func (s *Store) syncConf(ctx context.Context) error {
	up, err := s.wg.Up(ctx)
	if err != nil || !up {
		return err
	}
	data, _, err := s.readFile(relConf, true)
	if err != nil {
		return err
	}
	stripped := stripConf(data)
	defer clear(stripped)
	defer clear(data)
	// Rotated pre-shared keys (DESIGN15 I12b, pq.go) live only in the kernel; syncconf would reset them.
	return s.keepRotated(ctx, func() error { return s.wg.SyncConf(ctx, stripped) })
}

// commit ends the transaction: the manifest goes first, then the backups.
func (t *txn) commit() error {
	if err := t.s.step("commit"); err != nil {
		return err
	}
	if err := os.Remove(t.s.paths.path(relManifest)); err != nil {
		return errors.New("cannot remove the transaction manifest")
	}
	_ = syncDir(t.s.paths.path(relTxnDir))
	t.s.cleanup()
	return nil
}

// rollback restores every target and the interface.
func (t *txn) rollback(ctx context.Context) error {
	return t.s.restore(ctx, t.targets)
}

func (s *Store) restore(ctx context.Context, targets []txnTarget) error {
	conf := false
	for _, target := range targets {
		path := s.paths.path(target.rel)
		if !target.existed {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("cannot restore %s", filepath.Base(path))
			}
			continue
		}
		data, _, err := s.readFile(target.backup, true)
		if err != nil {
			return err
		}
		err = writeAtomic(path, data, target.meta, s.lenient)
		clear(data)
		if err != nil {
			return fmt.Errorf("cannot restore %s", filepath.Base(path))
		}
		conf = conf || target.rel == relConf
	}
	if conf {
		if err := s.syncConf(ctx); err != nil {
			return err
		}
	}
	if err := os.Remove(s.paths.path(relManifest)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("cannot remove the transaction manifest")
	}
	_ = syncDir(s.paths.path(relTxnDir))
	s.cleanup()
	return nil
}

// cleanup overwrites and removes the backups and both backup directories.
func (s *Store) cleanup() {
	for _, dir := range []string{relTxnDir, relWGTxnDir} {
		path := s.paths.path(dir)
		entries, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			_ = removeSecret(filepath.Join(path, entry.Name()))
		}
		_ = os.Remove(path)
	}
}

// Recover finishes an interrupted change: with a manifest, every target is
// restored from its backup; without one, leftover backups are removed, since
// no target was written before the manifest existed.
func (s *Store) Recover(ctx context.Context) (recovered bool, err error) {
	data, err := os.ReadFile(s.paths.path(relManifest))
	if errors.Is(err, fs.ErrNotExist) {
		s.cleanup()
		return false, nil
	}
	if err != nil {
		return false, errors.New("cannot read the transaction manifest")
	}
	targets, err := parseManifest(data)
	if err != nil {
		return false, err
	}
	if err := s.restore(ctx, targets); err != nil {
		return false, err
	}
	return true, nil
}

func parseManifest(data []byte) ([]txnTarget, error) {
	list := lines(data)
	if len(list) == 0 || list[0] != manifestHeader {
		return nil, errors.New("invalid transaction manifest")
	}
	var targets []txnTarget
	for _, line := range list[1:] {
		fields := strings.Split(line, "\t")
		if len(fields) != 6 {
			return nil, errors.New("invalid transaction manifest")
		}
		mode, errMode := strconv.ParseUint(fields[1], 8, 32)
		uid, errUID := strconv.Atoi(fields[2])
		gid, errGID := strconv.Atoi(fields[3])
		dir, ok := txnTargets[fields[4]]
		if errMode != nil || errUID != nil || errGID != nil || !ok || mode > 0o777 ||
			fields[5] != dir+"/"+filepath.Base(fields[4]) || (fields[0] != "0" && fields[0] != "1") {
			return nil, errors.New("invalid transaction manifest")
		}
		targets = append(targets, txnTarget{
			rel: fields[4], backup: fields[5], existed: fields[0] == "1",
			meta: fileMeta{mode: fs.FileMode(mode), uid: uid, gid: gid},
		})
	}
	return targets, nil
}

// change writes files in one transaction, applies the configuration to the
// interface when it changed and commits; on an error it rolls back.
func (s *Store) change(ctx context.Context, files map[string][]byte) error {
	rels := make([]string, 0, len(files))
	for _, rel := range []string{relConf, relRelayKeys, relEnrollKeys, relClients, relCodes, relRevoked} {
		if _, ok := files[rel]; ok {
			rels = append(rels, rel)
		}
	}
	t, err := s.begin(ctx, rels...)
	if err != nil {
		return err
	}
	err = func() error {
		for _, rel := range rels {
			if err := t.write(rel, files[rel]); err != nil {
				return err
			}
		}
		if _, ok := files[relConf]; ok {
			if err := t.apply(ctx); err != nil {
				return err
			}
		}
		// A change that ran out of time is not committed: its caller has
		// given up on it.
		if err := ctx.Err(); err != nil {
			return err
		}
		return t.commit()
	}()
	if err != nil {
		// The rollback has its own deadline, so that it brings the interface
		// back even when the change failed because its context ended.
		rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		if rollbackErr := t.rollback(rollbackCtx); rollbackErr != nil {
			return fmt.Errorf("%v; the rollback failed as well: %v", err, rollbackErr)
		}
		return err
	}
	return nil
}

package store

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// fileMeta is the mode and owner of a file.
type fileMeta struct {
	mode     fs.FileMode
	uid, gid int
}

func statMeta(info fs.FileInfo) fileMeta {
	meta := fileMeta{mode: info.Mode().Perm()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.uid, meta.gid = int(st.Uid), int(st.Gid)
	}
	return meta
}

const tempAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// writeAtomic replaces path with data (§9.2): a temporary file
// ".<base>.XXXXXX" in the same directory, created with O_EXCL and mode 0600,
// is written, synced, given its mode and owner, closed and renamed over path,
// and the directory is synced. Readers see the old or the new file. With
// lenient, a failed chown is ignored (tests that do not run as root).
func writeAtomic(path string, data []byte, meta fileMeta, lenient bool) error {
	dir, base := filepath.Split(path)
	var file *os.File
	var err error
	for range 100 {
		var suffix [6]byte
		if _, err = rand.Read(suffix[:]); err != nil {
			return err
		}
		for i := range suffix {
			suffix[i] = tempAlphabet[int(suffix[i])%len(tempAlphabet)]
		}
		file, err = os.OpenFile(filepath.Join(dir, "."+base+"."+string(suffix[:])), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return err
	}
	temporary := file.Name()
	if err := fillFile(file, data, meta, lenient); err != nil {
		file.Close()
		os.Remove(temporary)
		return err
	}
	if err := file.Close(); err != nil {
		os.Remove(temporary)
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		os.Remove(temporary)
		return err
	}
	return syncDir(dir)
}

func fillFile(file *os.File, data []byte, meta fileMeta, lenient bool) error {
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Chmod(meta.mode); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if current := statMeta(info); current.uid != meta.uid || current.gid != meta.gid {
		if err := file.Chown(meta.uid, meta.gid); err != nil && !lenient {
			return err
		}
	}
	return nil
}

func syncDir(dir string) error {
	if dir == "" {
		dir = "."
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// removeSecret overwrites a file with zeros before it unlinks it. On
// journaling or copy-on-write file systems this is best effort.
func removeSecret(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		if file, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = file.Write(make([]byte, info.Size()))
			_ = file.Sync()
			file.Close()
		}
	}
	return os.Remove(path)
}

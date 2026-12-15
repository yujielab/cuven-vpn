package cuventransport

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// cc-resume off (the default): an admitted connection is not armed (a nil connection would be dereferenced). The
// memory's key separates Rome users from Solomon's client keys.
func TestRomeResumeSwitch(t *testing.T) {
	t.Cleanup(func() { exp.Set("") })
	s := &RomeServer{}
	u := &romeUser{}
	u.id[0] = 7
	rc := &romeConn{session: &romeSession{user: u}}
	s.armRomeResume(rc) // off: returns before touching rc.quic
	exp.Set("cc-resume")
	s.armRomeResume(rc) // on, but no QUIC connection (carrier T): nothing to arm
	if k := romeResumeKey(u); string(k[:10]) != "rome-user:" || k[10] != 7 {
		t.Fatalf("key %x", k)
	}
}

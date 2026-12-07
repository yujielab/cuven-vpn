package cuventransport

import "sort"

// romeMaxIDRanges bounds a session's used-flow-ID ranges. A client that numbers its flows upward (as ROME-v1's do)
// needs one range, a few while concurrent requests arrive out of order; each gap it leaves (a request lost with a
// dying connection) costs a range. At the bound the lowest gap is closed, its IDs counted as used: they are the
// oldest, so no request still in flight names them, and no ID is ever refused for the bound. A stream of sparse IDs
// so costs the server at most romeMaxIDRanges×16 bytes per session (64 KiB; up to ~80 KiB of slice capacity).
const romeMaxIDRanges = 4096

// romeIDs is the set of flow IDs a session has used (ROME-v1 §6.1: never reused), as sorted disjoint ranges merged
// when adjacent. The session's mu guards it.
type romeIDs struct {
	r [][2]uint64 // [first, last], sorted, disjoint and not adjacent
}

// index returns the first range whose last ID is at least id.
func (s *romeIDs) index(id uint64) int {
	return sort.Search(len(s.r), func(i int) bool { return s.r[i][1] >= id })
}

func (s *romeIDs) has(id uint64) bool {
	i := s.index(id)
	return i < len(s.r) && s.r[i][0] <= id
}

// add records id, which must not be in the set. Past romeMaxIDRanges it first closes the lowest gap (§6.1).
func (s *romeIDs) add(id uint64) {
	if len(s.r) >= romeMaxIDRanges {
		s.r[0][1] = s.r[1][1]
		s.r = append(s.r[:1], s.r[2:]...)
		if s.has(id) {
			return // id was in that gap: it counts as used now
		}
	}
	i := s.index(id)
	joinsNext := i < len(s.r) && s.r[i][0] == id+1
	joinsPrev := i > 0 && s.r[i-1][1]+1 == id
	switch {
	case joinsPrev && joinsNext:
		s.r[i-1][1] = s.r[i][1]
		s.r = append(s.r[:i], s.r[i+1:]...)
	case joinsPrev:
		s.r[i-1][1] = id
	case joinsNext:
		s.r[i][0] = id
	default:
		s.r = append(s.r, [2]uint64{})
		copy(s.r[i+1:], s.r[i:])
		s.r[i] = [2]uint64{id, id}
	}
}

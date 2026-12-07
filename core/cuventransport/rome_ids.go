package cuventransport

import "sort"

// romeMaxIDRanges bounds a session's used-flow-ID ranges. A client that numbers its flows upward (as ROME-v1's do)
// needs one range, a few while concurrent requests arrive out of order; each gap it leaves costs a range. Past the
// bound a flow ID that would start a new range is refused (429), so a stream of sparse IDs, even refused at once,
// costs the server at most romeMaxIDRanges×16 bytes per session.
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

// add records id, which must not be in the set. It reports false, recording nothing, when id would start a new range
// past romeMaxIDRanges.
func (s *romeIDs) add(id uint64) bool {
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
		if len(s.r) >= romeMaxIDRanges {
			return false
		}
		s.r = append(s.r, [2]uint64{})
		copy(s.r[i+1:], s.r[i:])
		s.r[i] = [2]uint64{id, id}
	}
	return true
}

package persona

import "slices"

// Clone returns a deep copy.
func (s *Spec) Clone() *Spec {
	c := *s
	c.TCP = s.TCP.clone()
	c.QUIC = s.QUIC.clone()
	c.Transport.Order = slices.Clone(s.Transport.Order)
	c.Transport.Opaque = slices.Clone(s.Transport.Opaque)
	c.H2.Settings = slices.Clone(s.H2.Settings)
	c.H2.PseudoHeaderOrder = slices.Clone(s.H2.PseudoHeaderOrder)
	c.PacketSizes = slices.Clone(s.PacketSizes)
	if s.Initial.Chaos != nil {
		chaos := *s.Initial.Chaos
		c.Initial.Chaos = &chaos
	}
	return &c
}

func (h Hello) clone() Hello {
	h.CipherSuites = slices.Clone(h.CipherSuites)
	ext := make([]Extension, len(h.Extensions))
	for i, e := range h.Extensions {
		e.Groups = slices.Clone(e.Groups)
		e.Algorithms = slices.Clone(e.Algorithms)
		e.Versions = slices.Clone(e.Versions)
		e.Protocols = slices.Clone(e.Protocols)
		e.Lengths = slices.Clone(e.Lengths)
		ext[i] = e
	}
	h.Extensions = ext
	return h
}

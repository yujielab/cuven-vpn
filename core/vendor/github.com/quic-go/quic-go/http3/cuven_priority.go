package http3

// Cuven: patch 57. SetPriority sets the request stream's send priority (quic.SendStream.SetPriority: urgency 0-7,
// lower first; incremental streams of one urgency share the connection round-robin). It is local scheduling only:
// nothing is sent to the peer. Cuven Rome's client orders its flows' uplinks with it (core/rome/sched).
func (s *RequestStream) SetPriority(urgency int8, incremental bool) {
	s.str.SetPriority(urgency, incremental)
}

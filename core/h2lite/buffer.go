package h2lite

import "sync"

// chunkSize is the unit of received DATA kept for a stream.
const chunkSize = 16 << 10

var chunkPool = sync.Pool{New: func() any { return new([chunkSize]byte) }}

// chunkBuffer holds a stream's received, unread DATA in pooled chunks, so memory follows what is unread rather than
// the largest window ever granted (the Network Extension's budget).
type chunkBuffer struct {
	chunks []*[chunkSize]byte
	head   int // read offset in chunks[0]
	tail   int // write offset in the last chunk
	size   int
}

func (b *chunkBuffer) Len() int { return b.size }

func (b *chunkBuffer) Write(p []byte) {
	for len(p) > 0 {
		if len(b.chunks) == 0 || b.tail == chunkSize {
			b.chunks = append(b.chunks, chunkPool.Get().(*[chunkSize]byte))
			b.tail = 0
		}
		n := copy(b.chunks[len(b.chunks)-1][b.tail:], p)
		b.tail += n
		b.size += n
		p = p[n:]
	}
}

func (b *chunkBuffer) Read(p []byte) int {
	read := 0
	for len(p) > 0 && b.size > 0 {
		end := chunkSize
		if len(b.chunks) == 1 {
			end = b.tail
		}
		n := copy(p, b.chunks[0][b.head:end])
		b.head += n
		b.size -= n
		read += n
		p = p[n:]
		if b.head == end {
			chunkPool.Put(b.chunks[0])
			b.chunks[0] = nil
			b.chunks = b.chunks[1:]
			b.head = 0
			if len(b.chunks) == 0 {
				b.chunks, b.tail = nil, 0
			}
		}
	}
	return read
}

// Reset returns every chunk to the pool.
func (b *chunkBuffer) Reset() {
	for _, c := range b.chunks {
		chunkPool.Put(c)
	}
	*b = chunkBuffer{}
}

package fec

// GF(2^8) arithmetic with the polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d) and generator 2, by tables: every
// operation is a fixed number of table lookups whatever the operands (no branches on secret-free data either way;
// the codec's data is ciphertext-to-be, not keys).

var (
	gfExp [512]byte // gfExp[i] = 2^i, doubled so a sum of two logs needs no reduction
	gfLog [256]byte // gfLog[x] for x ≠ 0
	// gfMul[c] is the multiplication table of the constant c: gfMul[c][x] = c·x. 64 KiB, shared by all codecs.
	gfMul [256][256]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < len(gfExp); i++ {
		gfExp[i] = gfExp[i-255]
	}
	for c := 1; c < 256; c++ {
		for v := 1; v < 256; v++ {
			gfMul[c][v] = gfExp[int(gfLog[c])+int(gfLog[v])]
		}
	}
}

// gfMulByte returns a·b.
func gfMulByte(a, b byte) byte { return gfMul[a][b] }

// gfInv returns 1/a for a ≠ 0 (0 for 0).
func gfInv(a byte) byte {
	if a == 0 {
		return 0
	}
	return gfExp[255-int(gfLog[a])]
}

// mulAdd sets dst[i] ^= c·src[i] for i < len(src); len(dst) ≥ len(src).
func mulAdd(dst, src []byte, c byte) {
	switch c {
	case 0:
		return
	case 1:
		dst = dst[:len(src)]
		for i, v := range src {
			dst[i] ^= v
		}
		return
	}
	t := &gfMul[c]
	dst = dst[:len(src)]
	for i, v := range src {
		dst[i] ^= t[v]
	}
}

// mulInPlace sets b[i] = c·b[i].
func mulInPlace(b []byte, c byte) {
	if c == 1 {
		return
	}
	t := &gfMul[c]
	for i, v := range b {
		b[i] = t[v]
	}
}

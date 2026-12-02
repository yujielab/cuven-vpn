package h2lite

import "errors"

// HPACK's Huffman code (RFC 7541 §5.2, Appendix B) is canonical: within a length, codes increase with the symbol, and
// each length starts after the last code of the shorter lengths. So the 257 code lengths below define the whole code;
// codes and the decoder are derived from them at init. TestHuffmanMatchesReference checks the result against x/net's
// table-driven implementation.

// huffmanLengths are the code lengths of symbols 0–255; EOS (symbol 256) is 30 bits.
var huffmanLengths = [256]uint8{
	13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
	28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
	6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
	5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
	13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
	15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
	6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
	20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
	24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
	22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
	21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
	26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
	19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
	20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
	26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
}

const huffmanEOSLength = 30

var (
	huffmanCodes [257]uint32
	// Canonical decoding: for each length, the first code and the index of its first symbol in huffmanSymbols.
	huffmanFirstCode  [huffmanEOSLength + 1]uint32
	huffmanFirstIndex [huffmanEOSLength + 1]int
	huffmanCount      [huffmanEOSLength + 1]int
	huffmanSymbols    [257]uint16
)

func init() {
	length := func(symbol int) int {
		if symbol == 256 {
			return huffmanEOSLength
		}
		return int(huffmanLengths[symbol])
	}
	for symbol := range 257 {
		huffmanCount[length(symbol)]++
	}
	code, index := uint32(0), 0
	for l := 1; l <= huffmanEOSLength; l++ {
		code <<= 1
		huffmanFirstCode[l], huffmanFirstIndex[l] = code, index
		for symbol := range 257 {
			if length(symbol) == l {
				huffmanCodes[symbol] = code
				huffmanSymbols[index] = uint16(symbol)
				code++
				index++
			}
		}
	}
}

// huffmanLength returns the encoded length of s in bytes.
func huffmanLength(s string) int {
	bits := 0
	for i := 0; i < len(s); i++ {
		bits += int(huffmanLengths[s[i]])
	}
	return (bits + 7) / 8
}

// appendHuffman appends the Huffman encoding of s, padded with the most significant bits of EOS (ones).
func appendHuffman(dst []byte, s string) []byte {
	var acc uint64
	bits := uint(0)
	for i := 0; i < len(s); i++ {
		l := uint(huffmanLengths[s[i]])
		acc = acc<<l | uint64(huffmanCodes[s[i]])
		bits += l
		for bits >= 8 {
			bits -= 8
			dst = append(dst, byte(acc>>bits))
		}
	}
	if bits > 0 {
		acc = acc<<(8-bits) | (1<<(8-bits) - 1)
		dst = append(dst, byte(acc))
	}
	return dst
}

var errHuffman = errors.New("h2lite: invalid Huffman-encoded string")

// appendHuffmanDecode decodes src and appends the result to dst; it fails if the decoded length would exceed limit.
// Per RFC 7541 §5.2, padding longer than 7 bits, padding that is not a prefix of EOS, and an EOS symbol are errors.
func appendHuffmanDecode(dst, src []byte, limit int) ([]byte, error) {
	code, l := uint32(0), 0
	ones := true // the bits since the last symbol are all ones (a prefix of EOS)
	for _, b := range src {
		for bit := 7; bit >= 0; bit-- {
			v := uint32(b>>uint(bit)) & 1
			code = code<<1 | v
			l++
			ones = ones && v == 1
			if l > huffmanEOSLength {
				return dst, errHuffman
			}
			offset := int(code) - int(huffmanFirstCode[l])
			if offset >= 0 && offset < huffmanCount[l] {
				symbol := huffmanSymbols[huffmanFirstIndex[l]+offset]
				if symbol == 256 {
					return dst, errHuffman
				}
				if len(dst) >= limit {
					return dst, errHeaderListTooLarge
				}
				dst = append(dst, byte(symbol))
				code, l, ones = 0, 0, true
			}
		}
	}
	if l > 7 || !ones {
		return dst, errHuffman
	}
	return dst, nil
}

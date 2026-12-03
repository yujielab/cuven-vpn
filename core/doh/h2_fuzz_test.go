package doh

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2/hpack"
)

// frame builds one HTTP/2 frame.
func frame(typ, flags byte, id uint32, payload []byte) []byte {
	return append(appendFrameHeader(nil, len(payload), typ, flags, id), payload...)
}

func headerBlock(fields ...string) []byte {
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for i := 0; i+1 < len(fields); i += 2 {
		_ = enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	return buf.Bytes()
}

// scripted runs a Session against a server that sends script and discards whatever the client writes, then runs one
// exchange. It returns the exchange's result.
func scripted(t testing.TB, script []byte, timeout time.Duration) (int, error) {
	return scriptedHold(t, script, timeout, timeout)
}

// scriptedHold keeps the server's side open for hold after the script.
func scriptedHold(t testing.TB, script []byte, hold, timeout time.Duration) (int, error) {
	client, server := net.Pipe()
	requested := make(chan struct{})
	go func() {
		// Read the preface and frames until the request's HEADERS, then discard the rest.
		preface := make([]byte, len(clientPreface))
		if _, err := io.ReadFull(server, preface); err != nil {
			close(requested)
			return
		}
		var head [frameHeaderLen]byte
		for {
			if _, err := io.ReadFull(server, head[:]); err != nil {
				close(requested)
				return
			}
			if _, err := io.CopyN(io.Discard, server, int64(head[0])<<16|int64(head[1])<<8|int64(head[2])); err != nil {
				close(requested)
				return
			}
			if head[3] == frameHeaders {
				break
			}
		}
		close(requested)
		_, _ = io.Copy(io.Discard, server)
	}()
	go func() {
		<-requested
		_, _ = server.Write(script)
		time.Sleep(hold)
		_ = server.Close()
	}()
	s, err := NewSession(client, "dns.test", "/dns-query")
	if err != nil {
		return 0, err
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	a, err := s.Exchange(ctx, query(1, 40), make([]byte, 0, 512))
	return len(a), err
}

func goodResponse(id uint32, body []byte) []byte {
	var b []byte
	b = append(b, frame(frameSettings, 0, 0, nil)...)
	b = append(b, frame(frameHeaders, flagEndHeaders, id, headerBlock(":status", "200", "content-type", "application/dns-message"))...)
	b = append(b, frame(frameData, flagEndStream, id, body)...)
	return b
}

func TestSessionScripted(t *testing.T) {
	n, err := scripted(t, goodResponse(1, []byte("answer")), time.Second)
	if err != nil || n != 6 {
		t.Fatalf("good: %d %v", n, err)
	}
	// Headers split over CONTINUATION, padded DATA, a PING and an unknown frame type in between.
	block := headerBlock(":status", "200", "content-type", "application/dns-message", "server", "x")
	var b []byte
	b = append(b, frame(frameSettings, 0, 0, nil)...)
	b = append(b, frame(0xfa, 0, 0, []byte{1, 2, 3})...)
	b = append(b, frame(framePing, 0, 0, make([]byte, 8))...)
	b = append(b, frame(frameHeaders, 0, 1, block[:3])...)
	b = append(b, frame(frameContinuation, flagEndHeaders, 1, block[3:])...)
	b = append(b, frame(frameData, flagPadded|flagEndStream, 1, append([]byte{2}, []byte("ab\x00\x00")...))...)
	if n, err := scripted(t, b, time.Second); err != nil || n != 2 {
		t.Fatalf("continuation and padding: %d %v", n, err)
	}
	// Protocol errors end the session; the exchange fails promptly.
	for name, script := range map[string][]byte{
		"push promise":         frame(framePushPromise, flagEndHeaders, 1, []byte{0, 0, 0, 2}),
		"frame too large":      append(appendFrameHeader(nil, defaultFrameSize+1, frameData, 0, 1), make([]byte, defaultFrameSize+1)...),
		"data on stream 0":     frame(frameData, 0, 0, []byte("x")),
		"interleaved headers":  append(frame(frameHeaders, 0, 1, block[:3]), frame(frameData, 0, 1, []byte("x"))...),
		"bad padding":          append(frame(frameHeaders, flagEndHeaders, 1, block), frame(frameData, flagPadded, 1, []byte{9, 1})...),
		"settings on a stream": frame(frameSettings, 0, 1, nil),
		"bad window update":    frame(frameWindowUpdate, 0, 0, []byte{0, 0, 0, 0}),
		"garbage hpack":        frame(frameHeaders, flagEndHeaders, 1, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}),
	} {
		start := time.Now()
		if _, err := scripted(t, script, 2*time.Second); err == nil {
			t.Errorf("%s: exchange succeeded", name)
		}
		if time.Since(start) > 1500*time.Millisecond {
			t.Errorf("%s: the session did not end promptly", name)
		}
	}
}

func FuzzSession(f *testing.F) {
	f.Add(goodResponse(1, []byte("answer")))
	block := headerBlock(":status", "200", "content-type", "application/dns-message")
	f.Add(append(frame(frameHeaders, 0, 1, block[:2]), frame(frameContinuation, flagEndHeaders|flagEndStream, 1, block[2:])...))
	f.Add(frame(frameGoAway, 0, 0, binary.BigEndian.AppendUint32(make([]byte, 4), 0)))
	f.Add(frame(frameRSTStream, 0, 1, []byte{0, 0, 0, 8}))
	f.Add(frame(frameSettings, 0, 0, []byte{0, 4, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1}))
	f.Fuzz(func(t *testing.T, script []byte) {
		n, err := scriptedHold(t, script, 0, time.Second)
		if err == nil && n > MaxMessage {
			t.Fatalf("answer of %d bytes", n)
		}
	})
}

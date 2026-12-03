package h2lite

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func FuzzFrameReader(f *testing.F) {
	f.Add(AppendSettings(nil, []Setting{{SettingInitialWindowSize, 1 << 20}}))
	f.Add(AppendData(nil, 1, []byte("hello"), true, 7))
	f.Add(AppendHeaders(nil, 1, []byte{0x82, 0x86}, false, 3, 16))
	f.Add(AppendGoAway(nil, 5, ErrCodeNo, []byte("bye")))
	f.Fuzz(func(t *testing.T, data []byte) {
		fr := NewFrameReader(bytes.NewReader(data), DefaultMaxFrameSize)
		for range 64 {
			frame, err := fr.ReadFrame()
			if err != nil {
				var ce ConnError
				var se StreamError
				if !errors.As(err, &ce) && !errors.As(err, &se) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("unexpected error type %T %v", err, err)
				}
				if errors.As(err, &ce) || !errors.As(err, &se) {
					return
				}
				continue
			}
			if frame.Length > DefaultMaxFrameSize || len(frame.Payload) > int(frame.Length) {
				t.Fatalf("frame %+v over its limits", frame)
			}
			if frame.Type == FrameSettings && !frame.Has(FlagAck) {
				frame.Settings()
			}
		}
	})
}

// serverFlight returns a valid server opening (SETTINGS) followed by a response HEADERS for stream 1.
func serverFlight() []byte {
	b := AppendSettings(nil, []Setting{{SettingMaxConcurrentStreams, 100}})
	block := NewEncoder(4096).AppendBlock(nil, []HeaderField{{Name: ":status", Value: "200"}})
	b = AppendHeaders(b, 1, block, false, 0, DefaultMaxFrameSize)
	return AppendData(b, 1, []byte("body"), true, 0)
}

// runHostile drives a client against a server that answers with script, and checks the client neither panics nor
// hangs.
func runHostile(t *testing.T, script []byte) {
	client, server := net.Pipe()
	defer server.Close()
	cc := NewClientConn(client, DefaultClientConfig(1<<20))
	defer cc.Close()
	go io.Copy(io.Discard, server) // the client's frames
	go func() {
		server.Write(script)
		time.Sleep(10 * time.Millisecond)
		server.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := cc.NewStream(ctx, Request{Method: "GET", Scheme: "https", Authority: "a.test", Path: "/", EndStream: true})
	if err != nil {
		return
	}
	if _, err := s.Response(ctx); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		io.Copy(io.Discard, s)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a body read hung after the server closed")
	}
}

func FuzzClientAgainstServer(f *testing.F) {
	f.Add(serverFlight())
	f.Add(append(serverFlight(), AppendPing(nil, false, [8]byte{1})...))
	f.Add(append(AppendSettings(nil, nil), AppendRSTStream(nil, 1, ErrCodeCancel)...))
	f.Fuzz(func(t *testing.T, script []byte) { runHostile(t, script) })
}

func TestClientRejectsFloods(t *testing.T) {
	// A CONTINUATION flood ends the connection, it does not grow memory.
	flood := AppendSettings(nil, nil)
	flood = AppendFrameHeader(flood, 1, FrameHeaders, 0, 1)
	flood = append(flood, 0x88)
	for range maxContinuations + 5 {
		flood = append(AppendFrameHeader(flood, 100, FrameContinuation, 0, 1), make([]byte, 100)...)
	}
	runHostile(t, flood)
	// Each malformed opening also just ends the connection.
	for _, script := range [][]byte{
		AppendPing(nil, false, [8]byte{}),                                                              // not SETTINGS first
		append(AppendSettings(nil, nil), AppendData(nil, 9, []byte("x"), false, 0)...),                 // DATA on an idle stream
		append(AppendSettings(nil, []Setting{{SettingEnablePush, 1}}), serverFlight()...),              // push from a server
		append(AppendSettings(nil, []Setting{{SettingInitialWindowSize, 1 << 31}}), serverFlight()...), // over 2^31-1
	} {
		runHostile(t, script)
	}
}

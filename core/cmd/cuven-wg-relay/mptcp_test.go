package main

import (
	"net"
	"testing"
)

// C32: the relay's TCP listeners never answer MPTCP (Go 1.24 on listens with it by default), as an ordinary web
// server does not: a client that offers it gets plain TCP.
func TestListenersRefuseMPTCP(t *testing.T) {
	for name, listen := range map[string]func() (net.Listener, error){
		"carrier": func() (net.Listener, error) { return listenTCP(t.Context(), "127.0.0.1:0") },
		"plain":   func() (net.Listener, error) { return listenPlainTCP("127.0.0.1:0") },
	} {
		listener, err := listen()
		if err != nil {
			t.Fatal(err)
		}
		var dialer net.Dialer
		dialer.SetMultipathTCP(true)
		client, err := dialer.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if mptcp, _ := server.(*net.TCPConn).MultipathTCP(); mptcp {
			t.Errorf("%s: the relay accepted an MPTCP connection", name)
		}
		client.Close()
		server.Close()
		listener.Close()
	}
}

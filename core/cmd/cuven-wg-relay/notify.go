package main

import (
	"errors"
	"net"
	"os"
	"strings"
)

// notifySocket is the environment variable that names systemd's notification
// socket for a Type=notify unit.
const notifySocket = "NOTIFY_SOCKET"

// sdNotify sends state, for example "READY=1", to the socket named by
// $NOTIFY_SOCKET: an absolute path or, with a leading "@", an abstract
// name. It does nothing when the variable is unset.
func sdNotify(state string) error {
	name := os.Getenv(notifySocket)
	if name == "" {
		return nil
	}
	if !strings.HasPrefix(name, "/") && !strings.HasPrefix(name, "@") {
		return errors.New(notifySocket + " must be an absolute path or an abstract socket name")
	}
	// Go maps a leading "@" to the abstract namespace.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}

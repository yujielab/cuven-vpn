//go:build !linux && !darwin && !ios

package leakcheck

import "errors"

func bind(uintptr, bool, int, string) error {
	return errors.New("leakcheck: binding to an interface is not supported here")
}

// CanBind is false where binding is not supported.
func CanBind(string, int) bool { return false }

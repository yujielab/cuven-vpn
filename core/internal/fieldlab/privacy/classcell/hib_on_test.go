//go:build fieldlab && advlab && tcpterm && linux && hibernate

package classcell

import "github.com/yujielab/cuven-vpn/core/wg"

// enableHibernation turns on R18 efficiency's idle hibernation prototype (claude/r18-fable-efficiency).
func enableHibernation() bool {
	wg.EnableHibernation(true)
	return true
}

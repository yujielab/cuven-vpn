//go:build fieldlab && advlab && tcpterm && linux && !hibernate

package classcell

// enableHibernation reports that this build has no idle hibernation (R18 efficiency's prototype is not merged).
func enableHibernation() bool { return false }

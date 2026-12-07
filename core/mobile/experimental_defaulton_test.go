package mobile

import (
	"strings"
	"testing"
)

// 快速恢复连接 is on by default in 标准, off with its opt-out id, and never in 高安全模式 or 智能模式.
func TestFastResumeDefaultOn(t *testing.T) {
	defer ExperimentalSet("", "", "")
	on := func(saved, conditions string) bool {
		return strings.Contains(","+ExperimentalSet(saved, "", conditions)+",", ","+experimentFastResume+",")
	}
	if !on("", "cuven,https3") {
		t.Fatal("not on by default in 标准")
	}
	if on(experimentFastResume+experimentOptOut, "cuven,https3") {
		t.Fatal("on despite its opt-out id")
	}
	if on("", "cuven,https3,high") || on("", "cuven,https3,smart") {
		t.Fatal("on in 高安全模式 or 智能模式")
	}
	if on("", "cuven,rawudp") {
		t.Fatal("on without the HTTPS/3 carrier")
	}
}

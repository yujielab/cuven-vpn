package chrometls

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Until the W6 gate, the shipping frameworks (core/mobile and the packages
// scripts/build-core.sh ships beside it, built for iOS) and the relay link
// neither Cuven's own TLS stack (stage B, behind the cuvenstageb tag)
// nor the adversary lab (advlab).
func TestShippingBuildLinksNoStageBNorAdvlab(t *testing.T) {
	if testing.Short() {
		t.Skip("runs go list")
	}
	for _, target := range []string{"", "ios/arm64"} {
		// Every framework scripts/build-core.sh ships, and the relay.
		cmd := exec.Command("go", "list", "-deps", "./mobile/...", "./mobileenroll", "./mobileexempt", "./mobilespeed",
			"./mobilemodules", "./cmd/cuven-wg-relay")
		cmd.Dir = ".."
		cmd.Env = os.Environ()
		if target != "" {
			goos, goarch, _ := strings.Cut(target, "/")
			cmd.Env = append(cmd.Env, "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=1")
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list %s: %v\n%s", target, err, out)
		}
		for _, pkg := range strings.Fields(string(out)) {
			if strings.Contains(pkg, "/third_party/cuventls") || strings.Contains(pkg, "/internal/advlab") {
				t.Fatalf("%s: a shipping package links %s", targetName(target), pkg)
			}
		}
	}
}

func targetName(target string) string {
	if target == "" {
		return "host"
	}
	return target
}

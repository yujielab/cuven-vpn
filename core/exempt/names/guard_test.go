package names

import (
	"fmt"
	"reflect"
	"testing"
)

func TestBuiltinGuardMatchesEmbeddedFiles(t *testing.T) {
	files := map[string][]byte{}
	for _, file := range ListFiles {
		content, err := data.ReadFile("data/" + file)
		if err != nil {
			t.Fatal(err)
		}
		files[file] = content
	}
	parsed, err := ParseLists(files)
	if err != nil {
		t.Fatal(err)
	}
	builtin := BuiltinLists()
	if !reflect.DeepEqual(parsed, builtin) {
		t.Fatal("ParseLists of the embedded files differs from BuiltinLists")
	}
	if len(builtin.Resolvers) == 0 || len(builtin.STUN) == 0 || len(builtin.IPEcho) == 0 || len(builtin.PathTenants) == 0 {
		t.Fatalf("built-in lists are incomplete: %+v", builtin)
	}
	// The built-in lists pass the validation a module's lists must pass.
	if _, err := NewGuard(builtin); err != nil {
		t.Fatalf("built-in lists fail validation: %v", err)
	}
	// The copy is the caller's.
	builtin.Resolvers[0] = "changed.example"
	if BuiltinLists().Resolvers[0] == "changed.example" {
		t.Fatal("BuiltinLists shares its slices")
	}

	delete(files, "stun.txt")
	if _, err := ParseLists(files); err == nil {
		t.Fatal("ParseLists accepted a missing file")
	}
	files["stun.txt"] = []byte("stun.example.net\n")
	files["extra.txt"] = []byte("x.example\n")
	if _, err := ParseLists(files); err == nil {
		t.Fatal("ParseLists accepted an unexpected file")
	}
}

func TestParseList(t *testing.T) {
	got := ParseList([]byte("# comment\n\n  DNS.Example.NET  \r\nstun.example.org\n#x\n"))
	if !reflect.DeepEqual(got, []string{"dns.example.net", "stun.example.org"}) {
		t.Fatalf("ParseList = %q", got)
	}
}

func TestNewGuardValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Lists){
		"uppercase":             func(l *Lists) { l.Resolvers = append(l.Resolvers, "DNS.example.net") },
		"underscore":            func(l *Lists) { l.STUN = append(l.STUN, "stun_1.example.net") },
		"empty label":           func(l *Lists) { l.IPEcho = append(l.IPEcho, "a..example.net") },
		"leading hyphen":        func(l *Lists) { l.Tenants = append(l.Tenants, "-x.example.net") },
		"star outside patterns": func(l *Lists) { l.Resolvers = append(l.Resolvers, "*.example.net") },
		"two stars in a label":  func(l *Lists) { l.PathTenants = append(l.PathTenants, "a*b*.example.net") },
		"dotted special":        func(l *Lists) { l.Special = append(l.Special, "home.example") },
		"single-label resolver": func(l *Lists) { l.Resolvers = append(l.Resolvers, "resolver") },
		"overlong name":         func(l *Lists) { l.WildcardIP = append(l.WildcardIP, fmt.Sprintf("%0250d.example", 0)) },
		"too many entries": func(l *Lists) {
			for i := range MaxListEntries + 1 {
				l.STUN = append(l.STUN, fmt.Sprintf("stun%d.example.net", i))
			}
		},
	} {
		l := BuiltinLists()
		mutate(&l)
		if _, err := NewGuard(l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	l := BuiltinLists()
	l.PathTenants = append(l.PathTenants, "bucket-*.cdn.example.net")
	if _, err := NewGuard(l); err != nil {
		t.Fatalf("a valid pattern was refused: %v", err)
	}
}

func TestUseGuard(t *testing.T) {
	t.Cleanup(func() { UseGuard(nil) })
	const resolver, tenant = "doh.example.net", "tenant-cloud.net"
	set := NewRuleSet([]Rule{{Domain: "example.net"}, {Domain: "bucket.tenant-cloud.net", Exact: true}})
	if Check(resolver, true, nil) != OK || IsCarvedOut(resolver) || !set.Match(resolver) {
		t.Fatal("the test names are already guarded")
	}
	l := BuiltinLists()
	l.Resolvers = append(l.Resolvers, resolver)
	l.Tenants = append(l.Tenants, tenant)
	g, err := NewGuard(l)
	if err != nil {
		t.Fatal(err)
	}
	if g.Check(resolver, true, nil) != ResolverHost || Check(resolver, true, nil) != OK {
		t.Fatal("a guard that is not in effect changed Check")
	}
	UseGuard(g)
	if Check(resolver, true, nil) != ResolverHost || !IsCarvedOut("a."+resolver) || set.Match(resolver) {
		t.Fatal("the guard in effect does not deny the new resolver")
	}
	if Check(tenant, false, nil) != MultiTenant || Main("x.bucket."+tenant) != "bucket."+tenant {
		t.Fatal("the guard in effect does not know the new tenant zone")
	}
	if Check("dns.google", true, nil) != ResolverHost {
		t.Fatal("a built-in resolver is no longer denied")
	}
	UseGuard(nil)
	if Check(resolver, true, nil) != OK || IsCarvedOut(resolver) || !set.Match(resolver) {
		t.Fatal("UseGuard(nil) did not restore the built-in lists")
	}
}

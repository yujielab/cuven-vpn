package main

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
)

// The list bundled with the app must match what the vendored modules say today.
func TestCheckedInLicensesAreCurrent(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go is not on PATH")
	}
	want, err := generate("../..")
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile("../../../ios/App/Resources/OpenSourceLicenses.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("ios/App/Resources/OpenSourceLicenses.json is out of date: run scripts/gen-licenses.sh")
	}
}

func TestClassify(t *testing.T) {
	const (
		mit    = "Permission is hereby granted, free of charge, to any person obtaining a copy\nof this software"
		apache = "Apache License\n Version 2.0, January 2004"
		bsd3   = "Redistribution and use in source and binary forms, with or without\nmodification... Neither the name of Google Inc. nor"
	)
	tests := []struct {
		name  string
		files []licenseFile
		want  string
	}{
		{"mit", []licenseFile{{Name: "LICENSE", Text: mit}}, "MIT"},
		{"apache with notice", []licenseFile{{Name: "LICENSE", Text: apache}, {Name: "NOTICE", Text: mit}}, "Apache-2.0"},
		{"bsd with patents", []licenseFile{{Name: "LICENSE", Text: bsd3}, {Name: "PATENTS", Text: "grant"}}, "BSD-3-Clause"},
		{"two kinds in one file", []licenseFile{{Name: "LICENSE", Text: mit + "\n" + apache}}, noAssertion},
		{"two kinds in two files", []licenseFile{{Name: "LICENSE", Text: mit}, {Name: "sub/LICENSE", Text: bsd3}}, noAssertion},
		{"unknown", []licenseFile{{Name: "LICENSE", Text: "All rights reserved."}}, noAssertion},
	}
	for _, test := range tests {
		if got := classify(test.files); got != test.want {
			t.Errorf("%s: classify = %s, want %s", test.name, got, test.want)
		}
	}
}

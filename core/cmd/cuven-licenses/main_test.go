package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// Every data file in the repository has one ledger row; nothing copyleft or non-commercial is committed or shipped.
func TestDataSourceLedger(t *testing.T) {
	var present []string
	for _, dir := range dataDirs {
		entries, err := os.ReadDir(filepath.Join("..", "..", "..", filepath.FromSlash(dir)))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && !strings.HasSuffix(e.Name(), ".go") {
				present = append(present, dir+"/"+e.Name())
			}
		}
	}
	if len(present) < 10 {
		t.Fatalf("found only %d data files", len(present))
	}
	for _, p := range ledgerProblems(present) {
		t.Error(p)
	}
}

func TestLedgerRefuses(t *testing.T) {
	saved := dataSources
	t.Cleanup(func() { dataSources = saved })
	for name, row := range map[string]dataSource{
		"gpl shipped":   {ID: "x", License: "GPL-3.0-only", Use: UseShipped, Notice: "n", Files: []string{"a"}},
		"nc committed":  {ID: "x", License: "CC-BY-NC-4.0", Use: UseShipped, Notice: "n", Files: []string{"a"}},
		"sa committed":  {ID: "x", License: "CC-BY-SA-4.0", Use: UseShipped, Notice: "n", Files: []string{"a"}},
		"private files": {ID: "x", License: "GPL-3.0-only", Use: UsePrivate, Files: []string{"a"}},
		"no notice":     {ID: "x", License: "MIT", Use: UseShipped, Files: []string{"a"}},
	} {
		dataSources = []dataSource{row}
		if len(ledgerProblems([]string{"a"})) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	dataSources = nil
	if len(ledgerProblems([]string{"core/exempt/clean/data/new.txt"})) == 0 {
		t.Error("a file without a row passed")
	}
}

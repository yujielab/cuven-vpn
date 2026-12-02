// Command cuven-licenses writes the list of open-source components that are compiled into the
// iOS app (the gomobile framework in the tunnel extension), with their license texts. The app
// shows it under 设置 › 开源许可. Run it through scripts/gen-licenses.sh; a test fails when the
// checked-in list is out of date.
//
// It uses the standard library only and reads nothing but the vendor directory, the Go
// toolchain's own LICENSE and PATENTS files and go.mod.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// mainModule is this repository's Go module; it is not a third-party component.
const mainModule = "github.com/yujielab/cuven-vpn/core"

// The packages gomobile links into the iOS frameworks: the bound packages (the tunnel's engine; the app's device
// enrollment, 例外网络 validator, relay speed test and module registry) and the gobind runtime.
var linkedPackages = []string{"./mobile", "./mobileenroll", "./mobileexempt", "./mobilespeed", "./mobilemodules", "golang.org/x/mobile/bind/seq"}

// noAssertion is the SPDX value for a component whose license could not be classified with
// certainty, for example when its files hold more than one license.
const noAssertion = "NOASSERTION"

type licenseFile struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type component struct {
	Module  string        `json:"module"`
	Name    string        `json:"name"`
	Version string        `json:"version"`
	License string        `json:"license"`
	Files   []licenseFile `json:"files"`
}

type licenseList struct {
	Components []component `json:"components"`
}

func main() {
	output := flag.String("o", "", "write the JSON list to this file instead of standard output")
	flag.Parse()
	data, err := generate(".")
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-licenses:", err)
		os.Exit(1)
	}
	if *output == "" {
		_, err = os.Stdout.Write(data)
	} else {
		err = os.WriteFile(*output, data, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-licenses:", err)
		os.Exit(1)
	}
}

// generate returns the license list for the Go module at moduleRoot (the core directory) as
// indented JSON: Go first, then every linked third-party module sorted by module path.
func generate(moduleRoot string) ([]byte, error) {
	root, err := filepath.Abs(moduleRoot)
	if err != nil {
		return nil, err
	}
	goComponent, err := goToolchain(root)
	if err != nil {
		return nil, err
	}
	modules, err := linkedModules(root)
	if err != nil {
		return nil, err
	}
	list := licenseList{Components: []component{goComponent}}
	paths := make([]string, 0, len(modules))
	for path := range modules {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		module := modules[path]
		files, err := moduleLicenseFiles(filepath.Join(root, "vendor", filepath.FromSlash(path)), module.dirs)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("%s: no license file in the vendor directory", path)
		}
		list.Components = append(list.Components, component{
			Module:  path,
			Name:    lastElement(path),
			Version: module.version,
			License: classify(files),
			Files:   files,
		})
	}

	list.Components = append(list.Components, dataNotices(modules)...)

	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(list); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

type linkedModule struct {
	version string
	// The package directories of this module that the framework links.
	dirs map[string]bool
}

// linkedModules lists the third-party modules of the packages the iOS framework links, with
// their package directories in the vendor tree.
func linkedModules(root string) (map[string]*linkedModule, error) {
	args := append([]string{
		"list", "-deps",
		"-f", "{{if not .Standard}}{{.Dir}}|{{with .Module}}{{.Path}}|{{.Version}}{{end}}{{end}}",
	}, linkedPackages...)
	command := exec.Command("go", args...)
	command.Dir = root
	command.Env = append(os.Environ(), "GOOS=ios", "GOARCH=arm64", "CGO_ENABLED=1", "GOFLAGS=-mod=vendor")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	modules := map[string]*linkedModule{}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) != 3 {
			return nil, fmt.Errorf("go list: unexpected line %q", line)
		}
		dir, path, version := parts[0], parts[1], parts[2]
		if path == "" || path == mainModule {
			continue
		}
		if version == "" {
			return nil, fmt.Errorf("go list: %s has no version", path)
		}
		module := modules[path]
		if module == nil {
			module = &linkedModule{version: version, dirs: map[string]bool{}}
			modules[path] = module
		}
		module.dirs[dir] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return modules, nil
}

// moduleLicenseFiles collects the license, copying, notice and patents files in every linked
// package directory of a module and in each directory above it up to the module root,
// deduplicated by content. Names are paths relative to the module root.
func moduleLicenseFiles(moduleDir string, packageDirs map[string]bool) ([]licenseFile, error) {
	dirs := map[string]bool{}
	for dir := range packageDirs {
		for current := dir; ; current = filepath.Dir(current) {
			relative, err := filepath.Rel(moduleDir, current)
			if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("package directory %s is outside %s", dir, moduleDir)
			}
			dirs[current] = true
			if relative == "." {
				break
			}
		}
	}
	seen := map[[sha256.Size]byte]bool{}
	var files []licenseFile
	for dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !isLicenseFileName(entry.Name()) {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			sum := sha256.Sum256(data)
			if seen[sum] {
				continue
			}
			seen[sum] = true
			name, err := filepath.Rel(moduleDir, path)
			if err != nil {
				return nil, err
			}
			files = append(files, licenseFile{Name: filepath.ToSlash(name), Text: string(data)})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

func isLicenseFileName(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".go") {
		return false
	}
	for _, prefix := range []string{"license", "licence", "copying", "notice", "patents"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// goToolchain is the Go entry: the standard library and runtime compiled into the framework.
// The version is the go directive of go.mod, so the list does not depend on the local toolchain.
func goToolchain(root string) (component, error) {
	version, err := goDirective(filepath.Join(root, "go.mod"))
	if err != nil {
		return component{}, err
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return component{}, fmt.Errorf("go env GOROOT: %w", err)
	}
	goroot := strings.TrimSpace(string(out))
	var files []licenseFile
	for _, name := range []string{"LICENSE", "PATENTS"} {
		data, err := os.ReadFile(filepath.Join(goroot, name))
		if err != nil {
			return component{}, err
		}
		files = append(files, licenseFile{Name: name, Text: string(data)})
	}
	return component{
		Module:  "go",
		Name:    "Go",
		Version: "go" + version,
		License: "BSD-3-Clause",
		Files:   files,
	}, nil
}

func goDirective(goMod string) (string, error) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "go" {
			return fields[1], nil
		}
	}
	return "", errors.New("go.mod has no go directive")
}

// classify returns the SPDX identifier of a component's license files, or NOASSERTION when
// they hold no recognized license or more than one kind. NOTICE and PATENTS files are grants and
// attributions, not licenses, so they are not classified.
func classify(files []licenseFile) string {
	kinds := map[string]bool{}
	for _, file := range files {
		base := strings.ToLower(lastElement(file.Name))
		if strings.HasPrefix(base, "notice") || strings.HasPrefix(base, "patents") {
			continue
		}
		found := licenseKinds(file.Text)
		if len(found) == 0 {
			return noAssertion
		}
		for _, kind := range found {
			kinds[kind] = true
		}
	}
	if len(kinds) != 1 {
		return noAssertion
	}
	for kind := range kinds {
		return kind
	}
	return noAssertion
}

// licenseKinds recognizes license texts by their characteristic sentences.
func licenseKinds(text string) []string {
	normalized := strings.Join(strings.Fields(text), " ")
	has := func(phrase string) bool { return strings.Contains(normalized, phrase) }
	var kinds []string
	if has("Apache License") && has("Version 2.0") {
		kinds = append(kinds, "Apache-2.0")
	}
	if has("Permission is hereby granted, free of charge, to any person obtaining a copy") {
		kinds = append(kinds, "MIT")
	}
	if has("Redistribution and use in source and binary forms") {
		if has("Neither the name") || has("names of its contributors") || has("name of the copyright holder nor") {
			kinds = append(kinds, "BSD-3-Clause")
		} else {
			kinds = append(kinds, "BSD-2-Clause")
		}
	}
	if has("Permission to use, copy, modify, and/or distribute this software for any purpose") ||
		has("Permission to use, copy, modify, and distribute this software for any purpose with or without fee") {
		kinds = append(kinds, "ISC")
	}
	if has("Mozilla Public License Version 2.0") || has("Mozilla Public License, v. 2.0") {
		kinds = append(kinds, "MPL-2.0")
	}
	return kinds
}

func lastElement(path string) string {
	if index := strings.LastIndex(path, "/"); index >= 0 {
		return path[index+1:]
	}
	return path
}

// dataNotices lists bundled data that is not a Go module of its own: the Public Suffix List compiled into
// golang.org/x/net/publicsuffix (used by 例外网络's name checks) and the Majestic Million derived data of
// core/exempt/clean (its well-known list and random-name model).
func dataNotices(modules map[string]*linkedModule) []component {
	var notices []component
	if net, ok := modules["golang.org/x/net"]; ok {
		notices = append(notices, component{
			Module:  "publicsuffix.org/list",
			Name:    "Public Suffix List",
			Version: "golang.org/x/net " + net.version,
			License: "MPL-2.0",
			Files: []licenseFile{{Name: "NOTICE", Text: "The Public Suffix List (https://publicsuffix.org/) is compiled into " +
				"golang.org/x/net/publicsuffix. It is subject to the Mozilla Public License, v. 2.0. A copy of the MPL is " +
				"available at https://mozilla.org/MPL/2.0/, and the list's source at https://github.com/publicsuffix/list.\n"}},
		})
	}
	notices = append(notices, component{
		Module:  "majestic.com/majestic-million",
		Name:    "Majestic Million",
		Version: "2026-11",
		License: "CC-BY-3.0",
		Files: []licenseFile{{Name: "NOTICE", Text: "Cuven Solomon's well-known domain list and the training data of its " +
			"random-name model are derived from the Majestic Million (https://majestic.com/reports/majestic-million) by " +
			"Majestic-12 Ltd, licensed under Creative Commons Attribution 3.0 " +
			"(https://creativecommons.org/licenses/by/3.0/). The list was reduced to the top registrable domains.\n"}},
	})
	return notices
}

package main

// Tests parse flags many times without a helper: no startup revert unless a test asks for one.
func init() { revertAtStartup = false }

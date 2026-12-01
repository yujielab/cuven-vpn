package main

import (
	"errors"
	"io"
)

// runEnrollAdmin runs one admin operation for cuvenctl (-enroll-admin, §10.2).
// args holds the operation, its flags and its operand.
func runEnrollAdmin(opts adminOptions, args []string, stdout, stderr io.Writer) error {
	return errors.New("not implemented")
}

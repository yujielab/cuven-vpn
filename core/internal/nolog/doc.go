// Package nolog holds the source half of DESIGN13 H1: a test that the first-party Go code linked into the iOS
// frameworks (the import closure of core/mobile, mobileenroll, mobileexempt, mobilespeed and mobilemodules for
// GOOS=ios) never writes a log line, to the standard logger, log/slog, stdout or stderr. gomobile sends Go's
// standard logger and the process's stdout and stderr to the system log, where one line could carry an address or
// a name. core/internal/quiet silences the loggers at run time, third-party code included; this test keeps
// first-party code from writing in the first place. scripts/privacy-gate.sh is the half that inspects the built
// app. The package has no code of its own.
package nolog

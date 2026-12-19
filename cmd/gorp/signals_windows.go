//go:build windows

package main

import "os"

// Windows does not deliver SIGHUP to console processes; file watching handles reloads.
func notifyReloadSignals(ch chan<- os.Signal) {}

func stopReloadSignals(ch chan<- os.Signal) {}

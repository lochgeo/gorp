//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyReloadSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGHUP)
}

func stopReloadSignals(ch chan<- os.Signal) {
	signal.Stop(ch)
}

package main

import (
	"errors"
	"fmt"
	"io"
)

// These are the only units this controller can inspect or disarm.
const (
	mainUnit = "dots-headless.service"
	pairUnit = "dots-worker.service"
)

type unitState struct {
	load, active string
}

type serviceManager interface {
	status(unit string) (unitState, error)
	stop() error
}

type controlState interface {
	marker() (bool, error)
	disarm() error
	close()
}

type openControl func(exclusive bool) (controlState, error)

func command(args []string, uid int, open openControl, units serviceManager, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("expected status, stop, start, pair or relogin")
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(out, "Usage: dots-local-ctl <status|stop|start|pair|relogin>")
		fmt.Fprintln(out, "status and stop require administrator privileges.")
		fmt.Fprintln(out, "Use the administrator-approved NixOS service to start the existing registration.")
		return nil
	case "start", "pair", "relogin", "serve", "pairing":
		// In the absence of a supported Dot-specific grant and revocation
		// interface, this utility cannot authorize any executor. A marker,
		// a Codex account and a registered environment are not such a grant.
		return errors.New("Direct enrollment or grant unavailable; use the approved NixOS service for local start")
	case "status", "stop":
		if uid != 0 {
			return errors.New("administrator required")
		}
	default:
		return errors.New("unsupported command")
	}

	st, err := open(args[0] == "stop")
	if err != nil {
		return err
	}
	defer st.close()

	if args[0] == "stop" {
		return stopLocal(st, units, out)
	}
	return printStatus(st, units, out)
}

func printStatus(st controlState, units serviceManager, out io.Writer) error {
	enabled, err := st.marker()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Local workspace boot marker: %t\n", enabled)
	for _, name := range []string{mainUnit, pairUnit} {
		s, err := units.status(name)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: %s/%s\n", name, s.load, s.active)
	}
	fmt.Fprintln(out, "Remote Dot grant, owner, registration and revocation: not inspected.")
	return nil
}

func stopLocal(st controlState, units serviceManager, out io.Writer) error {
	// Disarm future workspace activation before stopping existing processes.
	// Even if disarming fails, still attempt the fixed local stop under the lock.
	disarmErr := st.disarm()
	stopErr := units.stop()
	present, markerErr := st.marker()
	var statusErr error
	for _, name := range []string{mainUnit, pairUnit} {
		s, err := units.status(name)
		if err != nil || s.active != "inactive" {
			statusErr = errors.New("local unit stop not confirmed")
		}
	}
	if disarmErr != nil || markerErr != nil || present {
		return errors.New("workspace disarm not confirmed; inspect local state before proceeding")
	}
	if stopErr != nil || statusErr != nil {
		return errors.New("local unit stop not confirmed")
	}
	fmt.Fprintln(out, "Local executor disabled; revoke Computers access separately in ChatGPT.")
	return nil
}

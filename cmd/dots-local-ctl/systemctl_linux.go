package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/naulbi-dump-projects/dots-headless-computer/internal/bounded"
)

// Nix supplies the immutable executable. No shell, inherited environment,
// caller-provided unit name or command is passed to the manager.
var systemctl = "/run/current-system/sw/bin/systemctl"

type localManager struct{}

func systemdCommand(timeout time.Duration, out io.Writer, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctl, args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.Stdin = nil
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	return cmd.Run()
}

func (localManager) status(unit string) (unitState, error) {
	if unit != mainUnit && unit != pairUnit {
		return unitState{}, errors.New("unknown service")
	}
	out := bounded.Output{Limit: 4096}
	err := systemdCommand(10*time.Second, &out, "show", "--all", "--property=LoadState,ActiveState", unit)
	if err != nil {
		return unitState{}, errors.New("local unit status unavailable")
	}
	return parseUnit(out.String())
}

func (localManager) stop() error {
	if err := systemdCommand(70*time.Second, io.Discard, "stop", mainUnit, pairUnit); err != nil {
		return errors.New("systemd local stop failed")
	}
	return nil
}

func localCommand(args []string, out io.Writer) error {
	syscall.Umask(0077)
	limit := &syscall.Rlimit{Cur: 0, Max: 0}
	if syscall.Setrlimit(syscall.RLIMIT_CORE, limit) != nil {
		return errors.New("core dump limit unavailable")
	}
	uid := os.Getuid()
	if uid != os.Geteuid() {
		return errors.New("unexpected execution identity")
	}
	return command(args, uid, openSystemControl, localManager{}, out)
}

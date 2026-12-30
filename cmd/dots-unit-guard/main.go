package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/naulbi-dump-projects/dots-headless-computer/internal/bounded"
)

// Nix substitutes immutable store paths. This utility never invokes a shell.
// The only commands it issues are read-only metadata requests.
var systemctl = "/run/current-system/sw/bin/systemctl"
var busctl = "/run/current-system/sw/bin/busctl"

func query(ctx context.Context, bin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = time.Second
	out := bounded.Output{Limit: 64 * 1024}
	cmd.Stdout = &out
	// Do not echo data or subprocess diagnostics into the unit journal.
	if err := cmd.Run(); err != nil {
		return "", errors.New("systemd metadata unavailable")
	}
	return out.String(), nil
}

func run(args []string) error {
	if len(args) != 1 {
		return errors.New("one service name is required")
	}
	unit := args[0]
	p, err := newPolicy(unit, os.Getenv("DOTS_ACCESS"), os.Getenv("DOTS_MEMORY"), os.Getenv("DOTS_TASKS"))
	if err != nil {
		return err
	}
	// Absolute binary location is supplied by the system unit configuration.
	binary := os.Getenv("DOTS_CODEX")
	if !filepath.IsAbs(binary) {
		return errors.New("invalid Codex path")
	}
	st, err := os.Stat(binary)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 {
		return errors.New("Codex CLI unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw, err := query(ctx, systemctl, "show", "--all", "--property="+strings.Join(p.names(), ","), unit)
	if err != nil {
		return err
	}
	var runtime, yama string
	if p.pairing {
		runtime, err = query(ctx, busctl, "--system", "get-property", "org.freedesktop.systemd1",
			"/org/freedesktop/systemd1/unit/dots_2dpair_2eservice", "org.freedesktop.systemd1.Service", "RuntimeMaxUSec")
		if err != nil {
			return err
		}
	}
	if p.limited {
		buf, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope")
		if err != nil {
			return errors.New("Yama unavailable")
		}
		yama = string(buf)
	}
	return p.validate(raw, runtime, yama)
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "dots-unit-guard: %s\n", err)
		os.Exit(1)
	}
}

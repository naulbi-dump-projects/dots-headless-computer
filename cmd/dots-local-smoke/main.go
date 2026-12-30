package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/naulbi-dump-projects/dots-headless-computer/internal/bounded"
)

type probeConfig struct {
	binary, home string
	prefix       []string
}

// Nix substitutes the immutable system executable. It is the only program the
// local RPC may request; there is no user-supplied command or network endpoint.
var uname = "/run/current-system/sw/bin/uname"
var programPath = "/run/current-system/sw/bin"

func (cfg probeConfig) environment() []string {
	return []string{"HOME=" + cfg.home, "CODEX_HOME=" + filepath.Join(cfg.home, ".codex"),
		"XDG_RUNTIME_DIR=" + filepath.Join(cfg.home, "runtime"), "PATH=" + programPath, "LANG=C.UTF-8", "RUST_LOG=off"}
}

func hasCapabilities(help string) bool {
	words := strings.Fields(help)
	for _, key := range []string{"--listen", "--concurrent-requests"} {
		if !slices.Contains(words, key) {
			return false
		}
	}
	return true
}
func (cfg probeConfig) capabilities() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cfg.binary, "exec-server", "--help")
	cmd.Dir = cfg.home
	cmd.Env = cfg.environment()
	out := bounded.Output{Limit: 64 * 1024}
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil || !hasCapabilities(out.String()) {
		return errors.New("required CLI capabilities unavailable")
	}
	return nil
}

func accountProbe(r *rpc) error {
	params := map[string]any{"clientInfo": map[string]string{"name": "dots_check", "version": "1.0.0"}, "capabilities": map[string]bool{"experimentalApi": true}}
	if err := r.request(1, "initialize", params, nil); err != nil {
		return err
	}
	if err := r.initialized(); err != nil {
		return err
	}
	var account map[string]json.RawMessage
	if err := r.request(2, "account/read", map[string]bool{"refreshToken": false}, &account); err != nil {
		return err
	}
	if raw, ok := account["account"]; !ok || string(raw) != "null" {
		return errors.New("empty login was not confirmed")
	}
	return nil
}

func sandbox(cwd string) any {
	entry := map[string]any{"path": map[string]any{"type": "special", "value": map[string]string{"kind": "root"}}, "access": "read"}
	return map[string]any{"permissions": map[string]any{"type": "managed", "file_system": map[string]any{"type": "restricted", "entries": []any{entry}}, "network": "restricted"}, "cwd": cwd, "windowsSandboxLevel": "disabled"}
}

func machineProbe(r *rpc, home string, restricted bool) error {
	if err := r.request(1, "initialize", map[string]string{"clientName": "dots-smoke"}, nil); err != nil {
		return err
	}
	if err := r.initialized(); err != nil {
		return err
	}
	process := "check"
	if restricted {
		process = "read-only"
	}
	cwd := (&url.URL{Scheme: "file", Path: home}).String()
	params := map[string]any{"processId": process, "argv": []string{uname, "-m"}, "cwd": cwd, "env": map[string]string{"PATH": programPath}, "tty": false, "pipeStdin": false}
	if restricted {
		params["sandbox"] = sandbox(cwd)
	}
	var started struct{ SandboxType string }
	if err := r.request(10, "process/start", params, &started); err != nil {
		return err
	}
	if restricted && started.SandboxType != "linuxSeccomp" {
		return errors.New("requested sandbox was not selected")
	}
	var after *int64
	var output []byte
	for i := 11; i < 26; i++ {
		var reply struct {
			Chunks []struct {
				Stream string
				Chunk  []byte
			}
			NextSeq       *int64
			Exited        bool
			ExitCode      *int
			SandboxDenied bool
		}
		if err := r.request(i, "process/read", map[string]any{"processId": process, "afterSeq": after, "maxBytes": 1024, "waitMs": 1000}, &reply); err != nil {
			return err
		}
		if reply.NextSeq == nil || *reply.NextSeq < 0 {
			return errors.New("missing sequence")
		}
		next := *reply.NextSeq - 1
		if after != nil && next < *after {
			return errors.New("sequence moved backwards")
		}
		after = &next
		for _, chunk := range reply.Chunks {
			if chunk.Stream != "stdout" || len(output)+len(chunk.Chunk) > 256 {
				return errors.New("unexpected machine probe output")
			}
			output = append(output, chunk.Chunk...)
		}
		if reply.SandboxDenied {
			return errors.New("sandbox declined probe")
		}
		if reply.Exited {
			if reply.ExitCode != nil && *reply.ExitCode == 0 && bytes.Equal(bytes.TrimSpace(output), []byte("x86_64")) {
				return nil
			}
			return errors.New("machine probe failed")
		}
	}
	return errors.New("machine probe did not exit")
}

func smoke(binary string) error {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() <= 0 {
		return errors.New("run as a non-root identity on Linux x86_64")
	}
	if !filepath.IsAbs(binary) {
		return errors.New("absolute Codex path required")
	}
	home, err := os.MkdirTemp("", "dots-readonly-smoke-")
	if err != nil {
		return errors.New("private temporary home unavailable")
	}
	defer os.RemoveAll(home)
	for _, sub := range []string{".codex", "runtime"} {
		if os.Mkdir(filepath.Join(home, sub), 0700) != nil {
			return errors.New("create private smoke directory")
		}
	}
	cfg := probeConfig{binary: binary, home: home, prefix: []string{"-c", `cli_auth_credentials_store="file"`, "-c", `forced_login_method="chatgpt"`, "-c", "log_dir=" + strconv.Quote(filepath.Join(home, "runtime"))}}
	if err = cfg.capabilities(); err != nil {
		return err
	}
	if err = withRPC([]string{"app-server", "--listen", "stdio://"}, cfg, accountProbe); err != nil {
		return err
	}
	for _, restricted := range []bool{false, true} {
		if err = withRPC([]string{"exec-server", "--concurrent-requests", "1", "--listen", "stdio"}, cfg, func(r *rpc) error { return machineProbe(r, home, restricted) }); err != nil {
			return err
		}
	}
	return nil
}
func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "dots-local-smoke accepts no command arguments")
		os.Exit(2)
	}
	if err := smoke(os.Getenv("DOTS_CODEX")); err != nil {
		fmt.Fprintln(os.Stderr, "dots-local-smoke:", err)
		os.Exit(1)
	}
	fmt.Println("PASS: empty login and local uname probes, including read-only filesystem and restricted network. No enrollment or grant tested.")
}

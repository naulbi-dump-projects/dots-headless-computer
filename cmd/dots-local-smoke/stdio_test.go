package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Use the test executable itself as a local peer. It never opens a socket,
// reads account state, starts a command or runs a real Codex service.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && (os.Args[1] == "exec-server" || os.Args[1] == "app-server" || os.Args[1] == "-c") {
		os.Exit(mockCLI(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func mockCLI(args []string) int {
	for len(args) > 1 && args[0] == "-c" {
		args = args[2:]
	}
	command := strings.Join(args, " ")
	if command == "exec-server --help" {
		fmt.Println("--listen stdio --concurrent-requests")
		return 0
	}
	app := command == "app-server --listen stdio://"
	if !app && command != "exec-server --concurrent-requests 1 --listen stdio" {
		return 2
	}
	sc := bufio.NewScanner(os.Stdin)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var req struct {
			ID     int
			Method string
			Params map[string]any
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			return 3
		}
		var data any = struct{}{}
		switch {
		case req.Method == "initialize":
		case req.Method == "initialized":
			continue
		case app && req.Method == "account/read" && req.Params["refreshToken"] == false:
			data = map[string]any{"account": nil}
		case !app && req.Method == "process/start":
			data = map[string]string{"sandboxType": "linuxSeccomp"}
		case !app && req.Method == "process/read":
			data = map[string]any{"chunks": []any{map[string]any{"stream": "stdout", "chunk": []byte("x86_64\n")}}, "nextSeq": 1, "exited": true, "exitCode": 0}
		default:
			return 4
		}
		if enc.Encode(result(req.ID, data)) != nil {
			return 5
		}
	}
	return 0
}

func TestLocalStdioLifecycle(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	cfg := probeConfig{binary: binary, home: home}
	if err = cfg.capabilities(); err != nil {
		t.Fatal(err)
	}
	if err = withRPC([]string{"app-server", "--listen", "stdio://"}, cfg, accountProbe); err != nil {
		t.Fatal(err)
	}
	for _, restricted := range []bool{false, true} {
		if err = withRPC([]string{"exec-server", "--concurrent-requests", "1", "--listen", "stdio"}, cfg, func(r *rpc) error {
			return machineProbe(r, filepath.ToSlash(home), restricted)
		}); err != nil {
			t.Fatal(err)
		}
	}
}
func TestSmokeLinuxEntryWithIsolatedPeer(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("requires non-root POSIX identity")
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err = smoke(binary); err != nil {
		t.Fatal(err)
	}
}

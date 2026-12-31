// The native relay uses Codex's own sign-in state. Remote commands are handled
// by a separate local exec-server; this process never forwards credentials.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const (
	authHome    = "/var/lib/dots-auth"
	stateDir    = authHome + "/.local/state/dots-headless-computer"
	registry    = "https://codex-cloud-environments.chatgpt.com/api"
	destination = "ws://127.0.0.1:18776"
	limit       = 4096
)

var environmentID = regexp.MustCompile(`^ccarenv_b64_[A-Za-z0-9_-]{16,220}$`)
var displayName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

type registration struct {
	EnvironmentID string `json:"environment_id"`
}

// Read only the non-secret registration identifier. No symlink, extra link,
// writable credential, unexpected ownership or unbounded file is accepted.
func readFile(path string, uid uint32, writable bool) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("required registration metadata unavailable")
	}
	f := os.NewFile(uintptr(fd), "registration metadata")
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Uid != uid || st.Size <= 0 || st.Size > limit {
		return nil, errors.New("invalid registration metadata")
	}
	if writable && st.Mode&0777 != 0600 || !writable && st.Mode&0777 != 0440 {
		return nil, errors.New("insecure registration metadata permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("registration metadata read failed")
	}
	return data, nil
}

func validate(expected string, current, target []byte) (string, error) {
	expected = strings.TrimSuffix(expected, "\n")
	if !environmentID.MatchString(expected) {
		return "", errors.New("invalid administrator environment binding")
	}
	for _, data := range [][]byte{current, target} {
		var r registration
		if json.Unmarshal(data, &r) != nil || r.EnvironmentID != expected {
			return "", errors.New("existing environment binding does not match")
		}
	}
	return expected, nil
}

func arguments(binary, id, name string) ([]string, error) {
	if !filepath.IsAbs(binary) || !environmentID.MatchString(id) || !displayName.MatchString(name) {
		return nil, errors.New("invalid trusted relay configuration")
	}
	return []string{binary, "exec-server", "forward", "--connect", destination, "--remote", registry, "--environment-id", id, "--name", name, "--remote-transport", "noise"}, nil
}

func run() error {
	if len(os.Args) != 1 || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("relay requires its unprivileged service identity")
	}
	uid := uint32(os.Geteuid())
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(credentials) {
		return errors.New("administrator environment binding unavailable")
	}
	// systemd supplies an immutable, service-local copy of the root binding.
	expected, err := readFile(filepath.Join(credentials, "environment-id"), 0, false)
	if err != nil {
		return err
	}
	current, err := readFile(filepath.Join(stateDir, "registration.json"), uid, true)
	if err != nil {
		return err
	}
	target, err := readFile(filepath.Join(stateDir, "target.json"), uid, true)
	if err != nil {
		return err
	}
	id, err := validate(string(expected), current, target)
	if err != nil {
		return err
	}
	binary := os.Getenv("DOTS_CODEX")
	argv, err := arguments(binary, id, os.Getenv("DOTS_NAME"))
	if err != nil {
		return err
	}
	env := []string{"HOME=" + authHome, "CODEX_HOME=" + authHome + "/.codex", "PATH=/run/current-system/sw/bin", "LANG=C.UTF-8", "RUST_LOG=warn"}
	if ca := os.Getenv("SSL_CERT_FILE"); filepath.IsAbs(ca) {
		env = append(env, "SSL_CERT_FILE="+ca)
	}
	return syscall.Exec(binary, argv, env)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dots-native-forward:", err)
		os.Exit(1)
	}
}

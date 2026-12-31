package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testID = "ccarenv_b64_AAAAAAAAAAAAAAAAAAAA"

func TestBinding(t *testing.T) {
	record := []byte(`{"environment_id":"` + testID + `"}`)
	if got, err := validate(testID+"\n", record, record); err != nil || got != testID {
		t.Fatal("matching binding refused")
	}
	for _, bad := range [][]byte{[]byte(`{}`), []byte(`{"environment_id":"wrong"}`), []byte(`not json`)} {
		if _, err := validate(testID, record, bad); err == nil {
			t.Fatal("mismatched target admitted")
		}
	}
	if _, err := validate(testID+"\n\n", record, record); err == nil {
		t.Fatal("invalid administrator binding admitted")
	}
}

func TestArguments(t *testing.T) {
	args, err := arguments("/bin/codex", testID, "test-host")
	if err != nil || strings.Contains(strings.Join(args, " "), "--chatgpt-token-stdin") || args[2] != "forward" {
		t.Fatal("unexpected relay arguments")
	}
	if _, err := arguments("codex", testID, "test-host"); err == nil {
		t.Fatal("relative command admitted")
	}
	if _, err := arguments("/bin/codex", testID, "test host"); err == nil {
		t.Fatal("invalid host admitted")
	}
}

func TestMetadataPermissions(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "record")
	if err := os.WriteFile(name, []byte("value"), 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	if _, err := readFile(name, uid, true); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(name, uid, false); err == nil {
		t.Fatal("writable binding admitted")
	}
	if err := os.Symlink(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(name+".link", uid, true); err == nil {
		t.Fatal("symlink admitted")
	}
	if err := os.Chmod(name, 0440); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(name, uid, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(name, name+".hard"); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(name, uid, false); err == nil {
		t.Fatal("hardlink admitted")
	}
}

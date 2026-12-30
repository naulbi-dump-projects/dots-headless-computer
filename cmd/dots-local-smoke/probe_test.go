package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func dialogue(t *testing.T, frames ...any) (*rpc, *bytes.Buffer) {
	t.Helper()
	var source, requests bytes.Buffer
	enc := json.NewEncoder(&source)
	for _, f := range frames {
		if err := enc.Encode(f); err != nil {
			t.Fatal(err)
		}
	}
	return &rpc{json.NewEncoder(&requests), bufio.NewScanner(&source)}, &requests
}
func result(id int, data any) any { return map[string]any{"id": id, "result": data} }

func TestExactCapabilities(t *testing.T) {
	if !hasCapabilities("USAGE\n--listen stdio\n--concurrent-requests") {
		t.Fatal("valid flags rejected")
	}
	if hasCapabilities("--listen-only --concurrent-requests") {
		t.Fatal("partial flag accepted")
	}
}
func TestLoginProbeNeverRequestsCredential(t *testing.T) {
	r, requests := dialogue(t, result(1, struct{}{}), result(2, map[string]any{"account": nil}))
	if err := accountProbe(r); err != nil {
		t.Fatal(err)
	}
	var methods []string
	dec := json.NewDecoder(requests)
	for dec.More() {
		var req struct {
			Method string
			Params map[string]any
		}
		if err := dec.Decode(&req); err != nil {
			t.Fatal(err)
		}
		methods = append(methods, req.Method)
		if req.Method == "account/read" && req.Params["refreshToken"] != false {
			t.Fatal("unexpected refresh")
		}
	}
	if strings.Join(methods, ",") != "initialize,initialized,account/read" {
		t.Fatal(methods)
	}
}
func TestNonEmptyAccountStopsSmoke(t *testing.T) {
	r, _ := dialogue(t, result(1, struct{}{}), result(2, map[string]any{"account": struct{}{}}))
	if accountProbe(r) == nil {
		t.Fatal("failed to reject account")
	}
}
func TestReadOnlyProbeAndExclusiveCursor(t *testing.T) {
	noData := map[string]any{"chunks": []any{}, "nextSeq": 0, "exited": false}
	good := map[string]any{"chunks": []any{map[string]any{"stream": "stdout", "chunk": []byte("x86_64\n")}}, "nextSeq": 1, "exited": true, "exitCode": 0}
	r, out := dialogue(t, result(1, struct{}{}), result(10, map[string]string{"sandboxType": "linuxSeccomp"}), result(11, noData), result(12, good))
	if err := machineProbe(r, "/tmp/example smoke", true); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(out)
	for dec.More() {
		var req struct {
			ID     int
			Method string
			Params map[string]any
		}
		if dec.Decode(&req) != nil {
			t.Fatal("invalid request")
		}
		if req.Method == "process/start" {
			cmd := req.Params["argv"].([]any)
			if len(cmd) != 2 || cmd[0] != uname || cmd[1] != "-m" {
				t.Fatal("unexpected command")
			}
			profile := req.Params["sandbox"].(map[string]any)
			perms := profile["permissions"].(map[string]any)
			files := perms["file_system"].(map[string]any)
			entry := files["entries"].([]any)[0].(map[string]any)
			if perms["network"] != "restricted" || files["type"] != "restricted" || entry["access"] != "read" {
				t.Fatal("weaker sandbox request")
			}
			if profile["cwd"] != "file:///tmp/example%20smoke" {
				t.Fatal("invalid URI")
			}
		}
		if req.ID == 12 && req.Params["afterSeq"] != float64(-1) {
			t.Fatal("afterSeq must be exclusive")
		}
	}
}
func TestUnconfirmedSandboxRefused(t *testing.T) {
	r, _ := dialogue(t, result(1, struct{}{}), result(10, map[string]string{"sandboxType": "none"}))
	if machineProbe(r, "/tmp", true) == nil {
		t.Fatal("unconfined probe accepted")
	}
}
func TestSensitiveRepliesAreNotPrinted(t *testing.T) {
	r, _ := dialogue(t, map[string]any{"method": "noop"}, map[string]any{"id": 2, "error": "private test marker"})
	err := r.request(2, "account/read", struct{}{}, nil)
	if err == nil || strings.Contains(err.Error(), "private test marker") {
		t.Fatal("RPC response disclosed")
	}
}
func TestIncompleteResultsAreNotSuccess(t *testing.T) {
	for _, reply := range []any{
		map[string]any{"chunks": []any{}, "exited": true, "exitCode": 0},
		map[string]any{"chunks": []any{}, "nextSeq": 0, "exited": true},
		map[string]any{"chunks": []any{}, "nextSeq": 0, "exited": true, "exitCode": 0, "sandboxDenied": true},
		map[string]any{"chunks": []any{map[string]any{"stream": "stderr", "chunk": []byte("x86_64")}}, "nextSeq": 1, "exited": true, "exitCode": 0},
	} {
		r, _ := dialogue(t, result(1, struct{}{}), result(10, map[string]string{"sandboxType": "linuxSeccomp"}), result(11, reply))
		if machineProbe(r, "/tmp", true) == nil {
			t.Fatal("invalid result accepted")
		}
	}
}

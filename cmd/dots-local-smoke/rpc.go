// The probe only talks to its own credential-free local process over stdio.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"time"
)

const maxFrame = 1 << 20

type rpc struct {
	enc   *json.Encoder
	lines *bufio.Scanner
}

// Each temporary process has one absolute deadline, even when it sends a stream
// of unsolicited notifications. No child diagnostic or payload goes to journal.
func withRPC(args []string, cfg probeConfig, fn func(*rpc) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cfg.binary, append(cfg.prefix, args...)...)
	cmd.Dir = cfg.home
	cmd.Env = cfg.environment()
	cmd.WaitDelay = 2 * time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return errors.New("open RPC input")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("open RPC output")
	}
	if err = cmd.Start(); err != nil {
		return errors.New("start local CLI")
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 8192), maxFrame)
	err = fn(&rpc{json.NewEncoder(stdin), scanner})
	stdin.Close()
	// The result was consumed. Do not retain a daemon or a full output pipe.
	stdout.Close()
	if err != nil {
		cancel()
	}
	wait := cmd.Wait()
	if err != nil {
		return err
	}
	if wait != nil {
		return errors.New("local CLI did not exit cleanly")
	}
	return nil
}

func (r *rpc) request(id int, method string, params any, result any) error {
	if err := r.enc.Encode(map[string]any{"id": id, "method": method, "params": params}); err != nil {
		return errors.New("write RPC request")
	}
	for r.lines.Scan() {
		var frame struct {
			ID     *int
			Result json.RawMessage
			Error  json.RawMessage
		}
		if json.Unmarshal(r.lines.Bytes(), &frame) != nil {
			return errors.New("malformed RPC frame")
		}
		if frame.ID == nil || *frame.ID != id {
			continue
		}
		if len(frame.Error) > 0 || len(frame.Result) == 0 || string(frame.Result) == "null" {
			return errors.New("local RPC denied: " + method)
		}
		if result != nil && json.Unmarshal(frame.Result, result) != nil {
			return errors.New("invalid RPC result: " + method)
		}
		return nil
	}
	return errors.New("local RPC closed, stalled or exceeded frame limit")
}
func (r *rpc) initialized() error {
	if err := r.enc.Encode(map[string]any{"method": "initialized", "params": struct{}{}}); err != nil {
		return io.ErrShortWrite
	}
	return nil
}

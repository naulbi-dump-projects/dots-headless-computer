package main

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

type fakeControl struct {
	enabled, exclusive, closed bool
	disarmErr, markerErr       error
	events                     *[]string
}

func (f *fakeControl) marker() (bool, error) {
	return f.enabled, f.markerErr
}

func (f *fakeControl) disarm() error {
	*f.events = append(*f.events, "disarm")
	if !f.exclusive {
		return errors.New("not locked")
	}
	if f.disarmErr == nil {
		f.enabled = false
	}
	return f.disarmErr
}

func (f *fakeControl) close() { f.closed = true }

type fakeUnits struct {
	events             *[]string
	stopped            bool
	stopErr, statusErr error
}

func (f *fakeUnits) status(unit string) (unitState, error) {
	*f.events = append(*f.events, unit)
	active := "active"
	if f.stopped {
		active = "inactive"
	}
	return unitState{"loaded", active}, f.statusErr
}

func (f *fakeUnits) stop() error {
	*f.events = append(*f.events, "stop")
	return f.stopErr
}

func newFakes() (*fakeControl, *fakeUnits, openControl) {
	events := []string{}
	control := &fakeControl{enabled: true, events: &events}
	units := &fakeUnits{events: &events, stopped: true}
	return control, units, func(exclusive bool) (controlState, error) {
		control.exclusive = exclusive
		return control, nil
	}
}

func TestRefusesUnqualifiedActions(t *testing.T) {
	for _, a := range []string{"start", "pair", "relogin", "serve", "pairing"} {
		t.Run(a, func(t *testing.T) {
			_, units, _ := newFakes()
			err := command([]string{a}, 0, func(bool) (controlState, error) {
				t.Fatal("blocked action opened private state")
				return nil, nil
			}, units, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "grant unavailable") || len(*units.events) != 0 {
				t.Fatal("blocked action did not fail before access")
			}
		})
	}
}

func TestAdminAndStrictArguments(t *testing.T) {
	for _, args := range [][]string{{"status"}, {"stop"}, {"status", "more"}, nil, {"--stop"}, {"unknown"}} {
		_, units, _ := newFakes()
		err := command(args, 1000, func(bool) (controlState, error) {
			t.Fatal("unauthorized action opened private state")
			return nil, nil
		}, units, io.Discard)
		if err == nil || len(*units.events) != 0 {
			t.Fatal("unexpected access")
		}
	}
}

func TestStatusNeverReadsRegistration(t *testing.T) {
	control, units, open := newFakes()
	var out bytes.Buffer
	if err := command([]string{"status"}, 0, open, units, &out); err != nil {
		t.Fatal(err)
	}
	if control.exclusive || !control.closed || !control.enabled {
		t.Fatal("status changed local state")
	}
	if !slices.Equal(*units.events, []string{mainUnit, pairUnit}) || !strings.Contains(out.String(), "not inspected") {
		t.Fatal("status claimed a remote grant")
	}
}

func TestStopChecksOrderingAndBothUnits(t *testing.T) {
	control, units, open := newFakes()
	var out bytes.Buffer
	if err := command([]string{"stop"}, 0, open, units, &out); err != nil {
		t.Fatal(err)
	}
	if !control.exclusive || !control.closed || control.enabled || !slices.Equal(*units.events, []string{"disarm", "stop", mainUnit, pairUnit}) {
		t.Fatal("incorrect ordering or state")
	}
	if !strings.Contains(out.String(), "revoke Computers access separately") {
		t.Fatal("remote revoke not distinguished")
	}
}

func TestStopIncomplete(t *testing.T) {
	for _, failure := range []string{"marker", "disarm", "stop", "still-active", "status", "open"} {
		t.Run(failure, func(t *testing.T) {
			control, units, open := newFakes()
			switch failure {
			case "marker":
				control.markerErr = errors.New("failure")
			case "disarm":
				control.disarmErr = errors.New("failure")
			case "stop":
				units.stopErr = errors.New("failure")
			case "still-active":
				units.stopped = false
			case "status":
				units.statusErr = errors.New("failure")
			case "open":
				open = func(bool) (controlState, error) { return nil, errors.New("busy") }
			}
			var out bytes.Buffer
			err := command([]string{"stop"}, 0, open, units, &out)
			if err == nil || out.Len() != 0 {
				t.Fatal("incomplete stop claimed success")
			}
			if failure != "open" && !slices.Equal(*units.events, []string{"disarm", "stop", mainUnit, pairUnit}) {
				t.Fatal("failed disarm prevented local stop or verification")
			}
			if failure == "open" && len(*units.events) != 0 {
				t.Fatal("operations outside exclusive control")
			}
		})
	}
}

func TestUnitParsing(t *testing.T) {
	const valid = "LoadState=loaded\nActiveState=inactive\n"
	if s, err := parseUnit(valid); err != nil || s.active != "inactive" || s.load != "loaded" {
		t.Fatal("valid status rejected")
	}
	for i, value := range []string{
		"", "ActiveState=inactive", "LoadState=loaded", valid + valid,
		"LoadState=loaded\nActiveState=offline", "LoadState=unknown\nActiveState=inactive",
		valid + "Extra=secret", "LoadState=loaded\nActiveState=", "LoadState=loaded\nActiveState=active\nActiveState=inactive",
	} {
		if _, err := parseUnit(value); err == nil {
			t.Errorf("invalid input %d accepted", i)
		}
	}
}

func TestHelpDoesNotAccessState(t *testing.T) {
	for _, arg := range []string{"help", "--help", "-h"} {
		_, units, _ := newFakes()
		var out bytes.Buffer
		err := command([]string{arg}, 1000, func(bool) (controlState, error) {
			t.Fatal("help opened private state")
			return nil, nil
		}, units, &out)
		if err != nil || len(*units.events) != 0 || !strings.Contains(out.String(), "Usage: dots-local-ctl") {
			t.Fatal("help is missing or not read-only")
		}
	}
}

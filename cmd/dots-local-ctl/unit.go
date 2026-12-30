package main

import (
	"errors"
	"strings"
)

func parseUnit(raw string) (unitState, error) {
	result := unitState{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return unitState{}, errors.New("invalid unit metadata")
		}
		switch key {
		case "LoadState":
			if result.load != "" || !knownLoad(value) {
				return unitState{}, errors.New("unknown unit load state")
			}
			result.load = value
		case "ActiveState":
			if result.active != "" || !knownActivity(value) {
				return unitState{}, errors.New("unknown unit active state")
			}
			result.active = value
		default:
			return unitState{}, errors.New("unexpected unit metadata")
		}
	}
	if result.load == "" || result.active == "" {
		return unitState{}, errors.New("incomplete unit metadata")
	}
	return result, nil
}

func knownLoad(value string) bool {
	switch value {
	case "loaded", "not-found", "masked":
		return true
	default:
		return false
	}
}

func knownActivity(value string) bool {
	switch value {
	case "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance", "refreshing":
		return true
	default:
		return false
	}
}

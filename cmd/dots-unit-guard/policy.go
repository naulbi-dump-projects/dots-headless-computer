// The guard reads effective properties, not the unit file: drop-ins have already
// been applied by systemd when this program runs as ExecStartPre.
package main

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

const (
	pairUnit = "dots-pair.service"
	mainUnit = "dots-headless.service"
)

type policy struct {
	properties map[string]string
	limited    bool
	pairing    bool
}

func positive(raw string) bool {
	n, err := strconv.ParseUint(raw, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == raw
}

func newPolicy(unit, access, memory, tasks string) (policy, error) {
	if unit != pairUnit && unit != mainUnit {
		return policy{}, errors.New("unknown unit")
	}
	if access != "root" && access != "workspace" {
		return policy{}, errors.New("unknown access")
	}
	if (memory != "infinity" && !positive(memory)) || !positive(tasks) {
		return policy{}, errors.New("invalid resource limit")
	}
	p := policy{pairing: unit == pairUnit, limited: unit == pairUnit || access == "workspace",
		properties: map[string]string{
			"LoadState": "loaded", "MemoryMax": memory, "TasksMax": tasks,
			"LimitCORE": "0", "UMask": "0077", "KillMode": "mixed", "Restart": "always",
		}}
	if p.pairing {
		if memory == "infinity" {
			return policy{}, errors.New("pairing requires a memory cap")
		}
		p.properties["Restart"] = "no"
	}
	if p.limited {
		for _, name := range []string{"NoNewPrivileges", "ProtectHome", "PrivateDevices",
			"PrivateTmp", "ProtectKernelModules", "ProtectKernelTunables", "ProtectControlGroups",
			"RestrictSUIDSGID", "LockPersonality"} {
			p.properties[name] = "yes"
		}
		p.properties["ProtectSystem"] = "strict"
		p.properties["ReadWritePaths"] = "/var/lib/dots-auth"
	}
	return p, nil
}

func (p policy) names() []string {
	names := make([]string, 0, len(p.properties)+2)
	for name := range p.properties {
		names = append(names, name)
	}
	if p.limited {
		names = append(names, "CapabilityBoundingSet", "DropInPaths")
	}
	slices.Sort(names)
	return names
}

func properties(raw string) (map[string]string, error) {
	result := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return nil, errors.New("invalid systemd property")
		}
		if _, dup := result[key]; dup {
			return nil, errors.New("duplicate systemd property")
		}
		result[key] = val
	}
	return result, nil
}

func (p policy) validate(raw, runtime, yama string) error {
	props, err := properties(raw)
	if err != nil {
		return err
	}
	for _, key := range p.names() {
		value, ok := props[key]
		if !ok {
			return fmt.Errorf("missing property: %s", key)
		}
		if expected, check := p.properties[key]; check && expected != value {
			return fmt.Errorf("unexpected property: %s", key)
		}
	}
	if p.pairing && !slices.Equal(strings.Fields(runtime), []string{"t", "600000000"}) {
		return errors.New("unexpected pairing timeout")
	}
	if !p.limited {
		return nil
	}
	caps := strings.Fields(strings.ToLower(props["CapabilityBoundingSet"]))
	slices.Sort(caps)
	if !slices.Equal(caps, []string{"cap_chown", "cap_setgid", "cap_setuid"}) {
		return errors.New("unexpected capability set")
	}
	for _, file := range strings.Fields(props["DropInPaths"]) {
		if !path.IsAbs(file) || path.Clean(file) != file || path.Base(path.Dir(file)) != "service.d" {
			return errors.New("unexpected systemd override")
		}
	}
	value, err := strconv.Atoi(strings.TrimSpace(yama))
	if err != nil || value < 1 {
		return errors.New("Yama is required")
	}
	return nil
}

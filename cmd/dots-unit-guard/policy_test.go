package main

import (
	"strings"
	"testing"
)

// Values are the system manager's text formats. Spell the expected report
// independently of the policy map so removing a check cannot bless the test.
const mainReport = "LoadState=loaded\nMemoryMax=infinity\nTasksMax=256\nLimitCORE=0\nUMask=0077\nKillMode=mixed\nRestart=always\n"
const limitedReport = "NoNewPrivileges=yes\nProtectHome=yes\nProtectSystem=strict\nPrivateDevices=yes\nPrivateTmp=yes\nProtectKernelModules=yes\nProtectKernelTunables=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nReadWritePaths=/var/lib/dots-auth\nDropInPaths=\nCapabilityBoundingSet=cap_chown cap_setgid cap_setuid\n"
const timeout = "t 600000000\n"

func pairReport() string {
	return strings.NewReplacer("Restart=always", "Restart=no", "MemoryMax=infinity", "MemoryMax=805306368").Replace(mainReport) + limitedReport
}

func TestThreeProfiles(t *testing.T) {
	for _, tc := range []struct{ name, unit, access, memory, report, duration, yama string }{
		{"root", mainUnit, "root", "infinity", mainReport, "", ""},
		{"workspace", mainUnit, "workspace", "infinity", mainReport + limitedReport, "", "1\n"},
		{"pair-even-in-root-mode", pairUnit, "root", "805306368", pairReport(), timeout, "2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newPolicy(tc.unit, tc.access, tc.memory, "256")
			if err != nil {
				t.Fatal(err)
			}
			if err = p.validate(tc.report, tc.duration, tc.yama); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLimitedUnitRejectsEachMissingOrChangedProperty(t *testing.T) {
	p, _ := newPolicy(pairUnit, "root", "805306368", "256")
	raw := pairReport()
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		key, _, _ := strings.Cut(line, "=")
		t.Run("missing-"+key, func(t *testing.T) {
			if p.validate(strings.Replace(raw, line+"\n", "", 1), timeout, "1") == nil {
				t.Fatal("accepted missing property")
			}
		})
		t.Run("drift-"+key, func(t *testing.T) {
			if p.validate(strings.Replace(raw, line+"\n", key+"=changed\n", 1), timeout, "1") == nil {
				t.Fatal("accepted altered property")
			}
		})
	}
}
func TestLimitedExternalGuards(t *testing.T) {
	p, _ := newPolicy(pairUnit, "root", "805306368", "256")
	for _, duration := range []string{"", "t 0", "t 601000000", "s 600000000"} {
		if p.validate(pairReport(), duration, "1") == nil {
			t.Fatalf("accepted duration %q", duration)
		}
	}
	for _, scope := range []string{"0", "-1", "", "invalid"} {
		if p.validate(pairReport(), timeout, scope) == nil {
			t.Fatalf("accepted Yama %q", scope)
		}
	}
	raw := strings.Replace(pairReport(), "DropInPaths=\n", "DropInPaths=/etc/systemd/system/service.d/10-limits.conf\n", 1)
	if err := p.validate(raw, timeout, "1"); err != nil {
		t.Fatal(err)
	}
	if p.validate(strings.Replace(raw, "/service.d/", "/dots-pair.service.d/", 1), timeout, "1") == nil {
		t.Fatal("accepted unit-specific override")
	}
	if p.validate(raw+"TasksMax=256\n", timeout, "1") == nil {
		t.Fatal("accepted duplicate")
	}
}

func TestRejectInvalidInputs(t *testing.T) {
	for _, tc := range [][]string{{"unrelated.service", "root", "1", "1"}, {mainUnit, "other", "1", "1"},
		{mainUnit, "root", "0", "1"}, {mainUnit, "root", "-1", "1"}, {mainUnit, "root", "1", "infinity"},
		{pairUnit, "root", "infinity", "256"}} {
		if _, err := newPolicy(tc[0], tc[1], tc[2], tc[3]); err == nil {
			t.Fatalf("accepted %v", tc)
		}
	}
}

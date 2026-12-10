package netopia

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestNextDeviceLongestPrefix(t *testing.T) {
	for _, tt := range []struct {
		name   string
		routes string
	}{
		{
			name: "broad route first",
			routes: "route: 10.0.0.0/16 via 192.0.2.2\n" +
				"route: 10.0.3.0/24 via 192.0.2.3\n",
		},
		{
			name: "specific route first",
			routes: "route: 10.0.3.0/24 via 192.0.2.3\n" +
				"route: 10.0.0.0/16 via 192.0.2.2\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var devices []*Device
			for _, config := range []string{
				"device: R1\ninterface: transit 192.0.2.1/24\n" + tt.routes,
				"device: R2\ninterface: transit 192.0.2.2/24\n",
				"device: R3\ninterface: transit 192.0.2.3/24\n",
			} {
				device, err := ParseDevice(strings.NewReader(config))
				if err != nil {
					t.Fatal(err)
				}
				devices = append(devices, device)
			}
			network, err := NewNetwork(devices)
			if err != nil {
				t.Fatal(err)
			}
			next, err := network.NextDevice(devices[0], netip.MustParseAddr("10.0.3.20"))
			if err != nil {
				t.Fatal(err)
			}
			if next != devices[2] {
				t.Fatalf("next device: got %v, want R3", next)
			}
		})
	}
}

func TestAllowsAllowBeforeDeny(t *testing.T) {
	device, err := ParseDevice(strings.NewReader(`device: FW1
acl: allow tcp any -> any port 443
acl: deny ip any -> any
`))
	if err != nil {
		t.Fatal(err)
	}
	packet := Packet{
		Source:      netip.MustParseAddr("10.0.1.10"),
		Destination: netip.MustParseAddr("10.0.3.20"),
		Protocol:    ProtocolTCP,
		Port:        443,
	}
	if !device.Allows(packet) {
		t.Fatal("TCP/443 should be allowed by the first rule despite the following deny")
	}
}

func TestReachTaskExample(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "r1.conf", `device: R1
interface: eth0 10.0.1.1/24
interface: eth1 10.0.2.1/24
route: 10.0.3.0/24 via 10.0.2.2
`)
	writeConfig(t, dir, "fw1.conf", `device: FW1
interface: eth0 10.0.2.2/24
interface: eth1 10.0.3.1/24
acl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22
acl: allow ip any -> any
`)

	devices, err := LoadDevices(dir)
	if err != nil {
		t.Fatal(err)
	}
	network, err := NewNetwork(devices)
	if err != nil {
		t.Fatal(err)
	}
	got, err := network.Reach(Packet{
		Source:      netip.MustParseAddr("10.0.1.10"),
		Destination: netip.MustParseAddr("10.0.3.20"),
		Protocol:    ProtocolTCP,
		Port:        22,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusDenied {
		t.Errorf("status: got %s, want %s", got.Status, StatusDenied)
	}
	wantPath := []string{"R1", "FW1"}
	if !reflect.DeepEqual(got.Path, wantPath) {
		t.Errorf("path: got %v, want %v", got.Path, wantPath)
	}
	if !strings.Contains(got.Reason, "ACL") || !strings.Contains(got.Reason, "FW1") {
		t.Errorf("reason: got %q, want ACL denial on FW1", got.Reason)
	}
}

func TestReachEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		configs []string
		status  Status
		path    []string
		reason  string
	}{
		{
			name: "routing loop",
			configs: []string{
				`device: R1
interface: lan 10.0.1.1/24
interface: transit 10.0.12.1/30
route: 10.0.3.0/24 via 10.0.12.2`,
				`device: R2
interface: transit 10.0.12.2/30
route: 10.0.3.0/24 via 10.0.12.1`,
			},
			status: StatusUnreachable,
			path:   []string{"R1", "R2", "R1"},
			reason: "петля маршрутизации",
		},
		{
			name: "implicit deny",
			configs: []string{
				`device: R1
interface: lan 10.0.1.1/24
interface: transit 10.0.12.1/30
route: 10.0.3.0/24 via 10.0.12.2`,
				`device: FW1
interface: transit 10.0.12.2/30
interface: servers 10.0.3.1/24
acl: allow tcp any -> any port 443`,
			},
			status: StatusDenied,
			path:   []string{"R1", "FW1"},
			reason: "ACL",
		},
		{
			name: "no route",
			configs: []string{
				`device: R1
interface: lan 10.0.1.1/24`,
			},
			status: StatusUnreachable,
			path:   []string{"R1"},
			reason: "нет маршрута",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var devices []*Device
			for _, config := range tt.configs {
				device, err := ParseDevice(strings.NewReader(config))
				if err != nil {
					t.Fatal(err)
				}
				devices = append(devices, device)
			}
			network, err := NewNetwork(devices)
			if err != nil {
				t.Fatal(err)
			}
			got, err := network.Reach(Packet{
				Source:      netip.MustParseAddr("10.0.1.10"),
				Destination: netip.MustParseAddr("10.0.3.20"),
				Protocol:    ProtocolTCP,
				Port:        22,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tt.status {
				t.Errorf("status: got %s, want %s", got.Status, tt.status)
			}
			if !reflect.DeepEqual(got.Path, tt.path) {
				t.Errorf("path: got %v, want %v", got.Path, tt.path)
			}
			if !strings.Contains(got.Reason, tt.reason) {
				t.Errorf("reason %q does not contain %q", got.Reason, tt.reason)
			}
		})
	}
}

func TestReachFrom(t *testing.T) {
	var devices []*Device
	for _, config := range []string{
		`device: R1
interface: lan 10.0.1.1/24
interface: servers 10.0.3.1/24`,
		`device: R2
interface: lan 10.0.1.2/24
interface: servers 10.0.3.2/24
acl: deny ip any -> any`,
		`device: R3
interface: lan 192.0.2.1/24`,
	} {
		device, err := ParseDevice(strings.NewReader(config))
		if err != nil {
			t.Fatal(err)
		}
		devices = append(devices, device)
	}
	network, err := NewNetwork(devices)
	if err != nil {
		t.Fatal(err)
	}
	packet := Packet{
		Source:      netip.MustParseAddr("10.0.1.10"),
		Destination: netip.MustParseAddr("10.0.3.20"),
		Protocol:    ProtocolTCP, Port: 22,
	}
	for _, tt := range []struct {
		name    string
		from    string
		status  Status
		errText string
	}{
		{name: "automatic remains ambiguous", errText: "неоднозначный источник"},
		{name: "select allowed router", from: "R1", status: StatusAllowed},
		{name: "selected router checks ACL", from: "R2", status: StatusDenied},
		{name: "unknown device", from: "missing", errText: "не найдено"},
		{name: "source outside device subnets", from: "R3", errText: "не входит"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := network.ReachFrom(packet, tt.from)
			if tt.errText != "" {
				if err == nil || !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("error: got %v, want containing %q", err, tt.errText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tt.status || !reflect.DeepEqual(got.Path, []string{tt.from}) {
				t.Fatalf("result: got %+v, want status %s and path [%s]", got, tt.status, tt.from)
			}
		})
	}
}

func TestReachSelfNextHop(t *testing.T) {
	for _, nextHop := range []string{"10.0.1.1", "10.0.2.1"} {
		t.Run(nextHop, func(t *testing.T) {
			device, err := ParseDevice(strings.NewReader(`device: R1
interface: lan 10.0.1.1/24
interface: transit 10.0.2.1/24
interface: servers 10.0.4.1/24
route: 10.0.3.0/24 via ` + nextHop))
			if err != nil {
				t.Fatal(err)
			}
			network, err := NewNetwork([]*Device{device})
			if err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct {
				dst    string
				status Status
			}{
				{dst: "10.0.3.20", status: StatusUnreachable},
				{dst: "10.0.4.20", status: StatusAllowed},
			} {
				got, err := network.Reach(Packet{
					Source:      netip.MustParseAddr("10.0.1.10"),
					Destination: netip.MustParseAddr(tt.dst),
					Protocol:    ProtocolTCP, Port: 443,
				})
				if err != nil {
					t.Fatal(err)
				}
				if got.Status != tt.status || !reflect.DeepEqual(got.Path, []string{"R1"}) {
					t.Fatalf("destination %s: got %+v, want %s with path [R1]", tt.dst, got, tt.status)
				}
				if tt.status == StatusUnreachable && (!strings.Contains(got.Reason, "указывает на само устройство") || !strings.Contains(got.Reason, nextHop)) {
					t.Errorf("unexpected reason: %q", got.Reason)
				}
			}
		})
	}
}

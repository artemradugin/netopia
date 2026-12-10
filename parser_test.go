package netopia

import (
	"errors"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParseDeviceExamples(t *testing.T) {
	port := uint16(22)
	tests := []struct {
		name string
		text string
		want Device
	}{
		{
			name: "router",
			text: "device: R1\ninterface: eth0 10.0.1.1/24\ninterface: eth1 10.0.2.1/24\nroute: 10.0.3.0/24 via 10.0.2.2\n",
			want: Device{
				Name: "R1",
				Interfaces: []Interface{
					{Name: "eth0", Address: netip.MustParseAddr("10.0.1.1"), Network: netip.MustParsePrefix("10.0.1.0/24")},
					{Name: "eth1", Address: netip.MustParseAddr("10.0.2.1"), Network: netip.MustParsePrefix("10.0.2.0/24")},
				},
				Routes: []Route{{Destination: netip.MustParsePrefix("10.0.3.0/24"), NextHop: netip.MustParseAddr("10.0.2.2")}},
			},
		},
		{
			name: "firewall",
			text: "device: FW1\ninterface: eth0 10.0.2.2/24\ninterface: eth1 10.0.3.1/24\nacl: deny tcp 10.0.1.0/24 -> 10.0.3.0/24 port 22\nacl: allow ip any -> any",
			want: Device{
				Name: "FW1",
				Interfaces: []Interface{
					{Name: "eth0", Address: netip.MustParseAddr("10.0.2.2"), Network: netip.MustParsePrefix("10.0.2.0/24")},
					{Name: "eth1", Address: netip.MustParseAddr("10.0.3.1"), Network: netip.MustParsePrefix("10.0.3.0/24")},
				},
				ACL: []ACLRule{
					{Action: ActionDeny, Protocol: ProtocolTCP, Source: netip.MustParsePrefix("10.0.1.0/24"), Destination: netip.MustParsePrefix("10.0.3.0/24"), Port: &port},
					{Action: ActionAllow, Protocol: ProtocolIP, Source: netip.MustParsePrefix("0.0.0.0/0"), Destination: netip.MustParsePrefix("0.0.0.0/0")},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseDevice(strings.NewReader(tt.text))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*got, tt.want) {
				t.Fatalf("got %#v, want %#v", *got, tt.want)
			}
		})
	}
}

func TestParseDeviceWhitespaceAndOrder(t *testing.T) {
	text := "\r\n device: R1 \r\n" +
		"route: 10.0.3.20/24 via 10.0.2.2\n" +
		"route:\t10.0.3.0/24\tvia\t10.0.2.3\n" +
		"route: 0.0.0.0/0 via 10.0.2.4\n" +
		"acl: allow udp any -> 10.0.3.20/32 port 65535\n" +
		"acl: deny tcp any -> any port 1\n" +
		"acl: allow icmp any -> any\n" +
		"acl: deny tcp any -> any\n"
	got, err := ParseDevice(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "R1" || len(got.Routes) != 3 || len(got.ACL) != 4 {
		t.Fatalf("unexpected device: %#v", got)
	}
	for i, addr := range []string{"10.0.2.2", "10.0.2.3", "10.0.2.4"} {
		if got.Routes[i].NextHop.String() != addr {
			t.Fatalf("route %d: got %s, want %s", i, got.Routes[i].NextHop, addr)
		}
	}
	if got.Routes[0].Destination.String() != "10.0.3.0/24" || got.Routes[2].Destination.Bits() != 0 {
		t.Fatalf("unexpected route prefixes: %v", got.Routes)
	}
	if got.ACL[0].Protocol != ProtocolUDP || *got.ACL[0].Port != 65535 || got.ACL[0].Destination.Bits() != 32 ||
		got.ACL[1].Action != ActionDeny || *got.ACL[1].Port != 1 ||
		got.ACL[2].Protocol != ProtocolICMP || got.ACL[2].Port != nil ||
		got.ACL[3].Protocol != ProtocolTCP || got.ACL[3].Port != nil {
		t.Fatalf("unexpected ACL: %#v", got.ACL)
	}
}

func TestParseDeviceInvalidLines(t *testing.T) {
	tests := []struct {
		line string
		want string
	}{
		{"device R2", "отсутствует ':'"},
		{"unknown: value", "неизвестная директива"},
		{"device: R2", "повторное объявление"},
		{"device:", "ожидается device"},
		{"interface: eth0", "ожидается interface"},
		{"interface: eth0 10.0.1.1/33", "IPv4-префикс"},
		{"interface: eth0 2001:db8::1/64", "IPv4-префикс"},
		{"interface: eth0 ::ffff:10.0.1.1/120", "IPv4-префикс"},
		{"route: 10.0.3.0/24 to 10.0.2.2", "ожидается route"},
		{"route: invalid via 10.0.2.2", "IPv4-префикс"},
		{"route: 10.0.3.0/24 via 999.0.0.1", "next-hop"},
		{"route: 10.0.3.0/24 via ::1", "next-hop"},
		{"acl:", "ожидается acl"},
		{"acl: allow tcp any any", "ожидается acl"},
		{"acl: allow tcp any => any", "ожидается acl"},
		{"acl: accept tcp any -> any", "действие ACL"},
		{"acl: allow sctp any -> any", "протокол ACL"},
		{"acl: allow ip bad -> any", "источник ACL"},
		{"acl: allow ip any -> bad", "назначение ACL"},
		{"acl: allow tcp any -> any ports 22", "ожидается port"},
		{"acl: allow tcp any -> any port 0", "от 1 до 65535"},
		{"acl: allow tcp any -> any port 65536", "от 1 до 65535"},
		{"acl: allow tcp any -> any port -1", "от 1 до 65535"},
		{"acl: allow tcp any -> any port ssh", "от 1 до 65535"},
		{"acl: allow icmp any -> any port 22", "только для TCP/UDP"},
		{"acl: allow ip any -> any port 22", "только для TCP/UDP"},
		{"acl: allow tcp any -> any extra", "ожидается acl"},
	}
	for _, tt := range tests {
		t.Run(tt.line, func(t *testing.T) {
			got, err := ParseDevice(strings.NewReader("device: R1\n\n" + tt.line))
			if got != nil || err == nil || !strings.Contains(err.Error(), "строка 3:") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, error %v; want nil and line 3 error containing %q", got, err, tt.want)
			}
		})
	}
}

func TestParseDeviceMissingNameAndDuplicates(t *testing.T) {
	for _, text := range []string{
		"", "\n\n", "interface: eth0 10.0.1.1/24",
		"device: R1\ninterface: eth0 10.0.1.1/24\ninterface: eth0 10.0.2.1/24",
		"device: R1\ninterface: eth0 10.0.1.1/24\ninterface: eth1 10.0.1.1/24",
	} {
		t.Run(text, func(t *testing.T) {
			got, err := ParseDevice(strings.NewReader(text))
			if err == nil || got != nil {
				t.Fatalf("got %v, %v; want nil and error", got, err)
			}
		})
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestParseDeviceReadError(t *testing.T) {
	want := errors.New("read failed")
	r := io.MultiReader(strings.NewReader("device: R1\n"), failingReader{want})
	got, err := ParseDevice(r)
	if got != nil || !errors.Is(err, want) {
		t.Fatalf("got %v, %v; want nil and wrapped read error", got, err)
	}
}

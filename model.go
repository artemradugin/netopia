package netopia

import "net/netip"

type Protocol string

const (
	ProtocolTCP  Protocol = "tcp"
	ProtocolUDP  Protocol = "udp"
	ProtocolICMP Protocol = "icmp"
	ProtocolIP   Protocol = "ip" // Любой протокол; используется только в ACL.
)

type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
)

type Status string

const (
	StatusAllowed     Status = "ALLOWED"
	StatusDenied      Status = "DENIED"
	StatusUnreachable Status = "UNREACHABLE"
)

type Device struct {
	Name       string
	Interfaces []Interface
	Routes     []Route   // Статические маршруты в порядке конфигурации.
	ACL        []ACLRule // Правила в порядке конфигурации; пустой список разрешает трафик.
}

type Interface struct {
	Name    string
	Address netip.Addr   // Собственный IP интерфейса, например 10.0.2.1.
	Network netip.Prefix // Нормализованная подсеть, например 10.0.2.0/24.
}

type Route struct {
	Destination netip.Prefix
	NextHop     netip.Addr
}

type ACLRule struct {
	Action      Action
	Protocol    Protocol
	Source      netip.Prefix // any представляем как 0.0.0.0/0.
	Destination netip.Prefix
	Port        *uint16 // nil означает любой порт; заданный порт — порт назначения TCP/UDP.
}

type Packet struct {
	Source      netip.Addr
	Destination netip.Addr
	Protocol    Protocol
	Port        uint16 // Порт назначения: 1–65535 для TCP/UDP, 0 для ICMP.
}

type Result struct {
	Status Status
	Path   []string // Имена посещённых устройств в порядке прохождения.
	Reason string   // Причина отказа или недоступности.
}

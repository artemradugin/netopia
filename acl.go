package netopia

// Allows проверяет ACL устройства для корректного IPv4-пакета.
// Пустой ACL разрешает трафик. Иначе решение задаёт первое совпавшее
// правило; если совпадений нет, действует implicit deny.
func (d *Device) Allows(packet Packet) bool {
	if len(d.ACL) == 0 {
		return true
	}
	for _, rule := range d.ACL {
		if rule.matches(packet) {
			return rule.Action == ActionAllow
		}
	}
	return false
}

func (r ACLRule) matches(packet Packet) bool {
	if r.Protocol != ProtocolIP && r.Protocol != packet.Protocol {
		return false
	}
	// Парсер представляет any как 0.0.0.0/0, поэтому отдельная ветка не нужна.
	if !r.Source.Contains(packet.Source) || !r.Destination.Contains(packet.Destination) {
		return false
	}
	if r.Port != nil {
		if packet.Protocol != ProtocolTCP && packet.Protocol != ProtocolUDP {
			return false
		}
		return *r.Port == packet.Port
	}
	return true
}

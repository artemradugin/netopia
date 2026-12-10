package netopia

import (
	"fmt"
	"net/netip"
)

// Network хранит загруженные устройства и индекс IP их интерфейсов.
// После создания сети устройства и их интерфейсы изменять нельзя.
type Network struct {
	devices []*Device
	byIP    map[netip.Addr]*Device
}

// Reach моделирует одностороннее прохождение пакета по сети.
// Некорректный пакет и неоднозначный источник возвращаются как ошибки.
// Остальные исходы описываются статусом, путём и причиной в Result.
func (n *Network) Reach(packet Packet) (Result, error) {
	return n.ReachFrom(packet, "")
}

// ReachFrom начинает расчёт с указанного устройства, подключённого к подсети
// источника. Пустое имя включает автоматический выбор, как в Reach.
func (n *Network) ReachFrom(packet Packet, from string) (Result, error) {
	if !packet.Source.Is4() || !packet.Destination.Is4() {
		return Result{}, fmt.Errorf("источник и назначение должны быть IPv4-адресами")
	}
	switch packet.Protocol {
	case ProtocolTCP, ProtocolUDP:
		if packet.Port == 0 {
			return Result{}, fmt.Errorf("для TCP/UDP требуется порт от 1 до 65535")
		}
	case ProtocolICMP:
		if packet.Port != 0 {
			return Result{}, fmt.Errorf("для ICMP порт не указывается")
		}
	default:
		return Result{}, fmt.Errorf("неподдерживаемый протокол пакета %q", packet.Protocol)
	}

	current, err := n.findStartFrom(packet.Source, from)
	if err != nil {
		return Result{}, err
	}
	result := Result{Status: StatusUnreachable}
	if current == nil {
		result.Reason = fmt.Sprintf("нет стартового устройства для %s", packet.Source)
		return result, nil
	}

	visited := make(map[*Device]bool)
	for {
		// Повторное устройство включаем в путь, чтобы показать замыкание петли.
		result.Path = append(result.Path, current.Name)
		if visited[current] {
			result.Reason = fmt.Sprintf("петля маршрутизации на устройстве %q", current.Name)
			return result, nil
		}
		visited[current] = true
		if !current.Allows(packet) {
			result.Status = StatusDenied
			result.Reason = fmt.Sprintf("ACL устройства %q запрещает пакет", current.Name)
			return result, nil
		}
		next, err := n.NextDevice(current, packet.Destination)
		if err != nil {
			result.Reason = err.Error()
			return result, nil
		}
		if next == nil {
			result.Status = StatusAllowed
			return result, nil
		}
		current = next
	}
}

func (n *Network) findStartFrom(src netip.Addr, from string) (*Device, error) {
	if from == "" {
		return n.FindStart(src)
	}
	for _, device := range n.devices {
		if device.Name != from {
			continue
		}
		for _, iface := range device.Interfaces {
			if iface.Network.Contains(src) {
				return device, nil
			}
		}
		return nil, fmt.Errorf("источник %s не входит в напрямую подключённые подсети устройства %q", src, from)
	}
	return nil, fmt.Errorf("стартовое устройство %q не найдено", from)
}

// NewNetwork строит сеть из устройств, проверенных LoadDevices.
func NewNetwork(devices []*Device) (*Network, error) {
	if len(devices) == 0 {
		return nil, fmt.Errorf("сеть не содержит устройств")
	}
	network := &Network{
		devices: append([]*Device(nil), devices...),
		byIP:    make(map[netip.Addr]*Device),
	}
	names := make(map[string]bool)
	for _, device := range network.devices {
		if device == nil {
			return nil, fmt.Errorf("сеть содержит nil вместо устройства")
		}
		if names[device.Name] {
			return nil, fmt.Errorf("повтор имени устройства %q", device.Name)
		}
		names[device.Name] = true
		for _, iface := range device.Interfaces {
			if previous, exists := network.byIP[iface.Address]; exists {
				return nil, fmt.Errorf("повтор IP интерфейса %s у устройств %q и %q", iface.Address, previous.Name, device.Name)
			}
			network.byIP[iface.Address] = device
		}
	}
	return network, nil
}

// FindStart ищет устройство, в напрямую подключённую подсеть которого входит src.
// Если такого устройства нет, возвращает nil, nil (путь недоступен).
// Несколько подходящих устройств считаются ошибкой неоднозначности.
func (n *Network) FindStart(src netip.Addr) (*Device, error) {
	if !src.Is4() {
		return nil, fmt.Errorf("источник должен быть IPv4-адресом")
	}
	var start *Device
	for _, device := range n.devices {
		for _, iface := range device.Interfaces {
			if !iface.Network.Contains(src) {
				continue
			}
			if start != nil {
				return nil, fmt.Errorf("неоднозначный источник %s: подходят устройства %q и %q", src, start.Name, device.Name)
			}
			start = device
			break // Несколько подходящих интерфейсов одного устройства допустимы.
		}
	}
	return start, nil
}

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

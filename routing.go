package netopia

import (
	"fmt"
	"net/netip"
)

// NextDevice выбирает маршрут к dst из текущего устройства сети.
// nil, nil означает прямую доставку; устройство, nil — переход к next-hop.
// Отсутствие маршрута или недоступный next-hop возвращаются как ошибка,
// которую обход пути должен преобразовать в UNREACHABLE.
func (n *Network) NextDevice(current *Device, dst netip.Addr) (*Device, error) {
	if current == nil {
		return nil, fmt.Errorf("не задано текущее устройство")
	}
	if !dst.Is4() {
		return nil, fmt.Errorf("назначение должно быть IPv4-адресом")
	}

	bestBits := -1
	var nextHop netip.Addr // Невалидный адрес обозначает прямую доставку.
	for _, iface := range current.Interfaces {
		if iface.Network.Contains(dst) && iface.Network.Bits() > bestBits {
			bestBits = iface.Network.Bits()
		}
	}
	for _, route := range current.Routes {
		// Строгое сравнение сохраняет приоритет прямого маршрута при равенстве
		// и первого из одинаково специфичных статических маршрутов.
		if route.Destination.Contains(dst) && route.Destination.Bits() > bestBits {
			bestBits = route.Destination.Bits()
			nextHop = route.NextHop
		}
	}
	if bestBits == -1 {
		return nil, fmt.Errorf("устройство %q: нет маршрута к %s", current.Name, dst)
	}
	if !nextHop.IsValid() {
		return nil, nil
	}

	// Проверяем только выбранный маршрут, без перехода к менее специфичным.
	next, exists := n.byIP[nextHop]
	if !exists {
		return nil, fmt.Errorf("устройство %q: next-hop %s отсутствует в конфигурациях", current.Name, nextHop)
	}
	if next == current {
		return nil, fmt.Errorf("устройство %q: next-hop %s указывает на само устройство", current.Name, nextHop)
	}
	for _, iface := range current.Interfaces {
		if iface.Network.Contains(nextHop) {
			return next, nil
		}
	}
	return nil, fmt.Errorf("устройство %q: next-hop %s не входит в напрямую подключённые подсети", current.Name, nextHop)
}

package netopia

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// ParseDevice читает конфиг одного устройства. При ошибке частичный результат не возвращается.
// Имя файла добавляет вызывающий код: парсер работает с любым источником текста.
func ParseDevice(r io.Reader) (*Device, error) {
	device := &Device{}
	scanner := bufio.NewScanner(r)
	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		key, value, ok := strings.Cut(text, ":")
		if !ok {
			return nil, fmt.Errorf("строка %d: отсутствует ':'", line)
		}
		if err := parseDeviceLine(device, strings.TrimSpace(key), strings.Fields(value)); err != nil {
			return nil, fmt.Errorf("строка %d: %w", line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("чтение строки %d: %w", line+1, err)
	}
	if device.Name == "" {
		return nil, fmt.Errorf("конфиг: отсутствует device")
	}
	return device, nil
}

func parseDeviceLine(device *Device, key string, fields []string) error {
	switch key {
	case "device":
		if len(fields) != 1 {
			return fmt.Errorf("ожидается device: <имя>")
		}
		if device.Name != "" {
			return fmt.Errorf("повторное объявление device")
		}
		device.Name = fields[0]
	case "interface":
		iface, err := parseInterface(fields)
		if err != nil {
			return err
		}
		for _, existing := range device.Interfaces {
			if existing.Name == iface.Name {
				return fmt.Errorf("повтор имени интерфейса %q", iface.Name)
			}
			if existing.Address == iface.Address {
				return fmt.Errorf("повтор IP интерфейса %s", iface.Address)
			}
		}
		device.Interfaces = append(device.Interfaces, iface)
	case "route":
		route, err := parseRoute(fields)
		if err != nil {
			return err
		}
		device.Routes = append(device.Routes, route)
	case "acl":
		rule, err := parseACL(fields)
		if err != nil {
			return err
		}
		device.ACL = append(device.ACL, rule)
	default:
		return fmt.Errorf("неизвестная директива %q", key)
	}
	return nil
}

func parseInterface(fields []string) (Interface, error) {
	if len(fields) != 2 {
		return Interface{}, fmt.Errorf("ожидается interface: <имя> <IPv4/маска>")
	}
	prefix, err := parseIPv4Prefix(fields[1])
	if err != nil {
		return Interface{}, err
	}
	return Interface{Name: fields[0], Address: prefix.Addr(), Network: prefix.Masked()}, nil
}

func parseRoute(fields []string) (Route, error) {
	if len(fields) != 3 || fields[1] != "via" {
		return Route{}, fmt.Errorf("ожидается route: <подсеть> via <IPv4>")
	}
	prefix, err := parseIPv4Prefix(fields[0])
	if err != nil {
		return Route{}, err
	}
	nextHop, err := netip.ParseAddr(fields[2])
	if err != nil || !nextHop.Is4() {
		return Route{}, fmt.Errorf("некорректный IPv4 next-hop %q", fields[2])
	}
	return Route{Destination: prefix.Masked(), NextHop: nextHop}, nil
}

func parseACL(fields []string) (ACLRule, error) {
	if (len(fields) != 5 && len(fields) != 7) || fields[3] != "->" {
		return ACLRule{}, fmt.Errorf("ожидается acl: <allow|deny> <протокол> <src> -> <dst> [port <номер>]")
	}
	rule := ACLRule{Action: Action(fields[0]), Protocol: Protocol(fields[1])}
	if rule.Action != ActionAllow && rule.Action != ActionDeny {
		return ACLRule{}, fmt.Errorf("неизвестное действие ACL %q", fields[0])
	}
	switch rule.Protocol {
	case ProtocolTCP, ProtocolUDP, ProtocolICMP, ProtocolIP:
	default:
		return ACLRule{}, fmt.Errorf("неизвестный протокол ACL %q", fields[1])
	}
	var err error
	rule.Source, err = parseACLPrefix(fields[2])
	if err != nil {
		return ACLRule{}, fmt.Errorf("источник ACL: %w", err)
	}
	rule.Destination, err = parseACLPrefix(fields[4])
	if err != nil {
		return ACLRule{}, fmt.Errorf("назначение ACL: %w", err)
	}
	if len(fields) == 7 {
		if fields[5] != "port" {
			return ACLRule{}, fmt.Errorf("ожидается port <номер>")
		}
		if rule.Protocol != ProtocolTCP && rule.Protocol != ProtocolUDP {
			return ACLRule{}, fmt.Errorf("порт допустим только для TCP/UDP")
		}
		port, err := strconv.ParseUint(fields[6], 10, 16)
		if err != nil || port == 0 {
			return ACLRule{}, fmt.Errorf("порт %q должен быть числом от 1 до 65535", fields[6])
		}
		value := uint16(port)
		rule.Port = &value
	}
	return rule, nil
}

// parseIPv4Prefix сохраняет адрес до Masked(), чтобы не потерять IP интерфейса.
func parseIPv4Prefix(value string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("некорректный IPv4-префикс %q", value)
	}
	return prefix, nil
}

func parseACLPrefix(value string) (netip.Prefix, error) {
	if value == "any" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), nil
	}
	prefix, err := parseIPv4Prefix(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	return prefix.Masked(), nil
}

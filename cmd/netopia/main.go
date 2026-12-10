package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/artemradugin/netopia"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}

type reachOptions struct {
	configs string
	from    string
	packet  netopia.Packet
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "Пример запуска из корня проекта:")
		fmt.Fprintln(stdout, "go run ./cmd/netopia reach --configs ./examples --src 10.0.1.10 --dst 10.0.3.20 --proto tcp --port 22")
		fmt.Fprintln(stdout, "Протокол: tcp, udp или icmp. Для TCP/UDP укажите порт 1–65535; для ICMP уберите --port вместе со значением.")
		fmt.Fprintln(stdout, "Если источнику подходят несколько устройств, укажите --from <имя устройства>.")
		return nil
	}
	if len(args) == 0 || args[0] != "reach" {
		return fmt.Errorf("ожидается команда reach; справка: go run ./cmd/netopia --help")
	}
	options, err := parseReachOptions(args[1:], stderr)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	result, err := executeReach(options)
	if err != nil {
		return err
	}
	writeResult(stdout, result)
	return nil
}

func parseReachOptions(args []string, stderr io.Writer) (reachOptions, error) {
	flags := flag.NewFlagSet("reach", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("configs", "./examples", "директория с файлами .conf")
	from := flags.String("from", "", "стартовое устройство (по умолчанию выбирается автоматически)")
	src := flags.String("src", "", "IPv4 источника (обязательно)")
	dst := flags.String("dst", "", "IPv4 назначения (обязательно)")
	proto := flags.String("proto", "", "tcp, udp или icmp (обязательно)")
	port := flags.Int("port", 0, "порт назначения для TCP/UDP: 1–65535")
	if err := flags.Parse(args); err != nil {
		return reachOptions{}, err
	}
	if flags.NArg() != 0 {
		return reachOptions{}, fmt.Errorf("неожиданные аргументы: %s", strings.Join(flags.Args(), " "))
	}
	if *dir == "" {
		return reachOptions{}, fmt.Errorf("--configs не должен быть пустым")
	}
	source, err := netip.ParseAddr(*src)
	if err != nil || !source.Is4() {
		return reachOptions{}, fmt.Errorf("--src должен содержать IPv4-адрес")
	}
	destination, err := netip.ParseAddr(*dst)
	if err != nil || !destination.Is4() {
		return reachOptions{}, fmt.Errorf("--dst должен содержать IPv4-адрес")
	}
	portSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "port" {
			portSet = true
		}
	})
	protocol := netopia.Protocol(*proto)
	if err := validatePort(protocol, *port, portSet); err != nil {
		return reachOptions{}, err
	}
	return reachOptions{
		configs: *dir,
		from:    *from,
		packet: netopia.Packet{
			Source: source, Destination: destination,
			Protocol: protocol, Port: uint16(*port),
		},
	}, nil
}

func validatePort(protocol netopia.Protocol, port int, portSet bool) error {
	switch protocol {
	case netopia.ProtocolTCP, netopia.ProtocolUDP:
		if !portSet || port < 1 || port > 65535 {
			return fmt.Errorf("для TCP/UDP требуется --port от 1 до 65535")
		}
	case netopia.ProtocolICMP:
		if portSet {
			return fmt.Errorf("для ICMP --port не указывается")
		}
	default:
		return fmt.Errorf("--proto должен быть tcp, udp или icmp")
	}
	return nil
}

func executeReach(options reachOptions) (netopia.Result, error) {
	devices, err := netopia.LoadDevices(options.configs)
	if err != nil {
		return netopia.Result{}, err
	}
	network, err := netopia.NewNetwork(devices)
	if err != nil {
		return netopia.Result{}, err
	}
	return network.ReachFrom(options.packet, options.from)
}

func writeResult(stdout io.Writer, result netopia.Result) {
	fmt.Fprintln(stdout, result.Status)
	path := strings.Join(result.Path, " -> ")
	if path == "" {
		path = "(пустой)"
	}
	fmt.Fprintln(stdout, "Путь:", path)
	if result.Reason != "" {
		fmt.Fprintln(stdout, "Причина:", result.Reason)
	}
}

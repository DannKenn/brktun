package config

import (
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

type hevTuning struct {
	main, misc string
	workers    int
	ipv6Only   bool
}

type hevOption struct {
	key      string
	misc     bool
	validate func(string) bool
}

var hevNativeOptions = [...]hevOption{
	{"udp_port", false, validHevUDPPort},
	{"udp_listen_address", false, hevIP(false, false)},
	{"udp_public_address_v4", false, hevIP(true, false)},
	{"udp_public_address_v6", false, hevIP(false, true)},
	{"bind_address", false, hevIP(false, false)},
	{"bind_address_v4", false, hevIP(true, false)},
	{"bind_address_v6", false, hevIP(false, true)},
	{"bind_interface", false, validHevInterface},
	{"domain_address_type", false, hevEnum("unspec", "ipv4", "ipv6")},
	{"mark", false, hevEnum("0", "0x0", "00")},
	{"task_stack_size", true, hevPositiveInt(16_777_216)},      // 16 MiB
	{"udp_recv_buffer_size", true, hevPositiveInt(67_108_864)}, // 64 MiB
	{"udp_copy_buffer_nums", true, hevPositiveInt(1024)},
	{"connect_timeout", true, hevPositiveInt(math.MaxInt32)},
	{"tcp_read_write_timeout", true, hevPositiveInt(math.MaxInt32)},
	{"udp_new_timeout", true, hevPositiveInt(math.MaxInt32)},
	{"udp_read_write_timeout", true, hevPositiveInt(math.MaxInt32)},
	{"limit_nofile", true, hevPositiveInt(math.MaxInt32)},
	{"log_file", true, hevEnum("stderr", "stdout", "null")},
	{"log_level", true, hevEnum("debug", "info", "warn", "error")},
}

func hevOptionKey(key string) string { return "HEV_" + strings.ToUpper(key) }

func parseHevTuning(env map[string]string, addr netip.Addr) (hevTuning, error) {
	workers, err := parseResolvInt(env["HEV_WORKERS"], 1, 1, 64, "HEV_WORKERS")
	if err != nil {
		return hevTuning{}, err
	}
	if _, err := parseResolvInt(env["HEV_PORT"], hevPort, hevPort, hevPort, "HEV_PORT (reserved by transport policy)"); err != nil {
		return hevTuning{}, err
	}
	ipv6Only, err := parseEnvBool("HEV_LISTEN_IPV6_ONLY", env["HEV_LISTEN_IPV6_ONLY"], addr.Is6())
	if err != nil {
		return hevTuning{}, err
	}
	if ipv6Only && !addr.Is6() {
		return hevTuning{}, fmt.Errorf("HEV_LISTEN_IPV6_ONLY requires an IPv6 listen address")
	}
	fastOpen, err := parseEnvBool("HEV_TCP_FASTOPEN", env["HEV_TCP_FASTOPEN"], false)
	if err != nil {
		return hevTuning{}, err
	}
	var main, misc strings.Builder
	if fastOpen {
		main.WriteString("  tcp-fastopen: true\n")
	}
	for _, opt := range hevNativeOptions {
		key := hevOptionKey(opt.key)
		value := strings.TrimSpace(env[key])
		if value == "" {
			value = mapHevLogDefault(opt.key)
		}
		if value == "" {
			continue
		}
		if !opt.validate(value) {
			return hevTuning{}, fmt.Errorf("invalid %s", key)
		}
		dst := &main
		if opt.misc {
			dst = &misc
		}
		dst.WriteString("  ")
		dst.WriteString(strings.ReplaceAll(opt.key, "_", "-"))
		dst.WriteString(": ")
		dst.WriteString(strconv.Quote(value))
		dst.WriteByte('\n')
	}
	return hevTuning{main: main.String(), misc: misc.String(), workers: workers, ipv6Only: ipv6Only}, nil
}

func mapHevLogDefault(key string) string {
	switch key {
	case "log_file":
		return "stderr"
	case "log_level":
		return "warn"
	default:
		return ""
	}
}

func hevPositiveInt(maxValue int) func(string) bool {
	return func(raw string) bool {
		n, err := strconv.Atoi(raw)
		return err == nil && n > 0 && n <= maxValue
	}
}

func hevEnum(values ...string) func(string) bool {
	return func(raw string) bool {
		for _, value := range values {
			if value == raw {
				return true
			}
		}
		return false
	}
}

func hevIP(v4, v6 bool) func(string) bool {
	return func(raw string) bool {
		ip, err := netip.ParseAddr(raw)
		return err == nil && ip.Zone() == "" && !ip.IsMulticast() && (!v4 || ip.Is4()) && (!v6 || ip.Is6() && !ip.Is4In6())
	}
}

func validHevInterface(raw string) bool {
	if len(raw) > 15 || raw == "." || raw == ".." {
		return false
	}
	const allowed = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_."
	return strings.Trim(raw, allowed) == ""
}

func validHevUDPPort(raw string) bool {
	first, last, isRange := strings.Cut(raw, "-")
	start, err := strconv.ParseUint(first, 10, 16)
	if err != nil {
		return false
	}
	if !isRange {
		return true
	}
	end, err := strconv.ParseUint(last, 10, 16)
	return err == nil && start != 0 && end >= start
}

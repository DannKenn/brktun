//go:build linux

package netpath

import (
	"encoding/binary"
	"encoding/hex"
	"io/fs"
	"math/bits"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	defaultProcNetDir = "/proc/net"
	routeFlagUp       = 1
	procRouteTable    = "route"
)

type mainRoute struct {
	destination netip.Prefix
	gateway     netip.Addr
	metric      uint64
}

// routeInstalled reports whether the main routing table, read from procNet,
// already sends destination ("default" or a CIDR) via gateway. For the default
// route only the lowest-metric entry counts. An unreadable table reports
// false so that the route is written again.
func routeInstalled(procNet, destination, gateway string) bool {
	via, err := netip.ParseAddr(gateway)
	if err != nil {
		return false
	}
	var want netip.Prefix
	if destination == "default" {
		want = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		if via.Is6() {
			want = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
	} else if want, err = netip.ParsePrefix(destination); err != nil {
		return false
	}
	name, parse := "ipv6_route", parseRouteV6
	if via.Is4() {
		name, parse = procRouteTable, parseRouteV4
	}
	data, err := fs.ReadFile(os.DirFS(procNet), name)
	if err != nil {
		return false
	}
	var best mainRoute
	found := false
	for line := range strings.Lines(string(data)) {
		route, ok := parse(strings.Fields(line))
		if !ok || route.destination != want {
			continue
		}
		if destination != "default" {
			if route.gateway == via {
				return true
			}
			continue
		}
		if !found || route.metric < best.metric {
			best, found = route, true
		}
	}
	return found && best.gateway == via
}

// parseRouteV4 parses one /proc/net/route row.
func parseRouteV4(fields []string) (mainRoute, bool) {
	if len(fields) < 8 {
		return mainRoute{}, false
	}
	var words [3]uint32
	for i, field := range []string{fields[1], fields[2], fields[7]} {
		value, err := strconv.ParseUint(field, 16, 32)
		if err != nil {
			return mainRoute{}, false
		}
		words[i] = uint32(value)
	}
	flags, flagsErr := strconv.ParseUint(fields[3], 16, 32)
	metric, metricErr := strconv.ParseUint(fields[6], 10, 32)
	if flagsErr != nil || metricErr != nil || flags&routeFlagUp == 0 {
		return mainRoute{}, false
	}
	// The kernel prints network-order addresses as host (little-endian) words.
	var destination, gateway [4]byte
	binary.LittleEndian.PutUint32(destination[:], words[0])
	binary.LittleEndian.PutUint32(gateway[:], words[1])
	return mainRoute{
		destination: netip.PrefixFrom(netip.AddrFrom4(destination), bits.OnesCount32(words[2])),
		gateway:     netip.AddrFrom4(gateway),
		metric:      metric,
	}, true
}

// parseRouteV6 parses one /proc/net/ipv6_route row. The kernel lists its
// unreachable placeholders on lo, which are not main-table routes.
func parseRouteV6(fields []string) (mainRoute, bool) {
	if len(fields) < 10 || fields[9] == "lo" {
		return mainRoute{}, false
	}
	destination, destinationErr := hex.DecodeString(fields[0])
	gateway, gatewayErr := hex.DecodeString(fields[4])
	length, lengthErr := strconv.ParseUint(fields[1], 16, 8)
	metric, metricErr := strconv.ParseUint(fields[5], 16, 32)
	flags, flagsErr := strconv.ParseUint(fields[8], 16, 32)
	if destinationErr != nil || gatewayErr != nil || lengthErr != nil || metricErr != nil || flagsErr != nil ||
		len(destination) != 16 || len(gateway) != 16 || flags&routeFlagUp == 0 {
		return mainRoute{}, false
	}
	return mainRoute{
		destination: netip.PrefixFrom(netip.AddrFrom16([16]byte(destination)), int(length)),
		gateway:     netip.AddrFrom16([16]byte(gateway)),
		metric:      metric,
	}, true
}

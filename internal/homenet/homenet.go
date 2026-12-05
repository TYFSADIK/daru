// Package homenet tells which home network this computer is on, and which
// device (by hardware address) is behind an IP address, so Daru can keep the
// devices of several homes apart.
package homenet

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Network is the network this computer is connected to.
type Network struct {
	ID         string `json:"id"` // "gw-<router MAC>", or "net-<subnet>" when unknown
	SSID       string `json:"ssid,omitempty"`
	Iface      string `json:"iface,omitempty"`
	Gateway    string `json:"gateway,omitempty"`
	GatewayMAC string `json:"gateway_mac,omitempty"`
	Subnet     string `json:"subnet,omitempty"`
	SelfIP     string `json:"self_ip,omitempty"`
}

var (
	mu      sync.Mutex
	cur     Network
	curAt   time.Time
	arp     map[string]string
	arpAt   time.Time
	procDir = "/proc"
)

// Current returns the network behind the default route, checked at most
// every 10 seconds.
func Current() Network {
	mu.Lock()
	defer mu.Unlock()
	if time.Since(curAt) < 10*time.Second {
		return cur
	}
	cur, curAt = detect(), time.Now()
	return cur
}

func detect() Network {
	var n Network
	iface, gw := defaultRoute()
	if iface == "" {
		return n
	}
	n.Iface, n.Gateway = iface, gw
	if ifc, err := net.InterfaceByName(iface); err == nil {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				n.SelfIP, n.Subnet = p.Addr().String(), p.Masked().String()
				break
			}
		}
	}
	if gw != "" {
		n.GatewayMAC = readARP()[gw]
	}
	n.SSID = ssid(iface)
	switch {
	case n.GatewayMAC != "":
		n.ID = "gw-" + n.GatewayMAC
	case n.Subnet != "":
		n.ID = "net-" + n.Subnet
	}
	return n
}

// defaultRoute reads the IPv4 default route from /proc/net/route.
func defaultRoute() (iface, gateway string) {
	f, err := os.Open(procDir + "/net/route")
	if err != nil {
		return "", ""
	}
	defer func() { _ = f.Close() }()
	best := uint64(1 << 62)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		metric, err := strconv.ParseUint(f[6], 10, 62)
		if err != nil || metric >= best {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], binary.BigEndian.Uint32(b))
		best, iface, gateway = metric, f[0], netip.AddrFrom4(ip).String()
	}
	return iface, gateway
}

func ssid(iface string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "iw", "dev", iface, "link").Output() // #nosec G204 -- fixed program; the interface name comes from the routing table
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "SSID:") {
			return strings.TrimSpace(strings.TrimPrefix(t, "SSID:"))
		}
	}
	return ""
}

func readARP() map[string]string {
	out := map[string]string{}
	f, err := os.Open(procDir + "/net/arp")
	if err != nil {
		return out
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 4 && f[2] != "0x0" && f[3] != "00:00:00:00:00:00" {
			out[f[0]] = strings.ToLower(f[3])
		}
	}
	return out
}

// MACFor returns the hardware address of a device on the local network, or
// "" when it is not known.
func MACFor(ip string) string {
	mu.Lock()
	defer mu.Unlock()
	if arp == nil || time.Since(arpAt) > 5*time.Second {
		arp, arpAt = readARP(), time.Now()
	}
	return arp[ip]
}

// IsSelf reports whether an address belongs to this computer.
func IsSelf(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
			return true
		}
	}
	return false
}

// DeviceKey is how a device is told apart: "self" for this computer, its
// hardware address when known, otherwise its IP address.
func DeviceKey(ip string) string {
	if IsSelf(ip) {
		return "self"
	}
	if m := MACFor(ip); m != "" {
		return m
	}
	return ip
}

// Private reports a randomized hardware address (phones and laptops use
// a different one on each Wi-Fi network).
func Private(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := hex.DecodeString(mac[:2])
	return err == nil && b[0]&0x02 != 0
}

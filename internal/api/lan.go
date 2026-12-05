package api

import (
	"net"
	"strings"
)

// AllowListener accepts connections only from the allowed networks and
// closes every other one before any TLS or HTTP is spoken, so the LAN
// entrance is invisible from networks that are not home.
type AllowListener struct {
	net.Listener
	Allow []*net.IPNet
	// OnRefuse, when set, is told about each refused address.
	OnRefuse func(addr string)
}

// Accept returns the next allowed connection.
func (l *AllowListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		ip := net.ParseIP(strings.TrimPrefix(host, "::ffff:"))
		if ip != nil && (ip.IsLoopback() || allowedIP(ip, l.Allow)) {
			return c, nil
		}
		if l.OnRefuse != nil {
			l.OnRefuse(host)
		}
		_ = c.Close()
	}
}

func allowedIP(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

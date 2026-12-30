package outbound

import (
	"net"
	"testing"
)

func validX365Option() X365Option {
	return X365Option{
		Name:              "x365-test",
		Server:            "edge.example",
		Port:              443,
		UUID:              "00112233-4455-6677-8899-aabbccddeeff",
		Host:              "authority.example",
		Path:              "/tunnel",
		SNI:               "reality.example",
		ClientFingerprint: "chrome",
		RealityOpts: RealityOptions{
			PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			ShortID:   "0123456789abcdef",
		},
		UDP: true,
	}
}

func TestNewX365SupportsConfirmedH2AndUDP(t *testing.T) {
	adapter, err := NewX365(validX365Option())
	if err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	if !adapter.SupportUDP() {
		t.Fatal("x365 adapter should advertise UDP when enabled")
	}
	if adapter.Type().String() != "X365" {
		t.Fatalf("unexpected adapter type %s", adapter.Type())
	}
}

func TestNewX365RejectsUnknownTransport(t *testing.T) {
	option := validX365Option()
	option.Transport = "h3"
	if _, err := NewX365(option); err == nil {
		t.Fatal("expected unsupported transport error")
	}
}

func TestNewX365RejectsConflictingServerNames(t *testing.T) {
	option := validX365Option()
	option.ServerName = "other.example"
	if _, err := NewX365(option); err == nil {
		t.Fatal("expected conflicting SNI error")
	}
}

func TestX365UDPDestination(t *testing.T) {
	ipv4 := net.IP{192, 0, 2, 1}
	ipv6 := net.ParseIP("fe80::1")
	v4 := &net.UDPAddr{IP: ipv4, Port: 53}
	v6 := &net.UDPAddr{IP: ipv6, Port: 53, Zone: "eth0"}
	for _, tc := range []struct {
		name   string
		bound  *net.UDPAddr
		addr   net.Addr
		accept bool
	}{
		{"mapped IPv4", v4, &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 53}, true},
		{"different IP", v4, &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 53}, false},
		{"different port", v4, &net.UDPAddr{IP: ipv4, Port: 54}, false},
		{"same zone", v6, &net.UDPAddr{IP: ipv6, Port: 53, Zone: "eth0"}, true},
		{"different zone", v6, &net.UDPAddr{IP: ipv6, Port: 53, Zone: "eth1"}, false},
		{"other address type", v4, &net.TCPAddr{IP: ipv4, Port: 53}, true},
		{"missing binding", nil, v4, false},
		{"nil destination", v4, nil, false},
		{"nil UDP address", v4, (*net.UDPAddr)(nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := x365PacketConn{rAddr: tc.bound}
			if conn.matchesDestination(tc.addr) != tc.accept {
				t.Fatalf("unexpected destination match for %v and %v", tc.bound, tc.addr)
			}
		})
	}
}

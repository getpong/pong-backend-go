// Package fakedns is a minimal authoritative-looking DNS server on a local
// UDP port, for tests only. It answers A, AAAA, TXT, NS, MX and CNAME queries
// from a fixed zone, returns NXDOMAIN for names not in the zone and NOERROR
// with no answer for record types a known name does not have, and records
// every question it receives. Like a recursive resolver, a query for a name
// with a CNAME (other than a CNAME query, answered with the CNAME alone)
// follows the chain within the zone and answers with every CNAME on the way
// and the final name's records of the queried type, or NXDOMAIN with the
// chain when it ends at a name not in the zone (a dangling alias).
package fakedns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Records are the records of one name.
type Records struct {
	A   []string // IPv4 or IPv6 literals; IPv6 ones are served as AAAA
	TXT []string
	NS  []string // host names, served rooted
	MX  []string // host names, served rooted with preference 10
	// CNAME, if set, is the canonical name (served rooted); the name's
	// other records are then ignored.
	CNAME string
	// Delay, if set, delays the answers to A and AAAA queries for this
	// name (a slow or, if long, black-holed name).
	Delay time.Duration
	// Drop, if set, leaves every query for this name unanswered.
	Drop bool
}

// Server is a running fake DNS server.
type Server struct {
	// Addr is the server's address ("127.0.0.1:port").
	Addr string
	zone map[string]Records

	mu        sync.Mutex
	questions []string
}

const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
)

// Start runs a server for zone (names case-insensitive, with or without the
// trailing dot) until the test ends.
func Start(t testing.TB, zone map[string]Records) *Server {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("udp listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	s := &Server{Addr: pc.LocalAddr().String(), zone: map[string]Records{}}
	for name, r := range zone {
		s.zone[canonical(name)] = r
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp, delay := s.respond(buf[:n])
			switch {
			case resp == nil:
			case delay > 0:
				time.AfterFunc(delay, func() { pc.WriteTo(resp, from) })
			default:
				pc.WriteTo(resp, from)
			}
		}
	}()
	return s
}

// AddrPort returns the server address.
func (s *Server) AddrPort() netip.AddrPort {
	return netip.MustParseAddrPort(s.Addr)
}

// Questions returns the questions received so far, as "name TYPE" with the
// name exactly as queried (lower-cased, rooted).
func (s *Server) Questions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.questions...)
}

// Names returns the distinct names queried so far.
func (s *Server) Names() []string {
	seen := map[string]bool{}
	var out []string
	for _, q := range s.Questions() {
		n := q[:strings.IndexByte(q, ' ')]
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func canonical(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

func typeName(t uint16) string {
	switch t {
	case typeA:
		return "A"
	case typeNS:
		return "NS"
	case typeCNAME:
		return "CNAME"
	case typeMX:
		return "MX"
	case typeTXT:
		return "TXT"
	case typeAAAA:
		return "AAAA"
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// respond returns the answer to q and how long to wait before sending it.
func (s *Server) respond(q []byte) ([]byte, time.Duration) {
	if len(q) < 12 {
		return nil, 0
	}
	// Question: QNAME labels, then QTYPE and QCLASS.
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if i+1+l > len(q) {
			return nil, 0
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += l + 1
	}
	i += 5
	if i > len(q) {
		return nil, 0
	}
	name := canonical(strings.Join(labels, "."))
	if len(labels) == 0 {
		name = "."
	}
	question := q[12:i]
	qtype := binary.BigEndian.Uint16(q[i-4 : i-2])

	s.mu.Lock()
	s.questions = append(s.questions, name+" "+typeName(qtype))
	s.mu.Unlock()

	resp := make([]byte, 12, 512)
	copy(resp[0:2], q[0:2]) // ID
	binary.BigEndian.PutUint16(resp[4:], 1)
	resp = append(resp, question...)

	type rr struct {
		owner []byte // nil: the question name
		typ   uint16
		data  []byte
	}
	var answers []rr
	var delay time.Duration
	flags := uint16(0x8580) // response, AA, RD, RA, NOERROR
	owner := []byte(nil)
	for cur, hops := name, 0; ; hops++ {
		rec, ok := s.zone[cur]
		if !ok || hops > 8 {
			flags = 0x8583 // NXDOMAIN
			break
		}
		if rec.CNAME != "" {
			target := canonical(rec.CNAME)
			answers = append(answers, rr{owner, typeCNAME, encodeName(target)})
			if qtype == typeCNAME {
				break
			}
			cur, owner = target, encodeName(target)
			continue
		}
		if rec.Drop {
			return nil, 0
		}
		if qtype == typeA || qtype == typeAAAA {
			delay = rec.Delay
		}
		for _, data := range rdata(rec, qtype) {
			answers = append(answers, rr{owner, qtype, data})
		}
		break
	}
	binary.BigEndian.PutUint16(resp[2:], flags)
	binary.BigEndian.PutUint16(resp[6:], uint16(len(answers)))
	for _, a := range answers {
		if a.owner == nil {
			resp = append(resp, 0xc0, 12) // pointer to the question name
		} else {
			resp = append(resp, a.owner...)
		}
		resp = binary.BigEndian.AppendUint16(resp, a.typ)
		resp = binary.BigEndian.AppendUint16(resp, 1) // IN
		resp = binary.BigEndian.AppendUint32(resp, 60)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(a.data)))
		resp = append(resp, a.data...)
	}
	return resp, delay
}

// rdata returns the RDATA of rec's records of type qtype.
func rdata(rec Records, qtype uint16) [][]byte {
	var out [][]byte
	switch qtype {
	case typeA, typeAAAA:
		for _, a := range rec.A {
			ip := netip.MustParseAddr(a)
			if ip.Is4() && qtype == typeA {
				b := ip.As4()
				out = append(out, b[:])
			} else if ip.Is6() && qtype == typeAAAA {
				b := ip.As16()
				out = append(out, b[:])
			}
		}
	case typeTXT:
		for _, txt := range rec.TXT {
			out = append(out, append([]byte{byte(len(txt))}, txt...))
		}
	case typeNS:
		for _, ns := range rec.NS {
			out = append(out, encodeName(canonical(ns)))
		}
	case typeMX:
		for _, mx := range rec.MX {
			out = append(out, append([]byte{0, 10}, encodeName(canonical(mx))...))
		}
	}
	return out
}

func encodeName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

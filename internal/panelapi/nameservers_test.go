package panelapi

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// testNameServer answers questions over UDP as a zone's own name server
// does, with authoritative answers: the TXT values set for a name, no
// records for a name set without values, "no such name" for others.
type testNameServer struct {
	conn  net.PacketConn
	mu    sync.Mutex
	txt   map[string][]string
	quiet bool
	asked int
}

func startNameServer(t *testing.T) *testNameServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ns := &testNameServer{conn: conn, txt: map[string][]string{}}
	t.Cleanup(func() { conn.Close() })
	go ns.serve()
	return ns
}

func (ns *testNameServer) addr() string { return ns.conn.LocalAddr().String() }

func (ns *testNameServer) set(name string, values ...string) {
	ns.mu.Lock()
	ns.txt[name] = values
	ns.mu.Unlock()
}

func (ns *testNameServer) unset(name string) {
	ns.mu.Lock()
	delete(ns.txt, name)
	ns.mu.Unlock()
}

// setQuiet makes it drop questions, as a server out of reach.
func (ns *testNameServer) setQuiet(quiet bool) {
	ns.mu.Lock()
	ns.quiet = quiet
	ns.mu.Unlock()
}

func (ns *testNameServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := ns.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if out := ns.answer(buf[:n]); out != nil {
			_, _ = ns.conn.WriteTo(out, from)
		}
	}
}

// answer builds the answer to a question (RFC 1035), or nil to stay
// silent.
func (ns *testNameServer) answer(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	i, labels := 12, []string{}
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if l > 63 || i+1+l >= len(q) {
			return nil
		}
		labels = append(labels, string(q[i+1:i+1+l]))
		i += 1 + l
	}
	if i+5 > len(q) {
		return nil
	}
	end := i + 5 // the root label, the type and the class
	qtype := binary.BigEndian.Uint16(q[i+1:])
	name := strings.ToLower(strings.Join(labels, "."))
	ns.mu.Lock()
	ns.asked++
	quiet := ns.quiet
	values, known := ns.txt[name]
	ns.mu.Unlock()
	if quiet {
		return nil
	}
	if qtype != 16 { // TXT
		values = nil
	}
	rcode := byte(0)
	if !known {
		rcode = 3 // no such name
	}
	// An answer (QR), authoritative (AA), with the question's RD.
	out := []byte{q[0], q[1], 0x84 | q[2]&0x01, rcode, 0, 1, 0, byte(len(values)), 0, 0, 0, 0}
	out = append(out, q[12:end]...)
	for _, v := range values {
		// The question's name, TXT, IN, a TTL of 60 seconds.
		out = append(out, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60)
		out = binary.BigEndian.AppendUint16(out, uint16(len(v)+1))
		out = append(out, byte(len(v)))
		out = append(out, v...)
	}
	return out
}

func TestWaitAtNameServers(t *testing.T) {
	a, b := startNameServer(t), startNameServer(t)
	// Documentation addresses stand for the two servers; others cannot be
	// reached.
	route := map[string]string{"192.0.2.1:53": a.addr(), "[2001:db8::1]:53": a.addr(), "192.0.2.2:53": b.addr()}
	var mu sync.Mutex
	var dialed []string
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, address)
		mu.Unlock()
		to, ok := route[address]
		if !ok {
			return nil, errors.New("network is unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	dials := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(dialed)
		dialed = nil
		slices.Sort(out)
		return slices.Compact(out)
	}
	dns := &liveDNS{fakeDNS: fakeDNS{
		ns: map[string][]*net.NS{
			"example.test": {{Host: "NS1.host.test."}, {Host: "ns2.host.test."}},
			"inside.test":  {{Host: "ns.inside.test."}},
			"gone.test":    {{Host: "ns.gone.test."}},
		},
		host: map[string][]string{
			"ns1.host.test":  {"192.0.2.1", "2001:db8::1", "2001:db8::2"},
			"ns2.host.test":  {"192.0.2.2", "10.0.0.2", "127.0.0.1", "fe80::1", "::ffff:192.168.1.2", "192.0.2.2"},
			"ns.inside.test": {"10.1.2.3", "127.0.0.1", "192.168.0.1", "::1", "fd00::1", "169.254.1.1", "0.0.0.0", "224.0.0.1"},
			"ns.gone.test":   {"192.0.2.99", "2001:db8::99"},
		},
	}, txt: map[string][]string{}}
	srv, err := NewServer(Config{Auth: &panelauth.Store{}, DoctorDNS: dns, NameServerDial: dial, ACMEDNSWait: 600 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	name := "_acme-challenge.shop.example.test"
	v1, v2 := strings.Repeat("a", 43), strings.Repeat("b", 43)
	wait := func(zone string) error {
		return srv.waitZoneTXT(ctx, zone, "shop."+zone, []string{v1, v2}, time.Hour, "the hint")
	}
	cache := func(values ...string) {
		dns.mu.Lock()
		dns.txt[name] = values
		dns.mu.Unlock()
	}

	// Every name server shows both values, so the wait is over although
	// the resolver here still has no such name.
	a.set(name, v2, "the owner's", v1)
	b.set(name, v1, v2)
	if err := wait("example.test"); err != nil {
		t.Fatal(err)
	}
	// Only public addresses are asked, each once a round, at port 53.
	if got := dials(); !slices.Equal(got, []string{"192.0.2.1:53", "192.0.2.2:53", "[2001:db8::1]:53", "[2001:db8::2]:53"}) {
		t.Fatalf("asked: %v", got)
	}

	// A name server that answers without a value holds the wait, whatever
	// the resolver here says, and is named.
	b.set(name, v1)
	cache(v1, v2)
	if err := wait("example.test"); err == nil || err.Error() != "the name server ns2.host.test does not show the check record yet" {
		t.Fatalf("one lags: %v", err)
	}
	b.set(name)
	if err := wait("example.test"); err == nil || !strings.Contains(err.Error(), "ns2.host.test") {
		t.Fatalf("no records at one: %v", err)
	}
	b.unset(name)
	if err := wait("example.test"); err == nil || !strings.Contains(err.Error(), "ns2.host.test") {
		t.Fatalf("no such name at one: %v", err)
	}

	// The record reaches the slow one while the wait goes on.
	go func() {
		time.Sleep(200 * time.Millisecond)
		b.set(name, v1, v2)
	}()
	if err := wait("example.test"); err != nil {
		t.Fatalf("published late: %v", err)
	}

	// A name server that does not answer is left out.
	b.set(name)
	b.setQuiet(true)
	cache()
	if err := wait("example.test"); err != nil {
		t.Fatalf("one out of reach: %v", err)
	}

	// None answers: public DNS decides.
	a.setQuiet(true)
	cache(v1, v2)
	if err := wait("example.test"); err != nil {
		t.Fatalf("none answers, public DNS shows it: %v", err)
	}
	a.setQuiet(false)
	b.setQuiet(false)

	// Name servers at addresses that are not public are never asked.
	dials()
	inside := "_acme-challenge.shop.inside.test"
	dns.mu.Lock()
	dns.txt[inside] = []string{v1}
	dns.mu.Unlock()
	if err := wait("inside.test"); err == nil || err.Error() != "public DNS does not show the check record yet; the hint" {
		t.Fatalf("inside: %v", err)
	}
	if got := dials(); len(got) != 0 {
		t.Fatalf("asked at addresses that are not public: %v", got)
	}

	// Name servers this server cannot reach: public DNS decides too.
	gone := "_acme-challenge.shop.gone.test"
	dns.mu.Lock()
	dns.txt[gone] = []string{v1}
	dns.mu.Unlock()
	if err := wait("gone.test"); err == nil || err.Error() != "public DNS does not show the check record yet; the hint" {
		t.Fatalf("out of reach: %v", err)
	}
	if got := dials(); !slices.Equal(got, []string{"192.0.2.99:53", "[2001:db8::99]:53"}) {
		t.Fatalf("asked: %v", got)
	}
	dns.mu.Lock()
	dns.txt[gone] = []string{v2, v1}
	dns.mu.Unlock()
	if err := wait("gone.test"); err != nil {
		t.Fatalf("out of reach, public DNS shows it: %v", err)
	}

	// A wait ends with its job.
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := srv.waitZoneTXT(short, "example.test", "shop.example.test", []string{"missing"}, time.Hour, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ended job: %v", err)
	}
}

// deadlineDNS notes the longest time a caller's context had left.
type deadlineDNS struct {
	DNSResolver
	mu   sync.Mutex
	left time.Duration
}

func (d *deadlineDNS) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	if dl, ok := ctx.Deadline(); ok {
		d.mu.Lock()
		d.left = max(d.left, time.Until(dl))
		d.mu.Unlock()
	}
	return d.DNSResolver.LookupNS(ctx, name)
}

func TestCertJobTime(t *testing.T) {
	ln := newFakeLinode(t, lnDomain(1234, "alice.example.test"))
	dns := &deadlineDNS{DNSResolver: fakeDNS{ns: map[string][]*net.NS{"alice.example.test": lnNS}}}
	e := newCertEnv(t, Config{ACMEChallengeDir: t.TempDir(), LinodeAPI: ln.url(), DoctorDNS: dns})
	ctx := context.Background()
	if d := e.srv.certJobTime("alice"); d != certJobTimeout {
		t.Fatalf("no tokens: %v", d)
	}
	_ = e.auth.SaveDNSToken(ctx, "digitalocean", "alice", panelauth.DNSToken{Token: doTestToken})
	_ = e.auth.SaveDNSToken(ctx, "hetzner", "alice", panelauth.DNSToken{Token: hzTestToken})
	if d := e.srv.certJobTime("alice"); d != certJobTimeout {
		t.Fatalf("hosts that publish quickly: %v", d)
	}
	_ = e.auth.SaveDNSToken(ctx, "linode", "alice", panelauth.DNSToken{Token: lnTestToken})
	if d := e.srv.certJobTime("alice"); d != 38*time.Minute {
		t.Fatalf("with a Linode token: %v", d)
	}
	if d := e.srv.certJobTime("bob"); d != certJobTimeout {
		t.Fatalf("another account: %v", d)
	}
	// The job gets that long: its checks at Linode see the time left.
	e.srv.runIssue("alice", "alice.example.test", "test")
	dns.mu.Lock()
	left := dns.left
	dns.mu.Unlock()
	if left < 37*time.Minute || left > 38*time.Minute {
		t.Fatalf("the job had %v", left)
	}
}

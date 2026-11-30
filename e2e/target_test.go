package e2e

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"
)

const asciiWhitespace = " \t\r\n\v\f"

type target struct {
	// name says what the target is in log lines and messages: the Fly app or the compose project.
	name   string
	domain string
	// dnsServers are the IPv4 addresses the zone file gives the name servers inside the zone, where the suite sends its DNS questions: the machine that runs the suite may have no IPv6.
	dnsServers []netip.Addr
	// webAddresses are the IPv4 addresses of the apex, where the suite reaches the website and the published certificate.
	webAddresses []netip.Addr
	// publiclyDelegated is whether the domain is delegated to the name servers on the public internet, so that public resolvers can answer for it.
	publiclyDelegated bool
	// roots verify the certificates the target serves and publishes.
	roots *x509.CertPool
	// soa is the zone file's SOA record, which every SOA record a name server sends is held to.
	soa *dns.SOA
	// apexNS is the NS record set of the apex, whose answer carries an additional section where every other declared set carries none.
	apexNS targetRecordSet
	// apexNSAdditional is that additional section: for each name server inside the zone, in the order of the NS records, its A records then its AAAA records, each in file order.
	apexNSAdditional []dns.RR
	delegations      []targetDelegation
	recordSets       []targetRecordSet
}

// targetSource is what a reader takes from a deployment's description for newTarget.
type targetSource struct {
	// path is the description's file, which every error names.
	path string
	// envKeys is the prefix that, followed by a variable's name, names the variable's place in the description.
	envKeys string
	name    string
	env     map[string]any
	// files maps the path at which the server reads a file the deployment delivers to the path of that file on this machine.
	files             map[string]string
	publiclyDelegated bool
	roots             *x509.CertPool
}

// targetDelegation is a zone cut declared in the target's zone file, as the suite reads it
// independently of the server.
type targetDelegation struct {
	cut         string
	nameServers []string
	glue        map[string][]netip.Addr
}

// targetRecordSet is a record set the target's zone file declares outside every delegation, which the server answers itself.
type targetRecordSet struct {
	owner  string
	rrtype uint16
	ttl    uint32
	// records are in the form an answer carries them: through a wire round trip, with the owner and the names in RDATA canonical.
	records []dns.RR
}

// targetZoneFile is what the suite expects from a zone file. The NS records of the apex are kept apart from the record sets: they are no cut, and their answer is checked by a case of its own.
type targetZoneFile struct {
	apexNS      targetRecordSet
	delegations []targetDelegation
	recordSets  []targetRecordSet
}

func (tg *target) zone() string {
	return dns.Fqdn(tg.domain)
}

// recordSet returns the record set the zone file declares at the owner, a canonical name, with the type, if any.
func (tg *target) recordSet(owner string, rrtype uint16) (targetRecordSet, bool) {
	i := slices.IndexFunc(tg.recordSets, func(set targetRecordSet) bool { return set.owner == owner && set.rrtype == rrtype })
	if i < 0 {
		return targetRecordSet{}, false
	}
	return tg.recordSets[i], true
}

// apexNSTargets are the names of the zone's name servers, in canonical form.
func (tg *target) apexNSTargets() []string {
	hosts := make([]string, len(tg.apexNS.records))
	for i, rr := range tg.apexNS.records {
		hosts[i] = rr.(*dns.NS).Ns
	}
	return hosts
}

// loadFlyTarget reads the target from a Fly config: a deployment on Fly is delegated on the public internet and serves certificates the system trusts.
func loadFlyTarget(configPath string) (*target, error) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("reading Fly config %s: %w", configPath, err)
	}

	var raw struct {
		App   any            `toml:"app"`
		Env   map[string]any `toml:"env"`
		Files []struct {
			GuestPath any `toml:"guest_path"`
			LocalPath any `toml:"local_path"`
		} `toml:"files"`
	}
	if err := toml.Unmarshal(content, &raw); err != nil {
		return nil, fmt.Errorf("parsing Fly config %s: %w", configPath, err)
	}

	invalid := func(key, format string, args ...any) error {
		return fmt.Errorf("%s: %s: "+format, append([]any{configPath, key}, args...)...)
	}

	files := make(map[string]string, len(raw.Files))
	for i, file := range raw.Files {
		guestPath, err := requiredString(file.GuestPath, file.GuestPath != nil)
		if err != nil {
			return nil, invalid(fmt.Sprintf("files[%d].guest_path", i), "%w", err)
		}
		localPath, err := requiredString(file.LocalPath, file.LocalPath != nil)
		if err != nil {
			return nil, invalid(fmt.Sprintf("files[%d].local_path", i), "%w", err)
		}
		if _, twice := files[guestPath]; twice {
			return nil, invalid(fmt.Sprintf("files[%d].guest_path", i), "%q is the guest path of an earlier entry too", guestPath)
		}
		if !filepath.IsAbs(localPath) {
			localPath = filepath.Join(filepath.Dir(configPath), localPath)
		}
		files[guestPath] = localPath
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("loading the system's trusted roots for %s: %w", configPath, err)
	}
	return newTarget(targetSource{
		path:              configPath,
		envKeys:           "env.",
		name:              fmt.Sprintf("Fly app %v", raw.App),
		env:               raw.Env,
		files:             files,
		publiclyDelegated: true,
		roots:             roots,
	})
}

// newTarget checks the server's environment and the zone file it is delivered, and turns them into the target the suite expects to find.
func newTarget(src targetSource) (*target, error) {
	invalid := func(variable, format string, args ...any) error {
		return fmt.Errorf("%s: %s%s: "+format, append([]any{src.path, src.envKeys, variable}, args...)...)
	}
	tg := &target{name: src.name, publiclyDelegated: src.publiclyDelegated, roots: src.roots}

	domain, err := requiredEnv(src.env, "XIP_DOMAIN")
	if err != nil {
		return nil, invalid("XIP_DOMAIN", "%w", err)
	}
	tg.domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	zoneFile, err := requiredEnv(src.env, "XIP_ZONE_FILE")
	if err != nil {
		return nil, invalid("XIP_ZONE_FILE", "%w", err)
	}
	localPath, delivered := src.files[zoneFile]
	if !delivered {
		return nil, invalid("XIP_ZONE_FILE", "%q is not the path of a file the deployment delivers to the server", zoneFile)
	}
	zf, err := loadZoneFile(localPath, tg.zone())
	if err != nil {
		return nil, invalid("XIP_ZONE_FILE", "%w", err)
	}
	tg.apexNS = zf.apexNS
	tg.delegations = zf.delegations
	tg.recordSets = zf.recordSets
	if err := tg.readApex(); err != nil {
		return nil, invalid("XIP_ZONE_FILE", "zone file %s %w", localPath, err)
	}

	if err := checkProbes(tg); err != nil {
		return nil, fmt.Errorf("%s: %w", src.path, err)
	}

	return tg, nil
}

// readApex takes from the zone file's records what the suite reaches the target through and holds the answers at the apex to: the SOA record, the addresses of the name servers inside the zone, and the addresses of the apex.
func (tg *target) readApex() error {
	zone := tg.zone()
	soa, _ := tg.recordSet(zone, dns.TypeSOA)
	tg.soa = soa.records[0].(*dns.SOA)

	for _, host := range tg.apexNSTargets() {
		if !dns.IsSubDomain(zone, host) {
			continue
		}
		for _, rrtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			set, _ := tg.recordSet(host, rrtype)
			tg.apexNSAdditional = append(tg.apexNSAdditional, set.records...)
		}
		set, _ := tg.recordSet(host, dns.TypeA)
		for _, rr := range set.records {
			if addr, ok := address(rr); ok && !slices.Contains(tg.dnsServers, addr) {
				tg.dnsServers = append(tg.dnsServers, addr)
			}
		}
	}
	if len(tg.dnsServers) == 0 {
		return errors.New("gives no name server inside the zone an A record, so the suite has no IPv4 address to send its DNS questions to")
	}

	apexA, _ := tg.recordSet(zone, dns.TypeA)
	for _, rr := range apexA.records {
		if addr, ok := address(rr); ok {
			tg.webAddresses = append(tg.webAddresses, addr)
		}
	}
	if len(tg.webAddresses) == 0 {
		return errors.New("declares no A record at the apex, so the suite has no address to reach the website and the published certificate at")
	}
	return nil
}

// wireCanonicalName returns the name as it reads after a round trip through wire format,
// lower-cased: the zone parser keeps escapes as written, while names in responses arrive unpacked,
// so `\115ub` in the file must be expected as `sub`.
func wireCanonicalName(name string) (string, error) {
	buf := make([]byte, 255)
	if _, err := dns.PackDomainName(dns.Fqdn(name), buf, 0, nil, false); err != nil {
		return "", fmt.Errorf("packing %q: %w", name, err)
	}
	unpacked, _, err := dns.UnpackDomainName(buf, 0)
	if err != nil {
		return "", fmt.Errorf("unpacking %q: %w", name, err)
	}
	return dns.CanonicalName(unpacked), nil
}

// comparableRecord returns a copy of a record from a zone file in the form an answer carries it: the strings of its RDATA as the library unpacks them, and its owner and the names in its RDATA canonical.
func comparableRecord(rr dns.RR) (dns.RR, error) {
	// dns.Len is never less than the record's length; the packer refuses an empty octet string, such as an empty CAA value, that ends at the very end of its buffer, so the buffer gets one spare octet.
	buf := make([]byte, dns.Len(rr)+1)
	off, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return nil, fmt.Errorf("packing %q: %w", rr, err)
	}
	unpacked, _, err := dns.UnpackRR(buf[:off], 0)
	if err != nil {
		return nil, fmt.Errorf("unpacking %q: %w", rr, err)
	}

	names := []*string{&unpacked.Header().Name}
	switch record := unpacked.(type) {
	case *dns.NS:
		names = append(names, &record.Ns)
	case *dns.CNAME:
		names = append(names, &record.Target)
	case *dns.MX:
		names = append(names, &record.Mx)
	case *dns.SRV:
		names = append(names, &record.Target)
	case *dns.SOA:
		names = append(names, &record.Ns, &record.Mbox)
	}
	for _, name := range names {
		canonical, err := wireCanonicalName(*name)
		if err != nil {
			return nil, fmt.Errorf("name %q of %q: %w", *name, rr, err)
		}
		*name = canonical
	}
	return unpacked, nil
}

// loadZoneFile reads from a zone file the NS records of the apex, the cuts, their name servers and the glue for them, and the record sets declared outside every delegation. It does not repeat the server's validation: the suite only needs to know what to expect.
func loadZoneFile(zoneFilePath string, zone string) (targetZoneFile, error) {
	content, err := os.ReadFile(zoneFilePath)
	if err != nil {
		return targetZoneFile{}, fmt.Errorf("reading zone file: %w", err)
	}

	zp := dns.NewZoneParser(bytes.NewReader(content), zone, zoneFilePath)
	zp.SetDefaultTTL(300)
	byCut := make(map[string]*targetDelegation)
	apexNS := targetRecordSet{owner: zone, rrtype: dns.TypeNS}
	var others []dns.RR
	for parsed, ok := zp.Next(); ok; parsed, ok = zp.Next() {
		rr, err := comparableRecord(parsed)
		if err != nil {
			return targetZoneFile{}, fmt.Errorf("zone file %s: %w", zoneFilePath, err)
		}
		owner := rr.Header().Name
		ns, isNS := rr.(*dns.NS)
		switch {
		case isNS && owner == zone:
			// The NS records of the apex name the zone's own name servers: the server answers for the apex itself, so it is no cut and no referral may be expected there.
			if len(apexNS.records) == 0 {
				apexNS.ttl = rr.Header().Ttl
			}
			apexNS.records = append(apexNS.records, rr)
		case isNS:
			d, ok := byCut[owner]
			if !ok {
				d = &targetDelegation{cut: owner, glue: make(map[string][]netip.Addr)}
				byCut[owner] = d
			}
			d.nameServers = append(d.nameServers, ns.Ns)
		default:
			others = append(others, rr)
		}
	}
	if err := zp.Err(); err != nil {
		return targetZoneFile{}, fmt.Errorf("parsing zone file: %w", err)
	}

	cuts := slices.Sorted(maps.Keys(byCut))
	insideCut := func(name string) bool {
		return slices.ContainsFunc(cuts, func(cut string) bool { return dns.IsSubDomain(cut, name) })
	}

	addresses := make(map[string][]netip.Addr)
	var recordSets []targetRecordSet
	for _, rr := range others {
		hdr := rr.Header()
		if insideCut(hdr.Name) {
			if addr, ok := address(rr); ok {
				addresses[hdr.Name] = append(addresses[hdr.Name], addr)
			}
			continue
		}
		i := slices.IndexFunc(recordSets, func(set targetRecordSet) bool { return set.owner == hdr.Name && set.rrtype == hdr.Rrtype })
		if i < 0 {
			recordSets = append(recordSets, targetRecordSet{owner: hdr.Name, rrtype: hdr.Rrtype, ttl: hdr.Ttl})
			i = len(recordSets) - 1
		}
		recordSets[i].records = append(recordSets[i].records, rr)
	}

	delegations := make([]targetDelegation, 0, len(byCut))
	for _, cut := range cuts {
		d := byCut[cut]
		for _, nameServer := range d.nameServers {
			if dns.IsSubDomain(cut, nameServer) && len(addresses[nameServer]) > 0 {
				d.glue[nameServer] = addresses[nameServer]
			}
		}
		delegations = append(delegations, *d)
	}
	return targetZoneFile{apexNS: apexNS, delegations: delegations, recordSets: recordSets}, nil
}

// address returns the address of an A or AAAA record, an IPv4 address of an A record unmapped.
func address(rr dns.RR) (netip.Addr, bool) {
	switch record := rr.(type) {
	case *dns.A:
		addr, ok := netip.AddrFromSlice(record.A)
		return addr.Unmap(), ok
	case *dns.AAAA:
		return netip.AddrFromSlice(record.AAAA)
	}
	return netip.Addr{}, false
}

func requiredEnv(env map[string]any, key string) (string, error) {
	value, present := env[key]
	return requiredString(value, present)
}

func requiredString(value any, present bool) (string, error) {
	if !present {
		return "", errors.New("is required")
	}
	s, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("must be a string, got %T", value)
	}
	return s, nil
}

func TestLoadProductionConfig(t *testing.T) {
	tg, err := loadFlyTarget(filepath.Join("..", "fly.toml"))
	if err != nil {
		t.Fatal(err)
	}

	if tg.name != "Fly app local-ip" {
		t.Errorf("name = %q, want %q", tg.name, "Fly app local-ip")
	}
	if tg.domain != "local-ip.sh" {
		t.Errorf("domain = %q, want %q", tg.domain, "local-ip.sh")
	}
	want := []netip.Addr{netip.MustParseAddr("137.66.40.11"), netip.MustParseAddr("137.66.40.12")}
	if !slices.Equal(tg.dnsServers, want) {
		t.Errorf("dnsServers = %v, want %v", tg.dnsServers, want)
	}
	if !slices.Equal(tg.webAddresses, want) {
		t.Errorf("webAddresses = %v, want %v", tg.webAddresses, want)
	}
	if !tg.publiclyDelegated {
		t.Error("publiclyDelegated = false, want true")
	}
	assertRecords(t, "SOA", []dns.RR{tg.soa}, []string{`local-ip.sh. 3600 IN SOA ns1.local-ip.sh. admin.local-ip.sh. 2026112301 900 900 1800 3600`})
	assertRecords(t, "apex NS", tg.apexNS.records, []string{`local-ip.sh. 3600 IN NS ns1.local-ip.sh.`, `local-ip.sh. 3600 IN NS ns2.local-ip.sh.`})
	assertRecords(t, "apex NS additional", tg.apexNSAdditional, []string{`ns1.local-ip.sh. 3600 IN A 137.66.40.11`, `ns2.local-ip.sh. 3600 IN A 137.66.40.12`})
	assertDelegations(t, tg.delegations, nil)
	assertRecordSets(t, tg.recordSets, [][]string{
		{`local-ip.sh. 3600 IN SOA ns1.local-ip.sh. admin.local-ip.sh. 2026112301 900 900 1800 3600`},
		{`ns1.local-ip.sh. 3600 IN A 137.66.40.11`},
		{`ns2.local-ip.sh. 3600 IN A 137.66.40.12`},
		{`local-ip.sh. 3600 IN A 137.66.40.11`, `local-ip.sh. 3600 IN A 137.66.40.12`},
		{`local-ip.sh. 300 IN MX 10 mail.mial.net.`},
		{`local-ip.sh. 300 IN TXT "v=spf1 mx -all"`},
		{`202411e._domainkey.local-ip.sh. 300 IN TXT "v=DKIM1; k=ed25519; h=sha256; p=Xic3wKt0G+05OJw4q9U5FImcGnvKcMK5chBgYljJv8c="`},
		{`202411r._domainkey.local-ip.sh. 300 IN TXT "v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2y9b1q/Of6doBMq4f16YJkM9BSMAdiNCyQhy1BcEVG9XpIObaJzhRWddhAPB6Awz/QqnCkx51AXuMDgKIsv2Cs87+jJoILdJ2T6HhS05kZj5FHBKMNctgcFzN2XRhXXpIVLWbA9Ef7takTa2AO5+qCT0M1xkumNQEXc/znTuaWS86e766hLA06a" "7pBwriJj4ceb5V6/q5fvfVq+EgJnk8WQ9DQRs4VjHaSVN0fscRzzJsZAQpa6KqmSLiXzM+NktGN40EZGqFrvvGcfdE+jEa++rePixXgKsETZCR32tKCNCELzbdTGchu01F6vZVxT/AGNfxzFWs9tuXdiltYmhbwIDAQAB"`},
		{`_dmarc.local-ip.sh. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:postmaster@local-ip.sh"`},
		{`_smtp._tls.local-ip.sh. 300 IN TXT "v=TLSRPTv1; rua=mailto:postmaster@local-ip.sh"`},
	})
}

// assertRecords compares records with the expected ones, given in zone file syntax with absolute names, in order.
func assertRecords(t *testing.T, what string, got []dns.RR, want []string) {
	t.Helper()
	gotRecords := make([]string, len(got))
	for i, rr := range got {
		gotRecords[i] = rr.String()
	}
	wantRecords := make([]string, len(want))
	for i, s := range want {
		rr, err := comparableRecord(mustRR(t, s))
		if err != nil {
			t.Fatal(err)
		}
		wantRecords[i] = rr.String()
	}
	if !slices.Equal(gotRecords, wantRecords) {
		t.Errorf("%s = %q, want %q", what, gotRecords, wantRecords)
	}
}

// assertRecordSets compares the record sets with the expected ones, each given as its records in zone file syntax with absolute names, in order.
func assertRecordSets(t *testing.T, got []targetRecordSet, want [][]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("got %d record sets, want %d", len(got), len(want))
	}
	for i, set := range got {
		var records []string
		for _, rr := range set.records {
			hdr := rr.Header()
			if hdr.Name != set.owner || hdr.Rrtype != set.rrtype || hdr.Ttl != set.ttl {
				t.Errorf("record set %d is %s %s TTL %d but holds the record %q", i, set.owner, dns.Type(set.rrtype), set.ttl, rr)
			}
			records = append(records, rr.String())
		}
		if i >= len(want) {
			t.Errorf("unexpected record set %d: %q", i, records)
			continue
		}
		var wantRecords []string
		for _, s := range want[i] {
			rr, err := comparableRecord(mustRR(t, s))
			if err != nil {
				t.Fatal(err)
			}
			wantRecords = append(wantRecords, rr.String())
		}
		if !slices.Equal(records, wantRecords) {
			t.Errorf("record set %d = %q, want %q", i, records, wantRecords)
		}
	}
	for i := len(got); i < len(want); i++ {
		t.Errorf("missing record set %d: %q", i, want[i])
	}
}

// TestRigZoneFile holds the rig's zone file to the records at the apex, the record sets and the delegation the suite's cases rely on.
func TestRigZoneFile(t *testing.T) {
	zf, err := loadZoneFile(filepath.Join("rig", "zone"), "local-ip.test.")
	if err != nil {
		t.Fatal(err)
	}
	assertRecords(t, "apex NS", zf.apexNS.records, []string{`local-ip.test. 7200 IN NS dns-a.local-ip.test.`})
	assertDelegations(t, zf.delegations, []targetDelegation{{
		cut:         "e2e-delegated.local-ip.test.",
		nameServers: []string{"ns1.e2e-delegated.local-ip.test."},
		glue:        map[string][]netip.Addr{"ns1.e2e-delegated.local-ip.test.": {netip.MustParseAddr("192.0.2.53")}},
	}})
	assertRecordSets(t, zf.recordSets, [][]string{
		{`local-ip.test. 1800 IN SOA dns-a.local-ip.test. hostmaster.local-ip.test. 2026112301 7200 600 86400 120`},
		{`dns-a.local-ip.test. 1200 IN A 10.253.53.53`},
		{`dns-a.local-ip.test. 1200 IN AAAA 2001:db8:53::53`},
		{`local-ip.test. 600 IN A 10.253.53.53`},
		{`e2e-records.local-ip.test. 300 IN A 192.0.2.10`},
		{`e2e-records.local-ip.test. 300 IN AAAA 2001:db8::10`},
		{`e2e-records.local-ip.test. 300 IN TXT "local-ip.sh e2e" "second string"`},
		{`e2e-records.local-ip.test. 300 IN MX 10 mail.example.net.`},
		{`e2e-records.local-ip.test. 300 IN CAA 0 issue ";"`},
		{`e2e-alias.local-ip.test. 600 IN CNAME target.example.net.`},
		{`_e2e._tcp.local-ip.test. 300 IN SRV 0 0 443 target.example.net.`},
		{`local-ip.test. 300 IN TXT "local-ip.sh test instance"`},
		rigTXTRecords(udpTXTLabel, 4),
		rigTXTRecords(tcpTXTLabel, 12),
	})
}

// rigTXTRecords spells the TXT set the rig's zone file declares at the label: n records, each of one string of 180 octets that starts with its position.
func rigTXTRecords(label string, n int) []string {
	records := make([]string, n)
	for i := range n {
		prefix := fmt.Sprintf("%s record %d of %d ", label, i+1, n)
		records[i] = fmt.Sprintf(`%s.local-ip.test. 300 IN TXT "%s%s"`, label, prefix, strings.Repeat("x", 180-len(prefix)))
	}
	return records
}

// testFlyConfig is the Fly config of a target for example.com whose zone file is zones/test.zone next to it.
const testFlyConfig = "app = \"a\"\n[env]\nXIP_DOMAIN = \"example.com\"\nXIP_ZONE_FILE = \"/etc/local-ip.zone\"\n\n[[files]]\nguest_path = \"/etc/local-ip.zone\"\nlocal_path = \"zones/test.zone\"\n"

// minimalZone is the least a target's zone file for example.com holds: its SOA record, a name server inside the zone with an address, and an address of the apex. Its names are absolute and its TTLs written, so that it means the same after any $ORIGIN or $TTL of the lines in front of it.
const minimalZone = "example.com. 3600 SOA ns1.example.com. hostmaster.example.com. 1 7200 900 1209600 300\nexample.com. 3600 NS ns1.example.com.\nns1.example.com. 3600 A 192.0.2.53\nexample.com. 3600 A 192.0.2.80\n"

// writeTarget writes testFlyConfig and the zone file it delivers, and returns the config's path.
func writeTarget(t *testing.T, zone string) string {
	t.Helper()
	dir := t.TempDir()
	configPath := filepath.Join(dir, "fly.toml")
	if err := os.WriteFile(configPath, []byte(testFlyConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	zonesDir := filepath.Join(dir, "zones")
	if err := os.Mkdir(zonesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeZoneFile(t, zonesDir, "test.zone", zone)
	return configPath
}

// TestLoadTargetApex holds the target reader to refusing a zone file that leaves the suite no address to send its DNS questions to or to reach the website at, since the live checks would then have nothing to ask and could not fail.
func TestLoadTargetApex(t *testing.T) {
	const soa = "$TTL 300\n@ 3600 SOA ns1 hostmaster 1 7200 900 1209600 300\n"
	tests := []struct {
		name    string
		zone    string
		wantErr []string
	}{
		{
			name:    "a name server inside the zone with an AAAA record alone",
			zone:    soa + "@ NS ns1\nns1 AAAA 2001:db8::1\n@ A 192.0.2.80\n",
			wantErr: []string{"gives no name server inside the zone an A record"},
		},
		{
			name:    "no A record at the apex",
			zone:    soa + "@ NS ns1\nns1 A 192.0.2.1\n@ AAAA 2001:db8::80\n",
			wantErr: []string{"declares no A record at the apex"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := writeTarget(t, tt.zone)
			_, err := loadFlyTarget(configPath)
			if err == nil {
				t.Fatal("loadFlyTarget succeeded, want an error")
			}
			for _, want := range append([]string{configPath, "env.XIP_ZONE_FILE", "test.zone"}, tt.wantErr...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func assertDelegations(t *testing.T, got, want []targetDelegation) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d delegations %+v, want %d %+v", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].cut != want[i].cut {
			t.Errorf("delegation %d cut = %q, want %q", i, got[i].cut, want[i].cut)
		}
		if !slices.Equal(got[i].nameServers, want[i].nameServers) {
			t.Errorf("delegation %s name servers = %v, want %v", want[i].cut, got[i].nameServers, want[i].nameServers)
		}
		if !maps.EqualFunc(got[i].glue, want[i].glue, slices.Equal) {
			t.Errorf("delegation %s glue = %v, want %v", want[i].cut, got[i].glue, want[i].glue)
		}
	}
}

func writeZoneFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadTargetRejectsZoneFileThatClaimsAProbeName(t *testing.T) {
	const reserved = "reserved for the suite's probes"
	tests := []struct {
		name    string
		zone    string
		wantErr []string
	}{
		{name: "a record of a type the probe does not ask for at a numeric name", zone: "13 TXT \"x\"\n", wantErr: []string{"the name 13.example.com.", `"one number"`, reserved, "declares 13.example.com. TXT there"}},
		{name: "a record at the longest name that can have a child", zone: nameOfWireLength("example.com.", 253) + " TXT \"x\"\n", wantErr: []string{`"longest name that can have a child"`, reserved, "TXT there"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := writeTarget(t, tt.zone+minimalZone)

			_, err := loadFlyTarget(configPath)
			if err == nil {
				t.Fatal("loadFlyTarget succeeded, want an error")
			}
			for _, want := range append([]string{configPath}, tt.wantErr...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func TestOutsideNames(t *testing.T) {
	tests := []struct {
		zone          string
		wantUnrelated string
		wantSibling   string
	}{
		{zone: "local-ip.sh.", wantUnrelated: "example.com.", wantSibling: "xlocal-ip.sh."},
	}

	for _, tt := range tests {
		t.Run("outside "+tt.zone, func(t *testing.T) {
			unrelated, sibling := outsideNames(tt.zone)
			if unrelated != tt.wantUnrelated || sibling != tt.wantSibling {
				t.Errorf("outsideNames(%q) = %q, %q, want %q, %q", tt.zone, unrelated, sibling, tt.wantUnrelated, tt.wantSibling)
			}
			for _, name := range []string{unrelated, sibling} {
				if _, ok := dns.IsDomainName(name); !ok {
					t.Errorf("%q is not a domain name", name)
				}
				if dns.IsSubDomain(tt.zone, name) {
					t.Errorf("%q is inside the zone %s", name, tt.zone)
				}
			}
		})
	}
}

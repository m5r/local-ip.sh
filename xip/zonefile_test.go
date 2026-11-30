package xip

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"
)

const (
	testZoneFileName = "test.zone"
	testOrigin       = "example.test"
)

var testServer = zoneServer{
	origin:        testOrigin,
	challengeName: `\095acme-challenge.example.test.`,
}

// testZoneHead declares what every zone file must, in names relative to the origin so that it serves any domain: the SOA record and two name servers inside the zone with their addresses, ns2 with an AAAA record as well, and the addresses of the apex.
// The tests put the records they are about after it.
const testZoneHead = `$TTL 300
@    3600  SOA   ns1 admin 2024072600 900 900 1800 3600
@    3600  NS    ns1
@    3600  NS    ns2
@    3600  A     192.0.2.10
@    3600  A     192.0.2.11
ns1  3600  A     192.0.2.10
ns2  3600  A     192.0.2.11
ns2  3600  AAAA  2001:db8:ffff::11
`

// parseTestZone parses testZoneHead followed by content, for the zone example.test.
func parseTestZone(content string) (*zoneFile, error) {
	return parseZoneFile(strings.NewReader(testZoneHead+content), testZoneFileName, testServer)
}

// recordsAfterHead returns the records of the zone that the content after testZoneHead declares: testZoneHead declares no delegation, so its records come first among the zone's records.
func recordsAfterHead(t *testing.T, file *zoneFile) []dns.RR {
	t.Helper()
	head := 0
	zp := dns.NewZoneParser(strings.NewReader(testZoneHead), testOrigin+".", "")
	for _, ok := zp.Next(); ok; _, ok = zp.Next() {
		head++
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("parsing testZoneHead: %v", err)
	}
	if len(file.records) < head {
		t.Fatalf("got %d records, fewer than the %d of testZoneHead", len(file.records), head)
	}
	return file.records[head:]
}

type wantDelegation struct {
	nsRecords []string
	glue      []string
}

func rrString(t *testing.T, record string) string {
	t.Helper()
	rr, err := dns.NewRR(record)
	if err != nil {
		t.Fatalf("parsing expected record %q: %v", record, err)
	}
	return rr.String()
}

func rrStrings(t *testing.T, records ...string) []string {
	t.Helper()
	strs := make([]string, len(records))
	for i, record := range records {
		strs[i] = rrString(t, record)
	}
	return strs
}

func stringsOf(rrs []dns.RR) []string {
	strs := make([]string, len(rrs))
	for i, rr := range rrs {
		strs[i] = rr.String()
	}
	return strs
}

// recordFault is the error parseZoneFile returns for a record of the test file that breaks a rule.
func recordFault(owner, rrtype, message string) string {
	return fmt.Sprintf("zone file %s: record %s %s: %s", testZoneFileName, owner, rrtype, message)
}

func TestParseZoneFileAcceptsDelegations(t *testing.T) {
	singleNS := func(t *testing.T) map[string]wantDelegation {
		return map[string]wantDelegation{
			"sub.example.test.": {
				nsRecords: rrStrings(t, "sub.example.test. 300 IN NS ns1.sub.example.test."),
				glue:      rrStrings(t, "ns1.sub.example.test. 300 IN A 192.0.2.1"),
			},
		}
	}

	tests := []struct {
		name    string
		content string
		want    func(t *testing.T) map[string]wantDelegation
	}{
		{
			name:    "one in-cut name server with A glue",
			content: "sub NS ns1.sub\nns1.sub A 192.0.2.1\n",
			want:    singleNS,
		},
		{
			name:    "mixed-case owners and targets are canonicalised",
			content: "SuB NS Ns1.SUB\nnS1.sUb.ExAmPlE.tEsT. A 192.0.2.1\n",
			want:    singleNS,
		},
		{
			name:    "name server outside the zone needs no glue, in-cut name server has A and AAAA glue",
			content: "sub NS ns.other.test.\nsub NS ns1.sub\nns1.sub A 192.0.2.1\nns1.sub AAAA 2001:db8::1\n",
			want: func(t *testing.T) map[string]wantDelegation {
				return map[string]wantDelegation{
					"sub.example.test.": {
						nsRecords: rrStrings(t, "sub.example.test. 300 IN NS ns.other.test.", "sub.example.test. 300 IN NS ns1.sub.example.test."),
						glue:      rrStrings(t, "ns1.sub.example.test. 300 IN A 192.0.2.1", "ns1.sub.example.test. 300 IN AAAA 2001:db8::1"),
					},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := parseTestZone(tt.content)
			if err != nil {
				t.Fatalf("parseZoneFile: %v", err)
			}
			if records := recordsAfterHead(t, file); len(records) != 0 {
				t.Errorf("records = %q, want none", stringsOf(records))
			}
			got := file.cuts
			want := tt.want(t)
			if got.apex != "example.test." {
				t.Errorf("apex = %q, want %q", got.apex, "example.test.")
			}
			if gotCuts, wantCuts := got.sortedCuts(), slices.Sorted(maps.Keys(want)); !slices.Equal(gotCuts, wantCuts) {
				t.Fatalf("cuts = %v, want %v", gotCuts, wantCuts)
			}
			for cut, w := range want {
				d := got.cuts[cut]
				if gotNS := stringsOf(d.nsRecords); !slices.Equal(gotNS, w.nsRecords) {
					t.Errorf("%s name servers = %q, want %q", cut, gotNS, w.nsRecords)
				}
				if gotGlue := stringsOf(d.glue); !slices.Equal(gotGlue, w.glue) {
					t.Errorf("%s glue = %q, want %q", cut, gotGlue, w.glue)
				}
			}
		})
	}
}

func TestParseZoneFileAcceptsRecords(t *testing.T) {
	tests := []struct {
		name    string
		content string
		records []string
		cuts    []string
	}{
		{
			name:    "one record of each supported type below the apex",
			content: "sub NS ns.other.test.\nwww A 192.0.2.80\nwww AAAA 2001:db8::80\nwww CAA 0 issue \"letsencrypt.org\"\nalias CNAME target.other.test.\nwww MX 10 mail.other.test.\n_sip._tcp SRV 0 5 5060 sip.other.test.\nwww TXT \"hello\"\n",
			records: []string{
				"www.example.test. 300 IN A 192.0.2.80",
				"www.example.test. 300 IN AAAA 2001:db8::80",
				`www.example.test. 300 IN CAA 0 issue "letsencrypt.org"`,
				"alias.example.test. 300 IN CNAME target.other.test.",
				"www.example.test. 300 IN MX 10 mail.other.test.",
				"_sip._tcp.example.test. 300 IN SRV 0 5 5060 sip.other.test.",
				`www.example.test. 300 IN TXT "hello"`,
			},
			cuts: []string{"sub.example.test."},
		},
		{
			name:    "owners in upper case and with a decimal escape and targets in mixed case are stored canonical",
			content: "UPPER TXT \"Upper\"\n" + `esc\065ped TXT "escaped"` + "\nWWW MX 10 Mail.Other.TEST.\nAlias CNAME Target.Other.Test.\n_SIP._TCP SRV 0 5 5060 SIP.other.test.\n",
			records: []string{
				`upper.example.test. 300 IN TXT "Upper"`,
				`escaped.example.test. 300 IN TXT "escaped"`,
				"www.example.test. 300 IN MX 10 mail.other.test.",
				"alias.example.test. 300 IN CNAME target.other.test.",
				"_sip._tcp.example.test. 300 IN SRV 0 5 5060 sip.other.test.",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file, err := parseTestZone(tt.content)
			if err != nil {
				t.Fatalf("parseZoneFile: %v", err)
			}
			if got, want := stringsOf(recordsAfterHead(t, file)), rrStrings(t, tt.records...); !slices.Equal(got, want) {
				t.Errorf("records = %q, want %q", got, want)
			}
			if got := file.cuts.sortedCuts(); !slices.Equal(got, tt.cuts) {
				t.Errorf("cuts = %q, want %q", got, tt.cuts)
			}
		})
	}
}

func TestParseZoneFileRejectsInvalidFiles(t *testing.T) {
	const validDelegation = "sub NS ns1.sub\nns1.sub A 192.0.2.1\n"
	unsupported := "type %s is not supported: the zone file takes SOA and NS records at the apex, NS records for delegations, and A, AAAA, CAA, CNAME, MX, SRV and TXT records"

	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "class other than IN",
			content: "sub CH NS ns.other.test.\n",
			want:    recordFault("sub.example.test.", "NS", "class CH is not supported, only IN"),
		},
		{
			name:    "PTR record",
			content: "www PTR other.test.\n",
			want:    recordFault("www.example.test.", "PTR", fmt.Sprintf(unsupported, "PTR")),
		},
		{
			name:    "a second SOA record",
			content: "@ 3600 SOA ns1 admin 2 900 900 1800 3600\n",
			want:    recordFault("example.test.", "SOA", "the zone has exactly one SOA record, and an earlier one is declared"),
		},
		{
			name:    "an SOA record below the apex",
			content: "sub SOA ns1 admin 1 900 900 1800 300\n",
			want:    recordFault("sub.example.test.", "SOA", "an SOA record must be at the apex example.test."),
		},
		{
			name:    "a record whose TTL is 2147483648, which RFC 2181 has a receiver treat as 0",
			content: "www 2147483648 TXT \"x\"\n",
			want:    recordFault("www.example.test.", "TXT", "TTL 2147483648 is larger than 2147483647: RFC 2181 section 8 has a receiver treat it as 0"),
		},
		{
			name:    "TXT record outside the zone",
			content: "www.other.test. TXT \"x\"\n",
			want:    recordFault("www.other.test.", "TXT", "owner is outside the zone example.test."),
		},
		{
			name:    "wildcard owner",
			content: "*.sub NS ns.other.test.\n",
			want:    recordFault("*.sub.example.test.", "NS", "wildcard owners are not supported"),
		},
		{
			name:    "duplicate glue record",
			content: validDelegation + "ns1.sub A 192.0.2.1\n",
			want:    recordFault("ns1.sub.example.test.", "A", "duplicate of an earlier record"),
		},
		{
			name:    "TXT records of one set with different TTLs",
			content: "www 300 TXT \"a\"\nwww 60 TXT \"b\"\n",
			want:    recordFault("www.example.test.", "TXT", "TTL 60 differs from TTL 300 of an earlier record with the same owner and type"),
		},
		{
			name:    "cut below another cut",
			content: "sub NS ns.other.test.\na.sub NS ns.other.test.\n",
			want:    recordFault("a.sub.example.test.", "NS", "delegation is nested below the delegation sub.example.test."),
		},
		{
			name:    "cut equal to the ACME challenge name, which the server is given with a decimal escape",
			content: "_acme-challenge NS ns.other.test.\n",
			want:    recordFault("_acme-challenge.example.test.", "NS", "_acme-challenge.example.test. is reserved and cannot be delegated"),
		},
		{
			name:    "in-cut name server without glue",
			content: "sub NS ns1.sub\n",
			want:    recordFault("sub.example.test.", "NS", "name server ns1.sub.example.test. is inside the delegated zone and has no A or AAAA glue record"),
		},
		{
			name:    "address record inside a cut that is not a name server",
			content: validDelegation + "www.sub AAAA 2001:db8::2\n",
			want:    recordFault("www.sub.example.test.", "AAAA", "address record is not glue: www.sub.example.test. is not a name server of the delegation sub.example.test."),
		},
		{
			name:    "TXT record at a cut",
			content: validDelegation + "sub TXT \"x\"\n",
			want:    recordFault("sub.example.test.", "TXT", "sub.example.test. is at or below the delegation sub.example.test., where this server answers with a referral: only the addresses of its name servers can be declared there"),
		},
		{
			name:    "TXT record at the ACME challenge name",
			content: "_acme-challenge TXT \"x\"\n",
			want:    recordFault("_acme-challenge.example.test.", "TXT", "_acme-challenge.example.test. is reserved: the server answers for it itself"),
		},
		{
			name:    "TXT record at a dashed address",
			content: "10-0-0-1 TXT \"x\"\n",
			want:    recordFault("10-0-0-1.example.test.", "TXT", "10-0-0-1.example.test. carries the address 10.0.0.1 and resolves to it: it cannot have records of its own"),
		},
		{
			name:    "CNAME record before a TXT record at one name",
			content: "www CNAME target.other.test.\nwww TXT \"x\"\n",
			want:    recordFault("www.example.test.", "CNAME", "www.example.test. has a CNAME record and other records: a CNAME must be alone at its name"),
		},
		{
			name:    "two CNAME records at one name",
			content: "www CNAME a.other.test.\nwww CNAME b.other.test.\n",
			want:    recordFault("www.example.test.", "CNAME", "www.example.test. has more than one CNAME record"),
		},
		{
			name:    "CNAME target below the apex",
			content: "alias CNAME www\nwww A 192.0.2.80\n",
			want:    recordFault("alias.example.test.", "CNAME", "CNAME target www.example.test. is inside the zone example.test.: only targets outside the zone are supported"),
		},
		{
			name:    "MX record whose target is a name of the zone without any record",
			content: "@ MX 10 mial\nmail A 192.0.2.25\n",
			want:    recordFault("example.test.", "MX", "target mial.example.test. is inside the zone example.test. and has no address record"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expectZoneFileError(t, tt.content, tt.want)
		})
	}
}

func expectZoneFileError(t *testing.T, content, want string) {
	t.Helper()
	if err := zoneFileError(t, content); err.Error() != want {
		t.Errorf("error = %q\nwant    %q", err, want)
	}
}

func zoneFileError(t *testing.T, content string) error {
	t.Helper()
	got, err := parseTestZone(content)
	if err == nil {
		t.Fatalf("parseZoneFile succeeded with cuts %v and records %q, want an error", got.cuts.sortedCuts(), stringsOf(got.records))
	}
	if got != nil {
		t.Errorf("parseZoneFile returned %v together with an error", got)
	}
	return err
}

func TestParseZoneFileRejectsRecordsWithoutData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		owner   string
		rrtype  string
	}{
		{name: "an NS record without a target as the last line", content: "sub NS\n", owner: "sub.example.test.", rrtype: "NS"},
		{name: "an A record without an address as the last line", content: "sub NS ns1.sub\nns1.sub A\n", owner: "ns1.sub.example.test.", rrtype: "A"},
		{name: "an AAAA record without an address as the last line", content: "sub NS ns1.sub\nns1.sub AAAA\n", owner: "ns1.sub.example.test.", rrtype: "AAAA"},
		{name: "a CNAME record without a target as the last line", content: "alias CNAME\n", owner: "alias.example.test.", rrtype: "CNAME"},
		{name: "an MX record without data as the last line", content: "@ MX\n", owner: "example.test.", rrtype: "MX"},
		{name: "an SRV record without data as the last line", content: "_sip._tcp SRV\n", owner: "_sip._tcp.example.test.", rrtype: "SRV"},
		{name: "a TXT record without a string as the last line", content: "www TXT\n", owner: "www.example.test.", rrtype: "TXT"},
		{name: "a CAA record without data as the last line", content: "@ CAA\n", owner: "example.test.", rrtype: "CAA"},
		{name: "an SOA record without data as the last line", content: "@ SOA\n", owner: "example.test.", rrtype: "SOA"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			expectZoneFileError(t, tt.content, recordFault(tt.owner, tt.rrtype, "record has no data"))
		})
	}
}

func TestParseZoneFileRejectsUnparsableFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []string
	}{
		{name: "syntax error", content: "sub NS ns1.sub\nns1.sub A not-an-address\n", want: []string{"parsing zone file", "not-an-address"}},
		{name: "$INCLUDE directive", content: "$INCLUDE other.zone\n", want: []string{"parsing zone file", "$INCLUDE"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseTestZone(tt.content)
			if err == nil {
				t.Fatalf("parseZoneFile succeeded with %v, want an error", got)
			}
			for _, want := range append([]string{testZoneFileName}, tt.want...) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
		})
	}
}

func mustRR(t *testing.T, record string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(record)
	if err != nil {
		t.Fatalf("parsing %q: %v", record, err)
	}
	return rr
}

func TestFindDelegation(t *testing.T) {
	parse := func(content string) *zoneCuts {
		t.Helper()
		file, err := parseTestZone(content)
		if err != nil {
			t.Fatal(err)
		}
		return file.cuts
	}
	staging := parse("staging NS ns1.staging\nns1.staging A 192.0.2.1\n")

	tests := []struct {
		name    string
		zc      *zoneCuts
		query   string
		wantCut string
	}{
		{name: "the cut itself", zc: staging, query: "staging.example.test.", wantCut: "staging.example.test."},
		{name: "one label below", zc: staging, query: "www.staging.example.test.", wantCut: "staging.example.test."},
		{name: "three labels below", zc: staging, query: "a.b.c.staging.example.test.", wantCut: "staging.example.test."},
		{name: "sibling with a longer first label", zc: staging, query: "xstaging.example.test."},
		{name: "apex", zc: staging, query: "example.test."},
		{name: "outside the zone", zc: staging, query: "staging.example.com."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotCut, d, ok := tt.zc.find(tt.query)
			if ok != (tt.wantCut != "") {
				t.Fatalf("find(%q) = %q, %t; want %q", tt.query, gotCut, ok, tt.wantCut)
			}
			if !ok {
				return
			}
			if gotCut != tt.wantCut {
				t.Errorf("cut = %q, want %q", gotCut, tt.wantCut)
			}
			if len(d.nsRecords) != 1 {
				t.Errorf("got %d name servers, want 1", len(d.nsRecords))
			}
		})
	}
}

// A delegation takes every name below its label away from the hosted instance, including names
// that carry an address, so the hosted instance only delegates labels reserved for the project.
const projectLabelPrefix = "xip-"

func isProjectCut(cut, origin string) bool {
	origin = dns.Fqdn(origin)
	if !dns.IsSubDomain(origin, cut) {
		return false
	}
	labels := dns.SplitDomainName(cut)
	below := len(labels) - dns.CountLabel(origin)
	if below < 1 {
		return false
	}
	return strings.HasPrefix(labels[below-1], projectLabelPrefix)
}

// flyDomain is the domain fly.toml gives the production instance, the origin of its zone file.
func flyDomain(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("..", "fly.toml"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Env map[string]string `toml:"env"`
	}
	if err := toml.Unmarshal(content, &config); err != nil {
		t.Fatalf("reading fly.toml: %v", err)
	}
	domain := config.Env["XIP_DOMAIN"]
	if domain == "" {
		t.Fatal("fly.toml sets no XIP_DOMAIN")
	}
	return domain
}

// TestRepositoryZoneFiles loads the zone files of the repository with the domain each is served for, the way the server they are delivered to does, so that a file that would stop a server at startup fails here first. What the files declare is checked by the black-box suite, which reads them too.
func TestRepositoryZoneFiles(t *testing.T) {
	tests := []struct {
		path   string
		domain string
		// The hosted instance has users whose names a delegation would take away; the e2e rig has none.
		hosted bool
	}{
		{path: filepath.Join("..", "zones", "local-ip.sh.zone"), domain: flyDomain(t), hosted: true},
		{path: filepath.Join("..", "e2e", "rig", "zone"), domain: "local-ip.test"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			xip, err := NewXip(WithDomain(tt.domain), WithZoneFile(tt.path))
			if err != nil {
				t.Fatal(err)
			}
			if !tt.hosted {
				return
			}
			for _, cut := range xip.zone.cuts.sortedCuts() {
				if !isProjectCut(cut, tt.domain) {
					t.Errorf("%s delegates %s: only labels starting with %q may be delegated on the hosted instance, because a delegation takes users' names below the label away from the service", tt.path, cut, projectLabelPrefix)
				}
			}
		})
	}
}

// minimalSOA begins the whole files of the tests below, which do without testZoneHead, with the default TTL and the SOA record.
const minimalSOA = "$TTL 300\n@ 3600 SOA ns1 admin 1 900 900 1800 3600\n"

// TestParseZoneFileRejectsApexRecords gives whole files, without testZoneHead, for the rules on the SOA and apex NS records.
func TestParseZoneFileRejectsApexRecords(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "a file without an NS record at the apex",
			content: minimalSOA + "sub NS ns.other.test.\n",
			want:    "zone file test.zone: there is no NS record at the apex example.test.: the zone needs at least one name server",
		},
		{
			name:    "a name server inside the zone without an address record",
			content: minimalSOA + "@ NS ns1\nns1 TXT \"x\"\n",
			want:    recordFault("example.test.", "NS", "name server ns1.example.test. is inside the zone and has no A or AAAA record"),
		},
		{
			name:    "a name server inside a delegation",
			content: minimalSOA + "@ NS ns.dns\ndns NS ns.other.test.\nns.dns A 192.0.2.53\n",
			want:    recordFault("example.test.", "NS", "name server ns.dns.example.test. is at or below the delegation dns.example.test.: a name server of the zone must be outside every delegation"),
		},
		{
			name:    "a name server whose name carries an address",
			content: minimalSOA + "@ NS ns-192-0-2-53\n",
			want:    recordFault("example.test.", "NS", "name server ns-192-0-2-53.example.test. carries the address 192.0.2.53 in its name: such a name resolves to that address and cannot own the address records of a name server"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseZoneFile(strings.NewReader(tt.content), testZoneFileName, testServer)
			if err == nil {
				t.Fatalf("parseZoneFile succeeded with records %q, want the error %q", stringsOf(got.records), tt.want)
			}
			if err.Error() != tt.want {
				t.Errorf("error = %q\nwant    %q", err, tt.want)
			}
		})
	}
}

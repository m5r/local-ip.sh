package xip

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// exampleZoneFile is what the zone file of the example zone the answer tables use declares after testZoneHead.
const exampleZoneFile = `@               TXT    "v=spf1 -all"
@               MX     10 mail.other.test.
@               MX     20 www
www             A      192.0.2.80
www             AAAA   2001:db8::80
alias           CNAME  target.other.test.
multi           TXT    "one" "two"
parent          TXT    "above a cut"
child.parent    NS     ns.other.test.
sub             NS     ns1.sub
sub             NS     ns.other.test.
ns1.sub         A      192.0.2.1
addr            NS     10-0-0-53.addr
10-0-0-53.addr  A      192.0.2.53
`

const (
	exampleDomain = "example.test"
	exampleApex   = "example.test."
	exampleSOA    = "example.test. 3600 IN SOA ns1.example.test. admin.example.test. 2024072600 900 900 1800 3600"
)

// newZoneOf builds a zone from a whole zone file for domain example.test, without testZoneHead.
func newZoneOf(t *testing.T, content string) *zone {
	t.Helper()
	file, err := parseZoneFile(strings.NewReader(content), testZoneFileName, testServer)
	if err != nil {
		t.Fatalf("parseZoneFile: %v", err)
	}
	return newZone(file)
}

const maxLabelLength = 63

// nameOfWireLength puts labels of x in front of suffix until the name is exactly octets long in wire format.
func nameOfWireLength(t testing.TB, octets int, suffix string) string {
	t.Helper()
	var b strings.Builder
	remaining := octets - wireLengthOf(t, suffix)
	for remaining > 0 {
		length := min(maxLabelLength, remaining-1)
		if remaining-(length+1) == 1 {
			length--
		}
		if length < 1 {
			t.Fatalf("no name of %d octets ends with %s", octets, suffix)
		}
		b.WriteString(strings.Repeat("x", length))
		b.WriteByte('.')
		remaining -= length + 1
	}
	name := b.String() + suffix
	if got := wireLengthOf(t, name); got != octets {
		t.Fatalf("built a name of %d octets, want %d: %s", got, octets, name)
	}
	return name
}

func wireLengthOf(t testing.TB, name string) int {
	t.Helper()
	buf := make([]byte, 2*maxNameWireLength)
	length, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		t.Fatalf("packing %s: %v", name, err)
	}
	return length
}

// answerWant is what a reply must hold. In the record texts, {q} stands for the question name as asked.
type answerWant struct {
	rcode                         int
	aa                            bool
	answer, authority, additional []string
}

type answerExchange struct {
	request *dns.Msg
	want    answerWant
}

// answerRow is one line of the answer tables.
type answerRow struct {
	name      string
	exchanges []answerExchange
}

func ask(name string, qtype uint16) *dns.Msg {
	request := new(dns.Msg)
	request.SetQuestion(name, qtype)
	request.RecursionDesired = false
	return request
}

func asks(names []string, qtypes ...uint16) []*dns.Msg {
	var requests []*dns.Msg
	for _, name := range names {
		for _, qtype := range qtypes {
			requests = append(requests, ask(name, qtype))
		}
	}
	return requests
}

func exchanges(want answerWant, requests ...*dns.Msg) []answerExchange {
	result := make([]answerExchange, len(requests))
	for i, request := range requests {
		result[i] = answerExchange{request: request, want: want}
	}
	return result
}

func positive(records ...string) answerWant {
	return answerWant{rcode: dns.RcodeSuccess, aa: true, answer: records}
}

var (
	noData   = answerWant{rcode: dns.RcodeSuccess, aa: true, authority: []string{exampleSOA}}
	noName   = answerWant{rcode: dns.RcodeNameError, aa: true, authority: []string{exampleSOA}}
	hinfo    = positive(`{q} 3600 IN HINFO "RFC8482" ""`)
	aliasFor = positive("{q} 300 IN CNAME target.other.test.")
)

// exampleZoneRows are the lines of the table of questions the zone answers.
func exampleZoneRows(t *testing.T) []answerRow {
	t.Helper()
	name253 := nameOfWireLength(t, 253, exampleApex)
	name254 := nameOfWireLength(t, 254, exampleApex)
	name255 := nameOfWireLength(t, 255, exampleApex)
	address255 := nameOfWireLength(t, 255, "10-0-0-1."+exampleApex)
	subReferral := answerWant{
		rcode:      dns.RcodeSuccess,
		authority:  []string{"sub.example.test. 300 IN NS ns1.sub.example.test.", "sub.example.test. 300 IN NS ns.other.test."},
		additional: []string{"ns1.sub.example.test. 300 IN A 192.0.2.1"},
	}
	look := func(name string, want answerWant, requests ...*dns.Msg) answerRow {
		return answerRow{name: name, exchanges: exchanges(want, requests...)}
	}

	return []answerRow{
		look("example.test. SOA", positive("{q} 3600 IN SOA ns1.example.test. admin.example.test. 2024072600 900 900 1800 3600"), ask(exampleApex, dns.TypeSOA)),
		look("example.test. NS", answerWant{
			rcode: dns.RcodeSuccess, aa: true,
			answer:     []string{"{q} 3600 IN NS ns1.example.test.", "{q} 3600 IN NS ns2.example.test."},
			additional: []string{"ns1.example.test. 3600 IN A 192.0.2.10", "ns2.example.test. 3600 IN A 192.0.2.11", "ns2.example.test. 3600 IN AAAA 2001:db8:ffff::11"},
		}, ask(exampleApex, dns.TypeNS)),
		look("example.test. TXT", positive(`{q} 300 IN TXT "v=spf1 -all"`), ask(exampleApex, dns.TypeTXT)),
		look("example.test. DS, DNSKEY, SRV, HTTPS, TYPE65280, OPT, TSIG and TKEY have no data", noData,
			asks([]string{exampleApex}, dns.TypeDS, dns.TypeDNSKEY, dns.TypeSRV, dns.TypeHTTPS, 65280, dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY)...),
		look("example.test. ANY is the HINFO record", hinfo, ask(exampleApex, dns.TypeANY)),
		look("EXAMPLE.Test. TXT is owned by the name as asked", positive(`EXAMPLE.Test. 300 IN TXT "v=spf1 -all"`), ask("EXAMPLE.Test.", dns.TypeTXT)),
		look("www.example.test. A", positive("{q} 300 IN A 192.0.2.80"), ask("www.example.test.", dns.TypeA)),
		look("www.example.test. TXT has no data", noData, ask("www.example.test.", dns.TypeTXT)),
		look("alias.example.test. of every type is the CNAME alone", aliasFor,
			asks([]string{"alias.example.test."}, dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeNS, dns.TypeSOA, dns.TypeDS, dns.TypeOPT, dns.TypeCNAME, dns.TypeANY)...),
		look("parent.example.test. TXT above a cut", positive(`{q} 300 IN TXT "above a cut"`), ask("parent.example.test.", dns.TypeTXT)),
		look("names that carry an address have its A record", positive("{q} 86400 IN A 10.0.0.1"),
			asks([]string{"10-0-0-1.example.test.", "app.10.0.0.1.example.test.", "10.0.0.1.app.example.test."}, dns.TypeA)...),
		look("a name that carries an address has no data of other types", noData,
			asks([]string{"10-0-0-1.example.test."}, dns.TypeAAAA, dns.TypeTXT, dns.TypeMX, dns.TypeNS, dns.TypeSOA, dns.TypeCNAME, dns.TypeCAA, dns.TypeDS, dns.TypeHTTPS)...),
		look("10-0-0-1.example.test. ANY is the HINFO record", hinfo, ask("10-0-0-1.example.test.", dns.TypeANY)),
		look("aPp-10-0-0-1.Example.TEST. A, an address after a name in its label, is owned by the name as asked", positive("{q} 86400 IN A 10.0.0.1"), ask("aPp-10-0-0-1.Example.TEST.", dns.TypeA)),
		look("nope.example.test. has no data", noData, asks([]string{"nope.example.test."}, dns.TypeA, dns.TypeTXT, dns.TypeNS, dns.TypeANY)...),
		look("a name of 253 octets that owns nothing has no data", noData, asks([]string{name253}, dns.TypeA, dns.TypeNS)...),
		look("names of 254 and 255 octets that own nothing do not exist", noName, asks([]string{name254, name255}, dns.TypeA, dns.TypeTXT, dns.TypeANY)...),
		look("a name of 255 octets that carries an address has its A record", positive("{q} 86400 IN A 10.0.0.1"), ask(address255, dns.TypeA)),
		{name: "names at and below the cut sub are referred", exchanges: exchanges(subReferral,
			ask("sub.example.test.", dns.TypeNS), ask("x.sub.example.test.", dns.TypeA), ask("sub.example.test.", dns.TypeANY), ask("x.sub.example.test.", dns.TypeDS))},
		{name: "sub.example.test. DS is this zone's NODATA", exchanges: exchanges(noData, ask("sub.example.test.", dns.TypeDS))},
		{name: "cuts below names with records are referred", exchanges: exchanges(answerWant{rcode: dns.RcodeSuccess, authority: []string{"child.parent.example.test. 300 IN NS ns.other.test."}}, ask("child.parent.example.test.", dns.TypeA))},
		{name: "a cut whose name server carries an address is referred with its glue", exchanges: exchanges(answerWant{
			rcode:      dns.RcodeSuccess,
			authority:  []string{"addr.example.test. 300 IN NS 10-0-0-53.addr.example.test."},
			additional: []string{"10-0-0-53.addr.example.test. 300 IN A 192.0.2.53"},
		}, ask("10-0-0-53.addr.example.test.", dns.TypeA))},
	}
}

// expandRecords parses the record texts of a want, with {q} replaced by the question name, into the form stringsOf gives.
func expandRecords(t *testing.T, texts []string, qname string) []string {
	t.Helper()
	records := make([]string, len(texts))
	for i, text := range texts {
		records[i] = rrString(t, strings.ReplaceAll(text, "{q}", qname))
	}
	return records
}

func TestSOARecordFields(t *testing.T) {
	z := newZoneOf(t, "@ 7200 SOA NS.Example.Test. Admin\\.Team.EXAMPLE.test. 4294967295 1 2 3 600\n@ NS ns.other.test.\n")
	soa := z.soa
	fields := []struct {
		name      string
		got, want any
	}{
		{"RNAME, lower-cased with the escaped dot of its first label kept", soa.Mbox, `admin\.team.example.test.`},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			if field.got != field.want {
				t.Errorf("%s = %v, want %v", field.name, field.got, field.want)
			}
		})
	}
}

// TestNegativeTTL shows that a negative answer carries the SOA record with the smaller of the TTL and the MINIMUM field the file gives it.
func TestNegativeTTL(t *testing.T) {
	tests := []struct {
		name string
		soa  string
		want uint32
	}{
		{name: "a MINIMUM field below the SOA record's TTL decides", soa: "@ 300 SOA ns.other.test. admin 1 900 900 1800 60\n", want: 60},
		{name: "a TTL below the SOA record's MINIMUM field decides", soa: "@ 30 SOA ns.other.test. admin 1 900 900 1800 300\n", want: 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			z := newZoneOf(t, tt.soa+"@ NS ns.other.test.\n")
			if got := z.negativeTTL(); got != tt.want {
				t.Errorf("negativeTTL() = %d, want %d", got, tt.want)
			}
			authority := z.negativeAuthority(z.negativeTTL())
			if len(authority) != 1 || authority[0].Header().Ttl != tt.want || authority[0].Header().Rrtype != dns.TypeSOA {
				t.Errorf("negative authority = %q, want the SOA record with TTL %d", stringsOf(authority), tt.want)
			}
		})
	}
}

// storedRecords lists every record of the zone as text, in a stable order, so that a test can show that serving left them unchanged.
func storedRecords(z *zone) []string {
	var records []string
	for _, owner := range slices.Sorted(maps.Keys(z.records)) {
		for _, rrtype := range slices.Sorted(maps.Keys(z.records[owner])) {
			records = append(records, stringsOf(z.records[owner][rrtype])...)
		}
	}
	for _, cut := range z.cuts.sortedCuts() {
		records = append(records, stringsOf(z.cuts.cuts[cut].nsRecords)...)
		records = append(records, stringsOf(z.cuts.cuts[cut].glue)...)
	}
	return records
}

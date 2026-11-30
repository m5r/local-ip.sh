package xip

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func writeZoneFile(t testing.TB, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.zone")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// withTestZone writes a zone file of testZoneHead followed by content and returns the option that loads it.
func withTestZone(t testing.TB, content string) Option {
	t.Helper()
	return WithZoneFile(writeZoneFile(t, testZoneHead+content))
}

// expectNoDataAtExampleTest checks the NODATA form of a negative answer for the zone example.test, the answer a DS query at a cut gets: the parent side of a cut answers for DS, and this zone has no DS records.
func expectNoDataAtExampleTest(t *testing.T, resp *dns.Msg) {
	t.Helper()
	expectNoData(t, resp, "example.test.", 3600)
}

func TestReferrals(t *testing.T) {
	address := startTestServer(t,
		WithDomain("example.test"),
		withTestZone(t, `; sub is served elsewhere
sub NS ns1.sub
sub NS ns.other.test.
ns1.sub A 192.0.2.1
ns1.sub AAAA 2001:db8::1
`),
	)

	tests := []struct {
		name   string
		qname  string
		qtype  uint16
		expect func(*testing.T, *dns.Msg)
	}{
		{name: "mixed-case DS at the cut is the zone's NODATA", qname: "SuB.ExAmPlE.TeSt.", qtype: dns.TypeDS, expect: expectNoDataAtExampleTest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := queryTestServer(t, address, tt.qname, tt.qtype)
			if len(resp.Question) != 1 || resp.Question[0].Name != tt.qname {
				t.Errorf("question section = %v, want it to echo %q byte-for-byte", resp.Question, tt.qname)
			}
			tt.expect(t, resp)
		})
	}
}

func TestNewXipRejectsBadZoneFile(t *testing.T) {
	tests := []struct {
		name     string
		zoneFile func(t *testing.T) string
	}{
		{
			name:     "missing file",
			zoneFile: func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing.zone") },
		},
		{
			name:     "file without an SOA record",
			zoneFile: func(t *testing.T) string { return writeZoneFile(t, "@ NS ns.other.test.\n") },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.zoneFile(t)
			xip, err := NewXip(WithDomain("bad-zone-file.test"), WithZoneFile(path))
			if err == nil {
				t.Fatal("NewXip succeeded, want an error")
			}
			if xip != nil {
				t.Error("NewXip returned a server together with an error")
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not contain the path %q", err, path)
			}
		})
	}
}

// TestReferralDoesNotShareStoredRecords guards the stored delegation: replies are packed concurrently, so a reply that held a stored record or shared a backing array with the stored slices could let one reply change what another sends.
func TestReferralDoesNotShareStoredRecords(t *testing.T) {
	xip, err := NewXip(WithDomain("shared-slices.test"), withTestZone(t, "sub NS ns1.sub\nns1.sub A 192.0.2.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	stored := xip.zone.cuts.cuts["sub.shared-slices.test."]

	writer := &recordingWriter{}
	xip.handleDnsRequest(writer, newQuery("www.sub.shared-slices.test.", dns.TypeA))
	message := writer.written

	if message == nil || len(message.Ns) != 1 || len(message.Extra) != 1 {
		t.Fatalf("not the expected referral:\n%s", message)
	}
	if &message.Ns[0] == &stored.nsRecords[0] || message.Ns[0] == stored.nsRecords[0] {
		t.Error("the authority section shares the stored name server record or its backing array")
	}
	if &message.Extra[0] == &stored.glue[0] || message.Extra[0] == stored.glue[0] {
		t.Error("the additional section shares the stored glue record or its backing array")
	}
}

func TestReferralForCutSpelledWithEscapes(t *testing.T) {
	address := startTestServer(t, WithDomain("escaped-cut.test"), withTestZone(t, `\115ub NS ns1.\115ub`+"\n"+`ns1.sub A 192.0.2.1`+"\n"))

	for _, qname := range []string{"sub.escaped-cut.test.", "www.SUB.escaped-cut.test."} {
		t.Run(qname, func(t *testing.T) {
			resp := queryTestServer(t, address, qname, dns.TypeA)
			want := rrStrings(t, "sub.escaped-cut.test. 300 IN NS ns1.sub.escaped-cut.test.")
			if resp.Authoritative || len(resp.Answer) != 0 || !slices.Equal(stringsOf(resp.Ns), want) {
				t.Errorf("want a referral with authority %q, received:\n%s", want, resp)
			}
		})
	}
}

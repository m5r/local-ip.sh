package xip

import (
	"strconv"
	"testing"

	"github.com/miekg/dns"
)

// addressInCases are examples of the rule, among them how a backslash and bytes outside ASCII read; want is empty for labels that carry no address.
var addressInCases = []struct {
	labels string
	want   string
	why    string
}{
	{labels: "", why: "the apex"},
	{labels: "10-0-0-1.", want: "10.0.0.1"},
	{labels: "10.0.0.1.", want: "10.0.0.1"},
	{labels: "app.10-0-0-1.", want: "10.0.0.1"},
	{labels: "foo.bar.10.0.0.1.", want: "10.0.0.1"},
	{labels: "app-10-0-0-1.", want: "10.0.0.1"},
	{labels: "10-0-0-1-app.", want: "10.0.0.1"},
	{labels: "10-0-0-1.app.", want: "10.0.0.1"},
	{labels: "10.0.0.1.app.", want: "10.0.0.1"},
	{labels: "app-10.0.0.1.", want: "10.0.0.1"},
	{labels: "10.0.0.1-app.", want: "10.0.0.1"},
	{labels: "APP.10-0-0-1.WWW.", want: "10.0.0.1"},
	{labels: "0-0-0-0.", want: "0.0.0.0"},
	{labels: "255-255-255-255.", want: "255.255.255.255"},
	{labels: "10.0.0.1.10-0-0-2.", want: "10.0.0.2", why: "dashed before dotted"},
	{labels: "10-0-0-1.10-0-0-2.", want: "10.0.0.1", why: "leftmost dashed"},
	{labels: "10.0.0.1.10.0.0.2.", want: "10.0.0.1", why: "leftmost dotted"},
	{labels: "7-10-0-0-1.", want: "7.10.0.0", why: "five numbers"},
	{labels: "1.2.3.4.5.", want: "1.2.3.4"},
	{labels: "a-1-2-3-4.5-6-7-8.", want: "1.2.3.4"},
	{labels: "256-1-2-3-4.", want: "1.2.3.4"},
	{labels: "-10-0-0-1.", want: "10.0.0.1"},
	{labels: "1-2.3.4.5-6.", want: "2.3.4.5"},
	{labels: "www.mail."},
	{labels: "10-0-0."},
	{labels: "10-0-0-256."},
	{labels: "10-0-01-1."},
	{labels: "10-0-0-1000."},
	{labels: "10--0-0-1."},
	{labels: "10-0.0-1.", why: "mixed separators"},
	{labels: "10-0-0-1x."},
	{labels: `a\.10-0-0-1.`, why: "an escaped dot is not a separator"},
	{labels: `10-0-0-\049.`, why: "an escape makes no octet"},
	{labels: `app\.x-10-0-0-1.`, want: "10.0.0.1", why: "set off by the hyphen"},

	{labels: "\\", why: "one backslash"},
	{labels: "10-0-0-1\\", why: "a backslash ends the last part"},
	{labels: "\\12-3-4-5-6.", want: "3.4.5.6", why: "the escape is the backslash and one byte"},
	{labels: "\\\\.10-0-0-1.", want: "10.0.0.1", why: "an escaped backslash, then a dot that separates"},
}

func TestAddressIn(t *testing.T) {
	for _, tt := range addressInCases {
		t.Run(strconv.Quote(tt.labels), func(t *testing.T) {
			addr, ok := addressIn(tt.labels)
			if ok != (tt.want != "") {
				t.Fatalf("addressIn(%q) = %v, %t; want %q (%s)", tt.labels, addr, ok, tt.want, tt.why)
			}
			if ok && addr.String() != tt.want {
				t.Errorf("addressIn(%q) = %v, want %s (%s)", tt.labels, addr, tt.want, tt.why)
			}
		})
	}
}

func TestAddressInLabelsBelowTheApexOnly(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		qname  string
		want   string
	}{
		{name: "a domain that carries an address gives no address to a name without one", domain: "10-0-0-1.example.test", qname: "app.10-0-0-1.example.test."},
		{name: "a domain that carries an address still resolves the address below it", domain: "10-0-0-1.example.test", qname: "10-0-0-2.10-0-0-1.example.test.", want: "10.0.0.2"},
		{name: "a domain that starts with a number does not complete three numbers below it", domain: "4.example.test", qname: "1.2.3.4.example.test."},
		{name: "a domain that starts with a number still resolves four numbers below it", domain: "4.example.test", qname: "9.1.2.3.4.example.test.", want: "9.1.2.3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			address := startTestServer(t, WithDomain(tt.domain), withTestZone(t, ""))
			resp := queryTestServer(t, address, tt.qname, dns.TypeA)
			if tt.want == "" {
				if len(resp.Answer) != 0 {
					t.Errorf("got answers %q, want none", stringsOf(resp.Answer))
				}
				return
			}
			if len(resp.Answer) != 1 {
				t.Fatalf("got %d answers, want exactly 1:\n%s", len(resp.Answer), resp)
			}
			if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != tt.want {
				t.Errorf("answer = %q, want A %s", resp.Answer[0], tt.want)
			}
		})
	}
}

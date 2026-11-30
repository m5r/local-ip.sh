package certs

import (
	"strings"
	"testing"
	"time"
)

func TestCheckConfig(t *testing.T) {
	valid := func() Config {
		return Config{DirectoryURL: LetsEncryptStaging, Domain: "Example.COM.", StateDir: t.TempDir(), Records: &memoryRecords{}}
	}

	checked, err := checkConfig(valid())
	if err != nil {
		t.Fatalf("checkConfig of a valid configuration: %v", err)
	}
	if checked.Domain != "example.com" {
		t.Errorf("Domain = %q, want the canonical example.com", checked.Domain)
	}
	if checked.ValidationDelay != DefaultValidationDelay {
		t.Errorf("ValidationDelay = %v, want DefaultValidationDelay", checked.ValidationDelay)
	}
	again, err := checkConfig(checked)
	if err != nil || again.Domain != checked.Domain || again.ValidationDelay != checked.ValidationDelay {
		t.Errorf("checkConfig of its own result = %+v, %v", again, err)
	}

	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"no state directory", func(c *Config) { c.StateDir = "" }, "no state directory"},
		{"no records", func(c *Config) { c.Records = nil }, "no challenge records"},
		{"negative delay", func(c *Config) { c.ValidationDelay = -time.Second }, "negative"},
		{"email that is not an address", func(c *Config) { c.Email = "admin" }, `email "admin" is not a bare address`},
		{"email with a display name", func(c *Config) { c.Email = "Admin <admin@example.com>" }, `email "Admin <admin@example.com>" is not a bare address`},
	} {
		cfg := valid()
		tc.change(&cfg)
		if _, err := checkConfig(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one that contains %q", tc.name, err, tc.want)
		}
	}
}

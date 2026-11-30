package cmd

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"local-ip.sh/app"
	"local-ip.sh/certs"
)

// optionVariables are cleared for every test, so that what the shell running the tests exports cannot change their outcome.
var optionVariables = []string{"XIP_ACME_DIRECTORY", "XIP_DOMAIN", "XIP_EMAIL", "XIP_STATE_DIR", "XIP_ZONE_FILE", "XIP_DNS_PORT", "XIP_HTTP_PORT", "XIP_HTTPS_PORT", "XIP_STOP_HALLPASS", "FLY_APP_NAME", "FLY_REGION"}

// setUp gives the test a fresh viper with the flags bound and the environment loaded, as Run does, and the command whose flags the test may set.
func setUp(t *testing.T, environment map[string]string) *cobra.Command {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	for _, name := range optionVariables {
		// viper treats an empty variable as unset.
		t.Setenv(name, "")
	}
	for name, value := range environment {
		t.Setenv(name, value)
	}
	command := &cobra.Command{}
	if err := defineFlags(command); err != nil {
		t.Fatalf("defineFlags: %v", err)
	}
	loadEnvironment()
	return command
}

func mustConfig(t *testing.T) app.Config {
	t.Helper()
	cfg, err := config()
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return cfg
}

func TestConfigACMEDirectory(t *testing.T) {
	const other = "https://ca.example:14000/dir"

	t.Run("default", func(t *testing.T) {
		setUp(t, nil)
		if got := mustConfig(t).DirectoryURL; got != certs.LetsEncryptProduction {
			t.Errorf("DirectoryURL is %q, want %q", got, certs.LetsEncryptProduction)
		}
	})

	t.Run("environment", func(t *testing.T) {
		setUp(t, map[string]string{"XIP_ACME_DIRECTORY": other})
		if got := mustConfig(t).DirectoryURL; got != other {
			t.Errorf("DirectoryURL is %q, want %q", got, other)
		}
	})

	t.Run("flag", func(t *testing.T) {
		command := setUp(t, nil)
		if err := command.Flags().Set("acme-directory", other); err != nil {
			t.Fatal(err)
		}
		if got := mustConfig(t).DirectoryURL; got != other {
			t.Errorf("DirectoryURL is %q, want %q", got, other)
		}
	})
}

func TestConfigDefaultAddresses(t *testing.T) {
	for _, test := range []struct {
		flyAppName string
		dnsUDP     string
	}{
		{flyAppName: "", dnsUDP: ":53"},
		{flyAppName: "local-ip-staging", dnsUDP: "fly-global-services:53"},
	} {
		t.Run("FLY_APP_NAME="+test.flyAppName, func(t *testing.T) {
			setUp(t, map[string]string{"FLY_APP_NAME": test.flyAppName})
			cfg := mustConfig(t)
			if cfg.DNSUDPAddress != test.dnsUDP || cfg.DNSTCPAddress != ":53" || cfg.HTTPAddress != ":80" || cfg.HTTPSAddress != ":443" {
				t.Errorf("addresses are %q, %q, %q and %q, want %q, \":53\", \":80\" and \":443\"", cfg.DNSUDPAddress, cfg.DNSTCPAddress, cfg.HTTPAddress, cfg.HTTPSAddress, test.dnsUDP)
			}
		})
	}
}

func TestConfigPorts(t *testing.T) {
	t.Run("environment", func(t *testing.T) {
		setUp(t, map[string]string{"XIP_HTTP_PORT": "8080"})
		if got := mustConfig(t).HTTPAddress; got != ":8080" {
			t.Errorf("HTTPAddress is %q, want \":8080\"", got)
		}
	})

	t.Run("flag", func(t *testing.T) {
		command := setUp(t, nil)
		if err := command.Flags().Set("https-port", "8443"); err != nil {
			t.Fatal(err)
		}
		if got := mustConfig(t).HTTPSAddress; got != ":8443" {
			t.Errorf("HTTPSAddress is %q, want \":8443\"", got)
		}
	})

	t.Run("zero", func(t *testing.T) {
		setUp(t, map[string]string{"XIP_DNS_PORT": "0"})
		cfg := mustConfig(t)
		if cfg.DNSUDPAddress != ":0" || cfg.DNSTCPAddress != ":0" {
			t.Errorf("DNS addresses are %q and %q, want \":0\" for both", cfg.DNSUDPAddress, cfg.DNSTCPAddress)
		}
	})

	for _, value := range []string{"ssh", "65536"} {
		t.Run("XIP_DNS_PORT="+value, func(t *testing.T) {
			setUp(t, map[string]string{"XIP_DNS_PORT": value})
			checkPortRefused(t, "XIP_DNS_PORT", "--dns-port", value)
		})
	}
}

func checkPortRefused(t *testing.T, env, flag, value string) {
	t.Helper()
	cfg, err := config()
	if err == nil {
		t.Fatalf("config accepted %q for %s / %s: addresses %q, %q, %q and %q", value, flag, env, cfg.DNSUDPAddress, cfg.DNSTCPAddress, cfg.HTTPAddress, cfg.HTTPSAddress)
	}
	if !strings.Contains(err.Error(), env) || !strings.Contains(err.Error(), flag) || !strings.Contains(err.Error(), `"`+value+`"`) {
		t.Errorf("the error %q does not name %s / %s and quote the value", err, flag, env)
	}
}

func TestBoolOptionRefusesWhatParseBoolRefuses(t *testing.T) {
	setUp(t, map[string]string{"XIP_STOP_HALLPASS": "yes"})
	if value, err := boolOption("stop-hallpass"); err == nil {
		t.Errorf("boolOption accepted \"yes\" as %v", value)
	}
}

func TestConfigRegion(t *testing.T) {
	for _, region := range []string{"ams", ""} {
		t.Run("FLY_REGION="+region, func(t *testing.T) {
			setUp(t, map[string]string{"FLY_REGION": region})
			if got := mustConfig(t).Region; got != region {
				t.Errorf("Region is %q, want %q", got, region)
			}
		})
	}
}

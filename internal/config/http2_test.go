package config

import (
	"strings"
	"testing"
)

func TestHTTP2EnabledDefaultOff(t *testing.T) {
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.HTTP2Enabled {
		t.Fatal("http2_enabled should default to false")
	}
}

func TestHTTP2EnabledFromYAML(t *testing.T) {
	content := strings.Replace(validYAML, "  listen: \":8080\"\n", "  listen: \":8080\"\n  http2_enabled: true\n", 1)
	if content == validYAML {
		t.Fatal("http2_enabled insertion did not apply")
	}
	cfg, err := Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.HTTP2Enabled {
		t.Fatal("http2_enabled: true should enable HTTP/2 ingress")
	}
}

func TestHTTP2EnabledEnvOverride(t *testing.T) {
	t.Setenv("GORP_SERVER_HTTP2_ENABLED", "true")
	cfg, err := Load(writeTempConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.HTTP2Enabled {
		t.Fatal("GORP_SERVER_HTTP2_ENABLED=true should enable HTTP/2 ingress")
	}

	t.Setenv("GORP_SERVER_HTTP2_ENABLED", "false")
	content := strings.Replace(validYAML, "  listen: \":8080\"\n", "  listen: \":8080\"\n  http2_enabled: true\n", 1)
	cfg, err = Load(writeTempConfig(t, content))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.HTTP2Enabled {
		t.Fatal("GORP_SERVER_HTTP2_ENABLED=false should override YAML true")
	}

	t.Setenv("GORP_SERVER_HTTP2_ENABLED", "yes")
	_, err = Load(writeTempConfig(t, validYAML))
	if err == nil || !strings.Contains(err.Error(), "GORP_SERVER_HTTP2_ENABLED") {
		t.Fatalf("error = %v, want GORP_SERVER_HTTP2_ENABLED boolean rejection", err)
	}
}

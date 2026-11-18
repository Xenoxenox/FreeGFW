// ============================================================================
// File Name    : utils/clash_test.go
// Description  : Tests for Clash node conversion and single/dual-line routing.
// ============================================================================
package utils

import (
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestToClashProxyVLESSWSTLS(t *testing.T) {
	server := map[string]interface{}{
		"type":        "vless",
		"listen_port": float64(443),
		"tls": map[string]interface{}{
			"enabled":     true,
			"server_name": "proxy.retriever0324.xyz",
		},
		"transport": map[string]interface{}{
			"type": "ws",
			"path": "/ws",
		},
	}

	got := ToClashProxy(server, "proxy.retriever0324.xyz", "443", "test-uuid", "FreeGFW")
	if got == nil {
		t.Fatal("expected non-nil Clash proxy map")
	}
	if got["type"] != "vless" {
		t.Fatalf("expected type=vless, got %v", got["type"])
	}
	if got["server"] != "proxy.retriever0324.xyz" {
		t.Fatalf("expected server=proxy.retriever0324.xyz, got %v", got["server"])
	}
	if got["port"] != 443 {
		t.Fatalf("expected integer port 443, got %T(%v)", got["port"], got["port"])
	}
	if got["tls"] != true {
		t.Fatalf("expected tls=true, got %v", got["tls"])
	}
	if got["servername"] != "proxy.retriever0324.xyz" {
		t.Fatalf("expected servername=proxy.retriever0324.xyz, got %v", got["servername"])
	}
	if got["network"] != "ws" {
		t.Fatalf("expected network=ws, got %v", got["network"])
	}
	wantWSOpts := map[string]interface{}{"path": "/ws"}
	if !reflect.DeepEqual(got["ws-opts"], wantWSOpts) {
		t.Fatalf("expected ws-opts=%v, got %v", wantWSOpts, got["ws-opts"])
	}
	if _, hasReality := got["reality-opts"]; hasReality {
		t.Fatalf("did not expect reality-opts on WS TLS proxy: %v", got["reality-opts"])
	}
}

func TestGenClashConfigSingleUnchanged(t *testing.T) {
	proxies := []map[string]interface{}{{"name": "FreeGFW"}, {"name": "Peer"}}
	want := map[string]interface{}{
		"port": 7890, "socks-port": 7891, "allow-lan": true, "mode": "Rule", "log-level": "info",
		"external-controller": "127.0.0.1:9090", "proxies": proxies,
		"proxy-groups": []map[string]interface{}{
			{"name": "Proxy", "type": "select", "proxies": []string{"Auto", "FreeGFW", "Peer"}},
			{"name": "Auto", "type": "url-test", "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50, "proxies": []string{"FreeGFW", "Peer"}},
		},
		"rules": []string{"GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT", "MATCH,Proxy"},
	}
	if got := GenClashConfig(proxies, ""); !reflect.DeepEqual(got, want) {
		t.Fatalf("single policy changed:\ngot: %#v\nwant: %#v", got, want)
	}
}

func TestGenClashConfigDualYAMLPriority(t *testing.T) {
	ipv6Name := "FreeGFW IPv6 (local 2)"
	proxies := []map[string]interface{}{{"name": "FreeGFW"}, {"name": ipv6Name}, {"name": "Peer"}}
	config := GenClashConfig(proxies, ipv6Name)
	b, err := yaml.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		IPv6   bool `yaml:"ipv6"`
		Groups []struct {
			Name     string   `yaml:"name"`
			Type     string   `yaml:"type"`
			Proxies  []string `yaml:"proxies"`
			URL      string   `yaml:"url"`
			Interval int      `yaml:"interval"`
			Timeout  int      `yaml:"timeout"`
			Lazy     *bool    `yaml:"lazy"`
		} `yaml:"proxy-groups"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if !got.IPv6 || len(got.Groups) != 2 {
		t.Fatalf("dual policy missing: %s", b)
	}
	selection, fallback := got.Groups[0], got.Groups[1]
	if selection.Name != "FreeGFW 线路" || selection.Type != "select" || !reflect.DeepEqual(selection.Proxies, []string{"FreeGFW 自动", "FreeGFW", ipv6Name, "Peer"}) {
		t.Fatalf("selection must default to auto and retain all nodes: %+v", selection)
	}
	if fallback.Name != "FreeGFW 自动" || fallback.Type != "fallback" || !reflect.DeepEqual(fallback.Proxies, []string{ipv6Name, "FreeGFW"}) {
		t.Fatalf("IPv6 must precede CF, with no peers: %+v", fallback)
	}
	if fallback.URL != "https://www.gstatic.com/generate_204" || fallback.Interval != 60 || fallback.Timeout != 5000 || fallback.Lazy == nil || *fallback.Lazy {
		t.Fatalf("bad fallback probe settings: %+v", fallback)
	}
	if !reflect.DeepEqual(got.Rules, []string{"GEOIP,LAN,DIRECT", "GEOIP,CN,DIRECT", "MATCH,FreeGFW 线路"}) {
		t.Fatalf("dual policy changed split routing or wrong MATCH: %v", got.Rules)
	}
}

func TestToClashProxyVLESSRealityIPv6(t *testing.T) {
	server := map[string]interface{}{
		"type": "vless", "flow": "xtls-rprx-vision",
		"tls": map[string]interface{}{
			"enabled": true, "server_name": "www.example.com",
			"reality": map[string]interface{}{"enabled": true, "public_key": "v6-key", "short_id": []interface{}{"0123456789abcdef"}},
		},
		"transport": map[string]interface{}{"type": "tcp"},
	}
	got := ToClashProxy(server, "2001:db8::2", "24443", "uuid", "FreeGFW IPv6")
	if got["server"] != "2001:db8::2" || got["port"] != 24443 || got["tls"] != true || got["flow"] != "xtls-rprx-vision" || got["network"] != "tcp" {
		t.Fatalf("wrong IPv6 REALITY node: %v", got)
	}
	if got["servername"] != "www.example.com" || got["client-fingerprint"] != "chrome" || !reflect.DeepEqual(got["reality-opts"], map[string]interface{}{"public-key": "v6-key", "short-id": "0123456789abcdef"}) {
		t.Fatalf("wrong public REALITY options: %v", got)
	}
}

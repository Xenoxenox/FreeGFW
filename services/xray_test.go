// ============================================================================
// File Name    : services/xray_test.go
// Description  : Unit tests for buildXrayTransportSettings
// ============================================================================
package services

import (
	"reflect"
	"testing"
)

func TestBuildXrayTransportSettings(t *testing.T) {
	t.Run("ws transport emits wsSettings and omits xhttpSettings", func(t *testing.T) {
		got := buildXrayTransportSettings(map[string]interface{}{
			"transport": map[string]interface{}{
				"type": "ws",
				"path": "/ws",
			},
		})
		if got["network"] != "ws" {
			t.Fatalf("expected network=ws, got %v", got["network"])
		}
		if _, exists := got["xhttpSettings"]; exists {
			t.Fatalf("did not expect xhttpSettings for ws transport: %v", got["xhttpSettings"])
		}
		ws, ok := got["wsSettings"].(map[string]interface{})
		if !ok {
			t.Fatalf("expected wsSettings map, got %T", got["wsSettings"])
		}
		if ws["path"] != "/ws" {
			t.Fatalf("expected wsSettings.path=/ws, got %v", ws["path"])
		}
		if _, exists := ws["headers"]; exists {
			t.Fatalf("did not expect headers when omitted: %v", ws["headers"])
		}
	})

	t.Run("ws transport defaults path and copies headers when provided", func(t *testing.T) {
		got := buildXrayTransportSettings(map[string]interface{}{
			"transport": map[string]interface{}{
				"type": "ws",
				"headers": map[string]interface{}{
					"Host": "proxy.retriever0324.xyz",
				},
			},
		})
		ws := got["wsSettings"].(map[string]interface{})
		if ws["path"] != "/" {
			t.Fatalf("expected default ws path=/, got %v", ws["path"])
		}
		wantHeaders := map[string]interface{}{"Host": "proxy.retriever0324.xyz"}
		if !reflect.DeepEqual(ws["headers"], wantHeaders) {
			t.Fatalf("expected headers %v, got %v", wantHeaders, ws["headers"])
		}
	})

	t.Run("xhttp transport preserves xhttpSettings", func(t *testing.T) {
		got := buildXrayTransportSettings(map[string]interface{}{
			"transport": map[string]interface{}{
				"type": "xhttp",
				"path": "/robots.txt",
			},
		})
		if got["network"] != "xhttp" {
			t.Fatalf("expected network=xhttp, got %v", got["network"])
		}
		xhttp, ok := got["xhttpSettings"].(map[string]interface{})
		if !ok || xhttp["path"] != "/robots.txt" {
			t.Fatalf("expected xhttpSettings.path=/robots.txt, got %v", got["xhttpSettings"])
		}
	})

	t.Run("missing transport defaults to tcp", func(t *testing.T) {
		got := buildXrayTransportSettings(map[string]interface{}{})
		if got["network"] != "tcp" {
			t.Fatalf("expected network=tcp, got %v", got["network"])
		}
		if len(got) != 1 {
			t.Fatalf("expected only network key, got %v", got)
		}
	})
}

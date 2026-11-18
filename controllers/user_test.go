// ============================================================================
// File Name    : controllers/user_test.go
// Description  : Subscription endpoint, node projection and client selection tests.
// ============================================================================
package controllers

import (
	"encoding/base64"
	"encoding/json"
	"freegfw/models"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestResolveServerEndpoint(t *testing.T) {
	t.Run("returns public_host when non-empty", func(t *testing.T) {
		got := resolveServerEndpoint(map[string]interface{}{
			"public_host": "proxy.retriever0324.xyz",
		}, "192.3.222.114")
		if got != "proxy.retriever0324.xyz" {
			t.Fatalf("expected proxy.retriever0324.xyz, got %q", got)
		}
	})

	t.Run("falls back when public_host missing or empty", func(t *testing.T) {
		if got := resolveServerEndpoint(map[string]interface{}{}, "192.3.222.114"); got != "192.3.222.114" {
			t.Fatalf("expected fallback IP, got %q", got)
		}
		if got := resolveServerEndpoint(map[string]interface{}{"public_host": ""}, "192.3.222.114"); got != "192.3.222.114" {
			t.Fatalf("expected fallback IP for empty public_host, got %q", got)
		}
	})
}

func TestSubscriptionUserAgentClashBeforeBrowser(t *testing.T) {
	for _, ua := range []string{"Mozilla/5.0 Clash Verge", "Mozilla/5.0 MiHoMo", "MIHOMO/1.19", "clash"} {
		clash, browser := subscriptionUserAgent(ua)
		if !clash || browser {
			t.Fatalf("%q: clash=%v browser=%v", ua, clash, browser)
		}
	}
	if clash, browser := subscriptionUserAgent("Mozilla/5.0"); clash || !browser {
		t.Fatalf("normal browser: clash=%v browser=%v", clash, browser)
	}
	for _, ua := range []string{"curl", "Mozilla/5.0 Hiddify", "Mozilla/5.0 Shadowrocket"} {
		if clash, browser := subscriptionUserAgent(ua); clash || browser {
			t.Fatalf("URI client %q: clash=%v browser=%v", ua, clash, browser)
		}
	}
}

func subscriptionTestServers() (map[string]interface{}, map[string]interface{}) {
	primary := map[string]interface{}{
		"type": "vless", "listen_port": float64(443), "public_host": "proxy.retriever0324.xyz",
		"tls":       map[string]interface{}{"enabled": true, "server_name": "proxy.retriever0324.xyz"},
		"transport": map[string]interface{}{"type": "ws", "path": "/ws"},
	}
	secondary := map[string]interface{}{
		"type": "vless", "listen_port": 24443, "public_host": "2001:db8::2", "flow": "xtls-rprx-vision",
		"tls": map[string]interface{}{
			"enabled": true, "server_name": "www.example.com",
			"reality": map[string]interface{}{
				"enabled": true, "public_key": "secondary-key", "short_id": []interface{}{"0123456789abcdef"},
				"private_key": "must-not-leak",
			},
		},
		"transport": map[string]interface{}{"type": "tcp"},
	}
	return primary, secondary
}

func TestBuildSubscriptionSingleUnchanged(t *testing.T) {
	primary, _ := subscriptionTestServers()
	user := models.User{UUID: "test-uuid"}
	links, proxies, ipv6Name := buildSubscription(user, primary, nil, "primary-key", "192.0.2.1", "FreeGFW", nil, true)
	wantLink := "vless://test-uuid@proxy.retriever0324.xyz:443?security=tls&sni=proxy.retriever0324.xyz&type=ws&path=%2Fws#FreeGFW"
	if !reflect.DeepEqual(links, []string{wantLink}) || ipv6Name != "" {
		t.Fatalf("single output changed: links=%v ipv6Name=%q", links, ipv6Name)
	}
	if len(proxies) != 1 || proxies[0]["name"] != "FreeGFW" || proxies[0]["server"] != "proxy.retriever0324.xyz" {
		t.Fatalf("single proxy changed: %v", proxies)
	}
	if _, ok := proxies[0]["reality-opts"]; ok {
		t.Fatal("CF node inherited REALITY fields")
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
	wantEncoded := base64.StdEncoding.EncodeToString([]byte(wantLink))
	if encoded != wantEncoded {
		t.Fatalf("single Base64 changed: %q", encoded)
	}
}

func TestBuildSubscriptionDualPublicKeysAndOrder(t *testing.T) {
	primary, secondary := subscriptionTestServers()
	remoteIP := "192.0.2.9"
	remoteJSON, _ := json.Marshal(primary)
	peers := []models.Link{{Server: models.JSON(remoteJSON), IP: &remoteIP}}
	links, proxies, ipv6Name := buildSubscription(models.User{UUID: "test-uuid"}, primary, secondary, "primary-key", "192.0.2.1", "FreeGFW", peers, true)
	if len(links) != 3 || len(proxies) != 3 || ipv6Name != "FreeGFW IPv6" {
		t.Fatalf("unexpected dual output: %v %v %q", links, proxies, ipv6Name)
	}
	u, err := url.Parse(links[1])
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "[2001:db8::2]:24443" || u.Fragment != ipv6Name || u.User.Username() != "test-uuid" {
		t.Fatalf("bad secondary authority/name: %v", u)
	}
	query := u.Query()
	for key, want := range map[string]string{"security": "reality", "pbk": "secondary-key", "sid": "0123456789abcdef", "sni": "www.example.com", "type": "tcp", "flow": "xtls-rprx-vision", "fp": "chrome"} {
		if query.Get(key) != want {
			t.Errorf("secondary %s=%q, want %q", key, query.Get(key), want)
		}
	}
	if proxies[0]["name"] != "FreeGFW" || proxies[1]["name"] != ipv6Name || proxies[2]["name"] != "FreeGFW (192.0.2.9)" {
		t.Fatalf("expected CF, IPv6, peer display order: %v", proxies)
	}
	if proxies[1]["server"] != "2001:db8::2" || proxies[1]["reality-opts"].(map[string]interface{})["public-key"] != "secondary-key" {
		t.Fatalf("bad secondary Clash endpoint/key: %v", proxies[1])
	}
	b, _ := json.Marshal(proxies)
	if strings.Contains(strings.Join(links, "\n")+string(b), "must-not-leak") || strings.Contains(links[1], "primary-key") {
		t.Fatal("private key leaked or secondary used primary key")
	}
	delete(secondary["tls"].(map[string]interface{})["reality"].(map[string]interface{}), "public_key")
	links, proxies, _ = buildSubscription(models.User{UUID: "test-uuid"}, primary, secondary, "primary-key", "192.0.2.1", "FreeGFW", nil, true)
	if strings.Contains(links[1], "primary-key") || proxies[1]["reality-opts"].(map[string]interface{})["public-key"] != "" {
		t.Fatal("missing secondary key fell back to primary")
	}
}

func TestBuildSubscriptionIPv6NameCollision(t *testing.T) {
	primary, secondary := subscriptionTestServers()
	var peers []models.Link
	for _, name := range []string{"FreeGFW IPv6 (local)", "FreeGFW IPv6 (local 2)"} {
		peer := map[string]interface{}{"type": "vless", "listen_port": 443, "title": name, "public_host": "peer.example"}
		b, _ := json.Marshal(peer)
		peers = append(peers, models.Link{Server: models.JSON(b)})
	}
	links, proxies, name := buildSubscription(models.User{UUID: "uuid"}, primary, secondary, "", "192.0.2.1", "FreeGFW IPv6", peers, true)
	if name != "FreeGFW IPv6 (local 3)" || len(links) != 4 || proxies[1]["name"] != name {
		t.Fatalf("collision not resolved against all nodes: %q %v", name, proxies)
	}
	if got := uniqueIPv6Name(map[string]bool{"FreeGFW IPv6": true}); got != "FreeGFW IPv6 (local)" {
		t.Fatalf("first collision = %q", got)
	}
}

func TestBuildSubscriptionPrimaryKeyNotUsedByPeers(t *testing.T) {
	_, primary := subscriptionTestServers()
	delete(primary["tls"].(map[string]interface{})["reality"].(map[string]interface{}), "public_key")
	peerJSON, _ := json.Marshal(primary)
	links, proxies, _ := buildSubscription(models.User{UUID: "uuid"}, primary, nil, "legacy-key", "192.0.2.1", "FreeGFW", []models.Link{{Server: models.JSON(peerJSON)}}, true)
	if !strings.Contains(links[0], "pbk=legacy-key") || proxies[0]["reality-opts"].(map[string]interface{})["public-key"] != "legacy-key" {
		t.Fatal("primary did not use supplied legacy public key")
	}
	if strings.Contains(links[1], "legacy-key") || proxies[1]["reality-opts"].(map[string]interface{})["public-key"] != "" {
		t.Fatal("peer inherited local primary key")
	}
}

func TestBuildSubscriptionClashOnlyPeerNameCollision(t *testing.T) {
	primary, secondary := subscriptionTestServers()
	peer := models.Link{Server: models.JSON(`{"type":"tuic","title":"FreeGFW IPv6","listen_port":443,"public_host":"peer.example"}`)}
	_, proxies, name := buildSubscription(models.User{UUID: "uuid"}, primary, secondary, "", "192.0.2.1", "FreeGFW", []models.Link{peer}, true)
	if name != "FreeGFW IPv6 (local)" || len(proxies) != 3 || proxies[1]["name"] != name {
		t.Fatalf("Clash-only peer collision not resolved: %q %v", name, proxies)
	}
}

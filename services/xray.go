package services

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"freegfw/models"

	"gorm.io/gorm"
)

// ============================================================================
// 1. DETACHED CONFIGURATION CANDIDATES
// ============================================================================

func (c *CoreService) buildXray(db *gorm.DB, server map[string]interface{}, tmpl *TemplateConfig, home homeReality, allowWarpFallback bool) error {
	secondary, _, err := buildHomeRealityServer(db, server, tmpl, home)
	if err != nil {
		return err
	}
	var users []models.User
	if err := db.Find(&users).Error; err != nil {
		return err
	}
	var links []models.Link
	if err := db.Where("last_sync_status = ?", "success").Find(&links).Error; err != nil {
		return err
	}
	limits := make(map[string]uint64)
	identities := make(map[uint]string, len(users))
	for _, user := range users {
		identities[user.ID] = user.Username
		if user.SpeedLimit > 0 {
			limits[user.Username] = user.SpeedLimit
			limits[user.UUID] = user.SpeedLimit
		}
	}
	primaryUsers := buildXrayLocalUsers(users, server)
	flow, _ := server["flow"].(string)
	for _, link := range links {
		var ids []string
		if err := json.Unmarshal(link.Users, &ids); err != nil {
			return fmt.Errorf("%w: invalid synchronized user data", InvalidConfig)
		}
		for _, id := range ids {
			user := map[string]interface{}{"id": id, "email": id}
			if flow != "" {
				user["flow"] = flow
			}
			primaryUsers = append(primaryUsers, user)
		}
	}
	primary, err := buildXrayInbound(db, "proxy", server, primaryUsers)
	if err != nil {
		return err
	}
	inbounds := []interface{}{primary}
	var publicHome map[string]interface{}
	if secondary != nil {
		inbound, err := buildXrayInbound(db, "home-v6", secondary, buildXrayLocalUsers(users, secondary))
		if err != nil {
			return err
		}
		inbound["listen"] = secondary["listen"]
		inbounds = append(inbounds, inbound)
		// Rendering is finished before redacting this separate snapshot. The
		// active subscription projection must never retain the private key.
		publicHome = secondary
		tls := publicHome["tls"].(map[string]interface{})
		delete(tls["reality"].(map[string]interface{}), "private_key")
	}
	outbounds, err := buildXrayOutbounds(db, allowWarpFallback && !home.Enabled)
	if err != nil {
		return err
	}
	config := map[string]interface{}{
		"log":   map[string]interface{}{"loglevel": "info"},
		"stats": map[string]interface{}{},
		"policy": map[string]interface{}{
			"levels": map[string]interface{}{
				"0": map[string]interface{}{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
					"handshake":         4,
					"connIdle":          300,
					"uplinkOnly":        2,
					"downlinkOnly":      5,
				},
			},
			"system": map[string]interface{}{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
	if hasOutboundTag(outbounds, outboundTagGoogle) {
		config["routing"] = buildXrayGoogleRouting()
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	c.ConfigContent = data
	c.UserLimits = limits
	c.xrayUsers = identities
	c.homeServer = publicHome
	return nil
}

func buildXrayLocalUsers(users []models.User, server map[string]interface{}) []map[string]interface{} {
	clients := make([]map[string]interface{}, 0, len(users))
	flow, _ := server["flow"].(string)
	for _, user := range users {
		client := map[string]interface{}{"id": user.UUID, "email": user.Username}
		if flow != "" {
			client["flow"] = flow
		}
		clients = append(clients, client)
	}
	return clients
}

func buildXrayInbound(db *gorm.DB, tag string, server map[string]interface{}, clients []map[string]interface{}) (map[string]interface{}, error) {
	tlsConfig, _ := server["tls"].(map[string]interface{})
	reality, _ := tlsConfig["reality"].(map[string]interface{})
	port, err := inboundPort(server)
	if err != nil {
		return nil, err
	}
	streamSettings := buildXrayTransportSettings(server)
	if reality["enabled"] == true {
		streamSettings["security"] = "reality"
		rSettings := map[string]interface{}{
			"show":        false,
			"dest":        "www.microsoft.com:443",
			"xver":        0,
			"serverNames": []string{"www.microsoft.com"},
		}
		if key, ok := reality["private_key"].(string); ok {
			rSettings["privateKey"] = key
		}
		switch ids := reality["short_id"].(type) {
		case []interface{}:
			shortIDs := make([]string, 0, len(ids))
			for _, id := range ids {
				value, ok := id.(string)
				if !ok {
					return nil, fmt.Errorf("%w: invalid REALITY short ID", InvalidConfig)
				}
				shortIDs = append(shortIDs, value)
			}
			rSettings["shortIds"] = shortIDs
		case []string:
			rSettings["shortIds"] = ids
		}
		if sni, ok := tlsConfig["server_name"].(string); ok {
			rSettings["serverNames"] = []string{sni}
		}
		if handshake, ok := reality["handshake"].(map[string]interface{}); ok {
			host := "www.microsoft.com"
			if value, ok := handshake["server"].(string); ok {
				host = value
			}
			handshakePort := 443
			switch value := handshake["server_port"].(type) {
			case float64:
				handshakePort = int(value)
			case int:
				handshakePort = value
			}
			rSettings["dest"] = net.JoinHostPort(host, strconv.Itoa(handshakePort))
		}
		streamSettings["realitySettings"] = rSettings
	} else if tlsConfig["enabled"] == true {
		certificate, err := buildServerTLS(db, &TemplateConfig{Server: server})
		if err != nil {
			return nil, err
		}
		streamSettings["security"] = "tls"
		streamSettings["tlsSettings"] = map[string]interface{}{
			"certificates": []interface{}{map[string]interface{}{
				"certificate": certificate["certificate"],
				"key":         certificate["key"],
			}},
		}
	} else {
		streamSettings["security"] = "none"
	}
	return map[string]interface{}{
		"tag":      tag,
		"port":     port,
		"protocol": "vless",
		"settings": map[string]interface{}{
			"clients":    clients,
			"decryption": "none",
		},
		"streamSettings": streamSettings,
	}, nil
}

// ============================================================================
// 2. SHARED OUTBOUNDS AND TRANSPORT
// ============================================================================

const (
	// outboundTagDirect labels the default outbound. The name predates WARP:
	// with WARP enabled it is the Cloudflare wireguard outbound, otherwise plain
	// freedom. Logs reading ">> direct" therefore do not prove a direct egress.
	outboundTagDirect = "direct"
	// outboundTagGoogle is a plain freedom outbound reserved for the Google
	// family; Google geolocates Cloudflare WARP egress IPs to mainland China,
	// which breaks region-gated services for every client of the panel.
	outboundTagGoogle = "google"
)

func buildXrayOutbounds(db *gorm.DB, allowWarpFallback bool) ([]interface{}, error) {
	value, err := inboundSetting(db, "warp_enabled")
	if err != nil {
		return nil, err
	}
	var enabled bool
	if len(value) != 0 && json.Unmarshal(value, &enabled) != nil {
		return nil, fmt.Errorf("%w: invalid WARP setting", InvalidConfig)
	}
	freedom := []interface{}{map[string]interface{}{"protocol": "freedom", "tag": outboundTagDirect}}
	if !enabled {
		return freedom, nil
	}
	value, err = inboundSetting(db, "warp_account")
	if err != nil {
		return nil, err
	}
	var account WarpAccount
	if len(value) != 0 && json.Unmarshal(value, &account) != nil {
		return nil, fmt.Errorf("%w: invalid WARP account", InvalidConfig)
	}
	if account.PrivateKey == "" {
		if allowWarpFallback {
			return freedom, nil
		}
		return nil, fmt.Errorf("%w: WARP account is unavailable", InvalidConfig)
	}
	return []interface{}{
		map[string]interface{}{
			"protocol": "wireguard",
			"tag":      outboundTagDirect,
			"settings": map[string]interface{}{
				"secretKey":      account.PrivateKey,
				"address":        []string{account.LocalAddressV4, account.LocalAddressV6},
				"domainStrategy": "ForceIPv4",
				"peers": []interface{}{map[string]interface{}{
					"publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
					// Use the known-good IPv4 peer to bypass Xray's endpoint resolver.
					"endpoint": "162.159.192.1:2408",
				}},
				"reserved": account.Reserved,
				"mtu":      1280,
			},
		},
		map[string]interface{}{"protocol": "freedom", "tag": outboundTagGoogle},
	}, nil
}

// googleDirectDomains is the suffix-matched family that must egress from the
// VPS itself. It covers search, accounts, Ads/CDN scripts, Play, Gmail, Drive,
// Gemini, NotebookLM, YouTube and its media CDN (googlevideo).
var googleDirectDomains = []string{
	"domain:google.com",
	"domain:google.com.hk",
	"domain:google.cn",
	"domain:googleapis.com",
	"domain:gstatic.com",
	"domain:googleusercontent.com",
	"domain:ggpht.com",
	"domain:googlevideo.com",
	"domain:youtube.com",
	"domain:youtube-nocookie.com",
	"domain:youtu.be",
	"domain:ytimg.com",
	"domain:gmail.com",
	"domain:googlemail.com",
	"domain:gvt1.com",
	"domain:gvt2.com",
	"domain:g.co",
	"domain:withgoogle.com",
	"domain:googleadservices.com",
	"domain:googlesyndication.com",
	"domain:googletagmanager.com",
	"domain:google-analytics.com",
	"domain:recaptcha.net",
}

// buildXrayGoogleRouting sends googleDirectDomains to the freedom outbound while
// every other destination keeps using the first outbound (WARP).
func buildXrayGoogleRouting() map[string]interface{} {
	return map[string]interface{}{
		"rules": []interface{}{map[string]interface{}{
			"type":        "field",
			"outboundTag": outboundTagGoogle,
			"domain":      googleDirectDomains,
		}},
	}
}

func hasOutboundTag(outbounds []interface{}, tag string) bool {
	for _, outbound := range outbounds {
		entry, ok := outbound.(map[string]interface{})
		if !ok {
			continue
		}
		if entry["tag"] == tag {
			return true
		}
	}
	return false
}

func buildXrayTransportSettings(server map[string]interface{}) map[string]interface{} {
	streamSettings := map[string]interface{}{
		"network": "tcp",
	}
	transport, _ := server["transport"].(map[string]interface{})
	if transport != nil {
		if t, ok := transport["type"].(string); ok {
			streamSettings["network"] = t
		}
	}

	network, _ := streamSettings["network"].(string)

	if network == "xhttp" {
		path := "/xhttp"
		if transport != nil {
			if p, ok := transport["path"].(string); ok {
				path = p
			}
		}
		streamSettings["xhttpSettings"] = map[string]interface{}{
			"path": path,
		}
	} else if network == "ws" {
		path := "/"
		wsSettings := map[string]interface{}{}
		if transport != nil {
			if p, ok := transport["path"].(string); ok && p != "" {
				path = p
			}
			if headers, ok := transport["headers"].(map[string]interface{}); ok && len(headers) > 0 {
				wsSettings["headers"] = headers
			}
		}
		wsSettings["path"] = path
		streamSettings["wsSettings"] = wsSettings
	}
	return streamSettings
}

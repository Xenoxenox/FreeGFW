/*
============================================================================
File Name    : inbound_plan.go
Description  : Transactional home REALITY settings and immutable inbound inputs.
Project Name : FreeGFW
Author       : FreeGFW contributors
Created On   : 2026-11-18
============================================================================
*/
package services

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"freegfw/models"

	"gorm.io/gorm"
)

// ============================================================================
// 1. PERSISTED SETTINGS
// ============================================================================

const homeRealitySettingKey = "home_reality_v1"
const defaultHomeRealityPort = 24443

// homeReality owns private persisted credentials; never serialize it to clients.
type homeReality struct {
	Enabled    bool   `json:"enabled"`
	ListenIPv6 string `json:"listen_ipv6"`
	ListenPort int    `json:"listen_port"`
	PrivateKey string `json:"private_key"`
	ShortID    string `json:"short_id"`
}

func inboundSetting(db *gorm.DB, key string) ([]byte, error) {
	var setting models.Setting
	if err := db.Where("key = ?", key).Limit(1).Find(&setting).Error; err != nil {
		return nil, err
	}
	return setting.Value, nil
}

func loadHomeReality(db *gorm.DB) (homeReality, error) {
	var home homeReality
	value, err := inboundSetting(db, homeRealitySettingKey)
	if err != nil {
		return home, err
	}
	if len(value) != 0 {
		if string(value) == "null" || json.Unmarshal(value, &home) != nil {
			return home, fmt.Errorf("%w: invalid home REALITY settings", InvalidConfig)
		}
	}
	return home, nil
}

func saveHomeReality(db *gorm.DB, home homeReality) error {
	value, err := json.Marshal(home)
	if err != nil {
		return err
	}
	var setting models.Setting
	if err := db.Where("key = ?", homeRealitySettingKey).Limit(1).Find(&setting).Error; err != nil {
		return err
	}
	setting.Key = homeRealitySettingKey
	setting.Value = value
	return db.Save(&setting).Error
}

func configureHomeReality(db *gorm.DB, enabled bool, address string, port int) (bool, error) {
	home, err := loadHomeReality(db)
	if err != nil {
		return false, err
	}
	old := home
	if !enabled {
		if !home.Enabled {
			return false, nil
		}
		home.Enabled = false
		return true, saveHomeReality(db, home)
	}
	if address != "" {
		home.ListenIPv6 = address
	}
	if port != 0 {
		home.ListenPort = port
	} else if home.ListenPort == 0 {
		home.ListenPort = defaultHomeRealityPort
	}
	home.Enabled = true
	if err := validateHomeAddress(&home); err != nil {
		return false, err
	}
	// Generate only an entirely absent credential pair. A broken saved pair must
	// be repaired deliberately rather than silently changing every client key.
	if home.PrivateKey == "" && home.ShortID == "" {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return false, err
		}
		shortID := make([]byte, 8)
		if _, err := rand.Read(shortID); err != nil {
			return false, err
		}
		home.PrivateKey = base64.RawURLEncoding.EncodeToString(key.Bytes())
		home.ShortID = hex.EncodeToString(shortID)
	}
	if _, err := homeRealityPublicKey(home); err != nil {
		return false, err
	}
	if old == home {
		return false, nil
	}
	return true, saveHomeReality(db, home)
}

// ============================================================================
// 2. BINDING AND CREDENTIAL VALIDATION
// ============================================================================

func normalizeHomeAddress(home *homeReality) error {
	address, err := netip.ParseAddr(home.ListenIPv6)
	if err != nil || !address.Is6() || address.Is4In6() || address.Zone() != "" || !netip.MustParsePrefix("2000::/3").Contains(address) {
		return fmt.Errorf("%w: a global IPv6 literal is required", InvalidConfig)
	}
	if home.ListenPort < 1 || home.ListenPort > 65535 {
		return fmt.Errorf("%w: invalid home REALITY port", InvalidConfig)
	}
	home.ListenIPv6 = address.String()
	return nil
}

func validateHomeAddress(home *homeReality) error {
	if err := normalizeHomeAddress(home); err != nil {
		return err
	}
	address, _ := netip.ParseAddr(home.ListenIPv6)
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return fmt.Errorf("cannot inspect local IPv6 addresses")
	}
	for _, local := range addresses {
		prefix, err := netip.ParsePrefix(local.String())
		if err == nil && prefix.Addr() == address {
			home.ListenIPv6 = address.String()
			return nil
		}
	}
	return fmt.Errorf("%w: IPv6 address is not assigned locally", InvalidConfig)
}

func homeRealityPublicKey(home homeReality) (string, error) {
	bytes, err := base64.RawURLEncoding.DecodeString(home.PrivateKey)
	if err != nil || len(bytes) != 32 || base64.RawURLEncoding.EncodeToString(bytes) != home.PrivateKey {
		return "", fmt.Errorf("%w: invalid home REALITY credentials", InvalidConfig)
	}
	key, err := ecdh.X25519().NewPrivateKey(bytes)
	if err != nil {
		return "", fmt.Errorf("%w: invalid home REALITY credentials", InvalidConfig)
	}
	shortID, err := hex.DecodeString(home.ShortID)
	if err != nil || len(shortID) != 8 || hex.EncodeToString(shortID) != home.ShortID {
		return "", fmt.Errorf("%w: invalid home REALITY credentials", InvalidConfig)
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func inboundPort(server map[string]interface{}) (int, error) {
	value, exists := server["listen_port"]
	if !exists {
		return 443, nil
	}
	var port int
	switch value := value.(type) {
	case float64:
		port = int(value)
		if float64(port) != value {
			return 0, fmt.Errorf("%w: invalid inbound port", InvalidConfig)
		}
	case int:
		port = value
	default:
		return 0, fmt.Errorf("%w: invalid inbound port", InvalidConfig)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("%w: invalid inbound port", InvalidConfig)
	}
	return port, nil
}

// ============================================================================
// 3. SECONDARY INBOUND AND CERTIFICATE INPUTS
// ============================================================================

func buildHomeRealityServer(db *gorm.DB, primary map[string]interface{}, tmpl *TemplateConfig, home homeReality) (map[string]interface{}, string, error) {
	if !home.Enabled {
		return nil, "", nil
	}
	value, err := inboundSetting(db, "template")
	if err != nil {
		return nil, "", err
	}
	var slug string
	if err := json.Unmarshal(value, &slug); err != nil {
		slug = string(value)
	}
	tls, _ := primary["tls"].(map[string]interface{})
	reality, _ := tls["reality"].(map[string]interface{})
	transport, _ := primary["transport"].(map[string]interface{})
	coreName := ""
	if tmpl != nil {
		coreName, _ = tmpl.Core.(string)
	}
	if slug != "vless+ws+tls+cf" || coreName != "xray" || primary["type"] != "vless" || transport["type"] != "ws" || tls["enabled"] != true || reality["enabled"] == true {
		return nil, "", fmt.Errorf("%w: home REALITY requires the Cloudflare VLESS WS TLS template", ConfigConflict)
	}
	// Requests validate local ownership before persistence. On subsequent builds,
	// Xray's explicit bind detects an address removed since that validation.
	if err := normalizeHomeAddress(&home); err != nil {
		return nil, "", err
	}
	primaryPort, err := inboundPort(primary)
	if err != nil {
		return nil, "", err
	}
	panelPort := 8080
	if value := os.Getenv("PORT"); value != "" {
		panelPort, err = strconv.Atoi(value)
		if err != nil {
			return nil, "", fmt.Errorf("%w: invalid panel port", ConfigConflict)
		}
	}
	if home.ListenPort == primaryPort || home.ListenPort == panelPort {
		return nil, "", fmt.Errorf("%w: home REALITY port conflicts with an existing listener", ConfigConflict)
	}
	publicKey, err := homeRealityPublicKey(home)
	if err != nil {
		return nil, "", err
	}
	// The preset supplies only camouflage defaults; never initialize it or copy
	// its users, keys, or listener over the existing primary configuration.
	preset, err := loadTemplate(db, "vless+tcp+reality+vision")
	if err != nil {
		return nil, "", err
	}
	server := preset.Server
	server["listen"] = home.ListenIPv6
	server["listen_port"] = home.ListenPort
	server["public_host"] = home.ListenIPv6
	server["type"] = "vless"
	server["flow"] = "xtls-rprx-vision"
	server["transport"] = map[string]interface{}{"type": "tcp"}
	homeTLS, _ := server["tls"].(map[string]interface{})
	homeKeys, _ := homeTLS["reality"].(map[string]interface{})
	if homeTLS == nil || homeKeys == nil || homeTLS["enabled"] != true || homeKeys["enabled"] != true {
		return nil, "", fmt.Errorf("%w: invalid home REALITY preset", InvalidConfig)
	}
	homeKeys["private_key"] = home.PrivateKey
	homeKeys["public_key"] = publicKey
	homeKeys["short_id"] = []interface{}{home.ShortID}
	return server, publicKey, nil
}

func buildServerTLS(db *gorm.DB, tmpl *TemplateConfig) (map[string]interface{}, error) {
	tls, _ := tmpl.Server["tls"].(map[string]interface{})
	reality, _ := tls["reality"].(map[string]interface{})
	if tls["enabled"] != true || reality["enabled"] == true {
		return nil, nil
	}
	certificate, err := os.ReadFile("data/certificate.crt")
	if err != nil {
		return nil, fmt.Errorf("cannot read TLS certificate")
	}
	key, err := os.ReadFile("data/private.key")
	if err != nil {
		return nil, fmt.Errorf("cannot read TLS private key")
	}
	name, _ := tls["server_name"].(string)
	if name == "" {
		for _, setting := range []string{"letsencrypt_domain", "ip"} {
			value, err := inboundSetting(db, setting)
			if err != nil {
				return nil, err
			}
			if len(value) != 0 && json.Unmarshal(value, &name) != nil {
				return nil, fmt.Errorf("%w: invalid TLS identity setting", InvalidConfig)
			}
			if name != "" {
				break
			}
		}
	}
	return map[string]interface{}{
		"enabled":     true,
		"server_name": name,
		"certificate": strings.Split(string(certificate), "\n"),
		"key":         strings.Split(string(key), "\n"),
	}, nil
}

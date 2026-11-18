/*
============================================================================
File Name    : inbound_plan_test.go
Description  : Rendering, credential persistence, and transactional input tests.
Project Name : FreeGFW
Author       : FreeGFW contributors
Created On   : 2026-11-18
============================================================================
*/
package services

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"freegfw/models"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// ============================================================================
// 1. ISOLATED RENDERING INPUTS
// ============================================================================

func inboundTestDB(t *testing.T) (*gorm.DB, *TemplateConfig) {
	t.Helper()
	root := t.TempDir()
	t.Chdir(root)
	if err := os.Mkdir("data", 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"certificate.crt": "test certificate\n", "private.key": "test private key\n"} {
		if err := os.WriteFile(filepath.Join("data", name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := gorm.Open(sqlite.Open(filepath.Join(root, "render.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	connection, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	connection.SetMaxOpenConns(1)
	t.Cleanup(func() { connection.Close() })
	if err := db.AutoMigrate(&models.Setting{}, &models.Template{}, &models.User{}, &models.Link{}); err != nil {
		t.Fatal(err)
	}
	for _, slug := range []string{"vless+ws+tls+cf", "vless+tcp+reality+vision"} {
		content, err := templateFS.ReadFile("templates/" + slug + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.Template{Slug: slug, Content: content}).Error; err != nil {
			t.Fatal(err)
		}
	}
	inboundTestSetting(t, db, "template", "vless+ws+tls+cf")
	for _, user := range []models.User{
		{Username: "alice", UUID: "5a2131af-f984-44c9-8edd-7289060eb041", SpeedLimit: 7},
		{Username: "bob", UUID: "502522f8-00d6-4a53-8297-6a7d79c0a410"},
	} {
		if err := db.Create(&user).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Create(&models.Link{LastSyncStatus: "success", Users: models.JSON(`["9c81a632-89d6-497f-b647-16e5dcc6b749"]`)}).Error; err != nil {
		t.Fatal(err)
	}
	tmpl, err := loadTemplate(db, "vless+ws+tls+cf")
	if err != nil {
		t.Fatal(err)
	}
	return db, tmpl
}

func inboundTestSetting(t *testing.T, db *gorm.DB, key string, value interface{}) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var setting models.Setting
	if err := db.Where("key = ?", key).Limit(1).Find(&setting).Error; err != nil {
		t.Fatal(err)
	}
	setting.Key = key
	setting.Value = data
	if err := db.Save(&setting).Error; err != nil {
		t.Fatal(err)
	}
}

func inboundTestHome(t *testing.T) homeReality {
	t.Helper()
	key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return homeReality{
		Enabled:    true,
		ListenIPv6: "2001:db8::2",
		ListenPort: defaultHomeRealityPort,
		PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()),
		ShortID:    "0123456789abcdef",
	}
}

func inboundTestConfig(t *testing.T, candidate *CoreService) map[string]interface{} {
	t.Helper()
	var config map[string]interface{}
	if err := json.Unmarshal(candidate.ConfigContent, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

// ============================================================================
// 2. SINGLE AND DUAL INBOUND RENDERING
// ============================================================================

func TestBuildXrayDefaultDisabledPreservesPrimary(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	home, err := loadHomeReality(db)
	if err != nil || home.Enabled {
		t.Fatalf("absent home setting must be disabled: %v", err)
	}
	candidate := &CoreService{}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, home, true); err != nil {
		t.Fatal(err)
	}
	config := inboundTestConfig(t, candidate)
	inbounds := config["inbounds"].([]interface{})
	if len(inbounds) != 1 || candidate.homeServer != nil {
		t.Fatalf("disabled configuration produced a secondary inbound")
	}
	primary := inbounds[0].(map[string]interface{})
	if _, exists := primary["listen"]; exists {
		t.Fatal("primary acquired a new explicit bind address")
	}
	if primary["tag"] != "proxy" || primary["port"] != float64(443) {
		t.Fatalf("primary listener changed: %v", primary)
	}
	stream := primary["streamSettings"].(map[string]interface{})
	if stream["network"] != "ws" || stream["security"] != "tls" || stream["wsSettings"].(map[string]interface{})["path"] != "/ws" {
		t.Fatalf("primary transport changed: %v", stream)
	}
	clients := primary["settings"].(map[string]interface{})["clients"].([]interface{})
	if len(clients) != 3 {
		t.Fatalf("primary lost local or synchronized credentials: %v", clients)
	}
	for _, value := range clients {
		if _, exists := value.(map[string]interface{})["flow"]; exists {
			t.Fatal("Cloudflare users must not have Vision flow")
		}
	}
}

func TestBuildXrayDualSharesIdentityAndExcludesPeers(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	home := inboundTestHome(t)
	candidate := &CoreService{}
	before, err := json.Marshal(tmpl.Server)
	if err != nil {
		t.Fatal(err)
	}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, home, false); err != nil {
		t.Fatal(err)
	}
	config := inboundTestConfig(t, candidate)
	inbounds := config["inbounds"].([]interface{})
	if len(inbounds) != 2 {
		t.Fatalf("expected two inbounds, got %d", len(inbounds))
	}
	primary := inbounds[0].(map[string]interface{})
	secondary := inbounds[1].(map[string]interface{})
	if secondary["tag"] != "home-v6" || secondary["listen"] != home.ListenIPv6 || secondary["port"] != float64(home.ListenPort) {
		t.Fatalf("incorrect explicit home listener: %v", secondary)
	}
	mainClients := primary["settings"].(map[string]interface{})["clients"].([]interface{})
	homeClients := secondary["settings"].(map[string]interface{})["clients"].([]interface{})
	if len(mainClients) != 3 || len(homeClients) != 2 {
		t.Fatal("peer credentials were lost or exposed to the home listener")
	}
	for i, value := range homeClients {
		user := value.(map[string]interface{})
		mainUser := mainClients[i].(map[string]interface{})
		if user["id"] != mainUser["id"] || user["email"] != mainUser["email"] || user["flow"] != "xtls-rprx-vision" {
			t.Fatalf("dual inbound user identity diverged: %v / %v", user, mainUser)
		}
		if _, exists := mainUser["flow"]; exists {
			t.Fatal("primary unexpectedly has a Vision flow")
		}
	}
	stream := secondary["streamSettings"].(map[string]interface{})
	if stream["network"] != "tcp" || stream["security"] != "reality" {
		t.Fatalf("wrong home transport: %v", stream)
	}
	keys := stream["realitySettings"].(map[string]interface{})
	if keys["privateKey"] != home.PrivateKey || keys["dest"] != "www.microsoft.com:443" {
		t.Fatal("home REALITY credentials or camouflage target changed")
	}
	public := candidate.homeServer["tls"].(map[string]interface{})["reality"].(map[string]interface{})
	if _, exists := public["private_key"]; exists {
		t.Fatal("private key leaked into subscription projection")
	}
	publicKey, err := homeRealityPublicKey(home)
	if err != nil || public["public_key"] != publicKey {
		t.Fatalf("wrong public key projection: %v", err)
	}
	if len(candidate.UserLimits) != 2 || candidate.UserLimits["alice"] != 7 || candidate.UserLimits["5a2131af-f984-44c9-8edd-7289060eb041"] != 7 {
		t.Fatalf("expected one identity-based limit map: %v", candidate.UserLimits)
	}
	if len(candidate.xrayUsers) != 2 || candidate.xrayUsers[1] != "alice" {
		t.Fatalf("missing committed accounting identities: %v", candidate.xrayUsers)
	}
	after, err := json.Marshal(tmpl.Server)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("candidate building mutated primary server settings")
	}
	if len(config["outbounds"].([]interface{})) != 1 {
		t.Fatal("outbounds were duplicated per inbound")
	}
}

func TestBuildXrayUsesTransactionForUsers(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	rollback := errors.New("roll back fixture")
	candidate := &CoreService{}
	err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.User{}).Where("username = ?", "alice").Update("username", "renamed").Error; err != nil {
			return err
		}
		if err := candidate.buildXray(tx, tmpl.Server, tmpl, homeReality{}, true); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if candidate.UserLimits["renamed"] != 7 || candidate.xrayUsers[1] != "renamed" {
		t.Fatal("renderer ignored uncommitted transaction inputs")
	}
	var user models.User
	if err := db.First(&user, 1).Error; err != nil || user.Username != "alice" {
		t.Fatalf("fixture rollback failed: %v", err)
	}
}

// ============================================================================
// 3. INVALID SETTINGS AND NO NETWORK FALLBACK
// ============================================================================

func TestHomeRealityRejectsConflictsAndInvalidCredentials(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	t.Setenv("PORT", "8443")
	for _, port := range []int{443, 8443} {
		home := inboundTestHome(t)
		home.ListenPort = port
		if _, _, err := buildHomeRealityServer(db, tmpl.Server, tmpl, home); !errors.Is(err, ConfigConflict) {
			t.Fatalf("port %d should conflict: %v", port, err)
		}
	}
	home := inboundTestHome(t)
	home.PrivateKey = "broken-private-key"
	if _, _, err := buildHomeRealityServer(db, tmpl.Server, tmpl, home); !errors.Is(err, InvalidConfig) {
		t.Fatalf("invalid credentials accepted: %v", err)
	}
	home.Enabled = false
	if server, _, err := buildHomeRealityServer(db, tmpl.Server, tmpl, home); err != nil || server != nil {
		t.Fatalf("disabled invalid credentials prevented primary-only build: %v", err)
	}
	home = inboundTestHome(t)
	inboundTestSetting(t, db, "template", "vless+tcp+reality+vision")
	if _, _, err := buildHomeRealityServer(db, tmpl.Server, tmpl, home); !errors.Is(err, ConfigConflict) {
		t.Fatalf("unsupported primary accepted: %v", err)
	}
}

func TestHomeRealityDisablePreservesKeysAndSurfacesDBErrors(t *testing.T) {
	db, _ := inboundTestDB(t)
	home := inboundTestHome(t)
	home.PrivateKey = "invalid-but-retained"
	if err := saveHomeReality(db, home); err != nil {
		t.Fatal(err)
	}
	changed, err := configureHomeReality(db, false, "", 0)
	if err != nil || !changed {
		t.Fatalf("disable must tolerate invalid credentials: %v", err)
	}
	got, err := loadHomeReality(db)
	home.Enabled = false
	if err != nil || !reflect.DeepEqual(got, home) {
		t.Fatalf("disable replaced saved settings: %v", err)
	}
	changed, err = configureHomeReality(db, false, "", 0)
	if err != nil || changed {
		t.Fatalf("repeated disable should be a no-op: %v", err)
	}
	if err := db.Migrator().DropTable(&models.Setting{}); err != nil {
		t.Fatal(err)
	}
	if _, err := configureHomeReality(db, false, "", 0); err == nil {
		t.Fatal("disable swallowed a database error")
	}
}

func TestHomeRealityAddressValidation(t *testing.T) {
	for _, address := range []string{"", "::", "::1", "192.0.2.1", "::ffff:192.0.2.1", "fe80::1", "fd00::1", "2001:db8::2%eth0", "[2001:db8::2]"} {
		home := homeReality{ListenIPv6: address, ListenPort: defaultHomeRealityPort}
		if err := normalizeHomeAddress(&home); !errors.Is(err, InvalidConfig) {
			t.Fatalf("accepted non-global IPv6 literal %q: %v", address, err)
		}
	}
	home := homeReality{ListenIPv6: "2001:0db8:0000:0000:0000:0000:0000:0002", ListenPort: defaultHomeRealityPort}
	if err := normalizeHomeAddress(&home); err != nil || home.ListenIPv6 != "2001:db8::2" {
		t.Fatalf("IPv6 canonicalization failed: %v", err)
	}
	for _, port := range []int{-1, 0, 65536} {
		home.ListenPort = port
		if err := normalizeHomeAddress(&home); !errors.Is(err, InvalidConfig) {
			t.Fatalf("accepted invalid port %d: %v", port, err)
		}
	}
}

func TestBuildXrayWarpRequiresSavedAccountForDual(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	inboundTestSetting(t, db, "warp_enabled", true)
	candidate := &CoreService{}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, inboundTestHome(t), true); !errors.Is(err, InvalidConfig) {
		t.Fatalf("dual inbound must not register or bypass WARP: %v", err)
	}
	if candidate.ConfigContent != nil || candidate.homeServer != nil {
		t.Fatal("failed build published a partial candidate")
	}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, homeReality{}, true); err != nil {
		t.Fatalf("legacy primary-only WARP fallback failed: %v", err)
	}
	config := inboundTestConfig(t, candidate)
	outbound := config["outbounds"].([]interface{})[0].(map[string]interface{})
	if outbound["protocol"] != "freedom" {
		t.Fatal("missing WARP account should use the existing primary-only fallback")
	}
	inboundTestSetting(t, db, "warp_account", WarpAccount{PrivateKey: "saved-key", LocalAddressV4: "172.16.0.2/32", LocalAddressV6: "2606:4700::2/128", Reserved: []int{1, 2, 3}})
	if err := candidate.buildXray(db, tmpl.Server, tmpl, inboundTestHome(t), false); err != nil {
		t.Fatal(err)
	}
	config = inboundTestConfig(t, candidate)
	outbound = config["outbounds"].([]interface{})[0].(map[string]interface{})
	if outbound["protocol"] != "wireguard" || outbound["settings"].(map[string]interface{})["secretKey"] != "saved-key" {
		t.Fatal("saved WARP account was not reused")
	}
}

func TestBuildXrayFailsClosedOnMissingCertificateAndMalformedPeer(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	candidate := &CoreService{}
	if err := db.Model(&models.Link{}).Where("last_sync_status = ?", "success").Update("users", models.JSON(`not-json`)).Error; err != nil {
		t.Fatal(err)
	}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, homeReality{}, true); !errors.Is(err, InvalidConfig) {
		t.Fatalf("malformed peer credentials were ignored: %v", err)
	}
	if err := db.Where("last_sync_status = ?", "success").Delete(&models.Link{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := os.Remove("data/certificate.crt"); err != nil {
		t.Fatal(err)
	}
	if err := candidate.buildXray(db, tmpl.Server, tmpl, homeReality{}, true); err == nil {
		t.Fatal("missing certificate did not stop candidate construction")
	}
	if candidate.ConfigContent != nil {
		t.Fatal("failed rendering wrote candidate configuration")
	}
}

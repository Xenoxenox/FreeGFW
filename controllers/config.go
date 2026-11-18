package controllers

import (
	"encoding/json"
	"errors"
	"freegfw/database"
	"freegfw/models"
	"freegfw/services"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ============================================================================
// 1. GENERAL CONFIGURATION
// ============================================================================

func GetConfigs(c *gin.Context) {
	var serverSettings models.Setting
	database.DB.Where("key = ?", "server").Limit(1).Find(&serverSettings)

	var titleSettings models.Setting
	database.DB.Where("key = ?", "title").Limit(1).Find(&titleSettings)
	title := "FreeGFW"
	if len(titleSettings.Value) > 0 {
		json.Unmarshal(titleSettings.Value, &title)
	}

	var ipSettings models.Setting
	database.DB.Where("key = ?", "ip").Limit(1).Find(&ipSettings)
	var ip string
	if len(ipSettings.Value) > 0 {
		json.Unmarshal(ipSettings.Value, &ip)
	}

	var ipv6Settings models.Setting
	database.DB.Where("key = ?", "ipv6").Limit(1).Find(&ipv6Settings)
	var ipv6 string
	if len(ipv6Settings.Value) > 0 {
		json.Unmarshal(ipv6Settings.Value, &ipv6)
	}

	var passSettings models.Setting
	database.DB.Where("key = ?", "password").Limit(1).Find(&passSettings)
	hasPassword := len(passSettings.Value) > 0

	var sslSettings models.Setting
	database.DB.Where("key = ?", "letsencrypt_domain").Limit(1).Find(&sslSettings)
	ssl := len(sslSettings.Value) > 0

	core := services.NewCoreService()

	// serverSettings.Value is RawMessage (text/string in DB), we might need to unmarshal to object if frontend expects object
	var serverObj interface{}
	if len(serverSettings.Value) > 0 {
		json.Unmarshal(serverSettings.Value, &serverObj)
	}

	var warpEnabledSettings models.Setting
	database.DB.Where("key = ?", "warp_enabled").Limit(1).Find(&warpEnabledSettings)
	warpEnabled := false
	if len(warpEnabledSettings.Value) > 0 {
		json.Unmarshal(warpEnabledSettings.Value, &warpEnabled)
	}

	homeReality, applyState, err := core.HomeReality()
	if err != nil {
		applyState = "degraded"
	}

	c.JSON(http.StatusOK, gin.H{
		"server":       serverObj,
		"title":        title,
		"inited":       len(serverSettings.Value) > 0,
		"running":      core.IsRunning(),
		"ip":           ip,
		"ipv6":         ipv6,
		"has_password": hasPassword,
		"ssl":          ssl,
		"warp_enabled": warpEnabled,
		"home_reality": homeReality,
		"apply_state":  applyState,
	})
}

func UpdateConfig(c *gin.Context) {
	var payload map[string]interface{}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	allowed := []string{"username", "password", "title", "warp_enabled"}
	for _, key := range allowed {
		if val, ok := payload[key]; ok {
			jsonVal, _ := json.Marshal(val) // Handle null/empty logic
			var s models.Setting
			if database.DB.Where("key = ?", key).Limit(1).Find(&s).RowsAffected == 0 {
				s = models.Setting{Key: key}
			}
			if val == nil || val == "" {
				s.Value = nil
			} else {
				s.Value = models.JSON(jsonVal)
			}
			database.DB.Save(&s)
		}
	}

	c.JSON(http.StatusOK, gin.H{"success": true})
}

// ============================================================================
// 2. IPV6 DIRECT CONNECTION SETTINGS
// ============================================================================

// UpdateHomeReality applies only the IPv6 direct connection settings from c.
// It returns public status on success or a sanitized HTTP error with recovery state.
func UpdateHomeReality(c *gin.Context) {
	var credentials []models.Setting
	if err := database.DB.Where("key IN ?", []string{"username", "password"}).Find(&credentials).Error; err != nil {
		writeHomeRealityError(c, err)
		return
	}
	values := make(map[string]string, 2)
	for _, setting := range credentials {
		var value string
		if json.Unmarshal(setting.Value, &value) == nil {
			values[setting.Key] = value
		}
	}
	if values["username"] == "" || values["password"] == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "Configure management credentials before changing this connection.", "restored": true})
		return
	}

	enabled, address, port, err := readHomeRealityRequest(c.Request.Body)
	if err != nil {
		writeHomeRealityError(c, services.InvalidConfig)
		return
	}
	core := services.NewCoreService()
	if err := core.SetHomeReality(enabled, address, port); err != nil {
		writeHomeRealityError(c, err)
		return
	}
	status, state, err := core.HomeReality()
	if err != nil {
		writeHomeRealityError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"home_reality": status, "apply_state": state})
}

func readHomeRealityRequest(body io.Reader) (bool, string, int, error) {
	decoder := json.NewDecoder(body)
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false, "", 0, services.InvalidConfig
	}
	seen := make(map[string]bool, 3)
	var enabled bool
	var address string
	var port int
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false, "", 0, services.InvalidConfig
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || string(value) == "null" {
			return false, "", 0, services.InvalidConfig
		}
		switch key {
		case "enabled":
			err = json.Unmarshal(value, &enabled)
		case "listen_ipv6":
			err = json.Unmarshal(value, &address)
		case "listen_port":
			err = json.Unmarshal(value, &port)
		default:
			return false, "", 0, services.InvalidConfig
		}
		if err != nil {
			return false, "", 0, services.InvalidConfig
		}
	}
	if _, err := decoder.Token(); err != nil {
		return false, "", 0, services.InvalidConfig
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF || !seen["enabled"] {
		return false, "", 0, services.InvalidConfig
	}
	if !enabled {
		if len(seen) != 1 {
			return false, "", 0, services.InvalidConfig
		}
		return false, "", 0, nil
	}
	if address == "" || (seen["listen_port"] && (port < 1 || port > 65535)) {
		return false, "", 0, services.InvalidConfig
	}
	return true, address, port, nil
}

func writeHomeRealityError(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	message := "Unable to apply the IPv6 direct connection settings."
	switch {
	case errors.Is(err, services.InvalidConfig):
		status = http.StatusBadRequest
		message = "Invalid IPv6 direct connection settings."
	case errors.Is(err, services.ConfigConflict):
		status = http.StatusConflict
		message = "The primary template or requested port conflicts with this connection."
	}
	restored := true
	var applyError *services.ApplyError
	if errors.As(err, &applyError) {
		restored = applyError.Restored
	}
	c.JSON(status, gin.H{"error": message, "restored": restored})
}

// ============================================================================
// 3. INSTANCE ADMINISTRATION
// ============================================================================

func ReloadConfig(c *gin.Context) {
	core := services.NewCoreService()
	if err := core.Reload(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Unable to reload the proxy configuration."})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

func ResetConfig(c *gin.Context) {
	err := services.NewCoreService().ApplyChange(func(tx *gorm.DB) error {
		if err := tx.Where("key NOT IN ?", []string{"letsencrypt_domain", "letsencrypt_email", "letsencrypt_updated_at"}).Delete(&models.Setting{}).Error; err != nil {
			return err
		}
		return tx.Exec("DELETE FROM users").Error
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Unable to reset the proxy configuration."})
		return
	}
	c.JSON(http.StatusOK, gin.H{"success": true})
}

func SetTitle(c *gin.Context) {
	var payload struct {
		Title string `json:"title"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var s models.Setting
	if database.DB.Where("key = ?", "title").Limit(1).Find(&s).RowsAffected == 0 {
		s = models.Setting{Key: "title"}
	}
	val, _ := json.Marshal(payload.Title)
	s.Value = models.JSON(val)
	database.DB.Save(&s)

	c.JSON(http.StatusOK, gin.H{"success": true})
}

/*
File Name    : apply.go
Description  : Serializes persisted configuration changes and listener replacement.
Project Name : FreeGFW
*/

package services

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"syscall"

	"freegfw/database"
	"freegfw/models"

	xray "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"gorm.io/gorm"
)

var (
	// InvalidConfig indicates that submitted configuration cannot be used.
	InvalidConfig = errors.New("invalid configuration")
	// ConfigConflict indicates an incompatible main inbound or an occupied port.
	ConfigConflict = errors.New("configuration conflicts with an existing service")
	// ErrUnavailable means the committed subscription has no running local core.
	ErrUnavailable = errors.New("proxy service unavailable")
	errUnchanged   = errors.New("configuration unchanged")
)

// ApplyError describes a failed apply and whether the previous service is still available.
type ApplyError struct {
	Restored bool
	cause    error
}

func (e *ApplyError) Error() string { return "could not apply configuration" }
func (e *ApplyError) Unwrap() error { return e.cause }

type startError struct{ cause error }

func (e *startError) Error() string { return "could not start proxy core" }
func (e *startError) Unwrap() error { return e.cause }

// HomeRealityStatus is the management view of the saved and effective IPv6 listener.
// It intentionally excludes key material.
type HomeRealityStatus struct {
	Enabled    bool   `json:"enabled"`
	Active     bool   `json:"active"`
	ListenIPv6 string `json:"listen_ipv6"`
	ListenPort int    `json:"listen_port"`
}

// ============================================================================
// 1. MANAGEMENT AND SUBSCRIPTION
// ============================================================================

// HomeReality returns public settings and the apply state, or an error reading SQLite.
func (c *CoreService) HomeReality() (HomeRealityStatus, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	home, err := loadHomeReality(database.DB)
	state := "ready"
	if c.degraded || (home.Enabled && c.homeServer == nil) {
		state = "degraded"
	}
	return HomeRealityStatus{home.Enabled, c.homeServer != nil, home.ListenIPv6, home.ListenPort}, state, err
}

// SetHomeReality saves an IPv6 listener only after it can start. Port zero uses
// the saved or default port. Disabling retains the key and address.
func (c *CoreService) SetHomeReality(enabled bool, address string, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyLocked(func(tx *gorm.DB) error {
		changed, err := configureHomeReality(tx, enabled, address, port)
		if err == nil && !changed && (!enabled || c.homeServer != nil) {
			return errUnchanged
		}
		return err
	}, false)
}

// SubscriptionView holds the publication barrier while read consumes the active
// node descriptors and reads committed subscription rows. Maps are read-only.
// ErrUnavailable means startup or recovery failed.
func (c *CoreService) SubscriptionView(read func(primary, secondary map[string]interface{}, publicKey string) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.degraded && c.primaryServer == nil {
		return ErrUnavailable
	}
	return read(c.primaryServer, c.homeServer, c.publicKey)
}

// ApplyChange applies change against SQLite and publishes the corresponding
// listeners only on commit. The callback must use tx, not the global connection.
func (c *CoreService) ApplyChange(change func(tx *gorm.DB) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applyLocked(change, false)
}

// Reload reconciles the listeners with persisted settings, restoring the old
// listeners if the new configuration cannot start.
func (c *CoreService) Reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prepareLegacyWarp()
	return c.applyLocked(nil, false)
}

// Boot starts the committed configuration. If only the optional listener fails,
// it starts the main listener and keeps the saved optional settings for repair.
func (c *CoreService) Boot() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	prepareLegacyWarp()
	err := c.applyLocked(nil, false)
	if err == nil {
		return nil
	}
	home, loadErr := loadHomeReality(database.DB)
	if loadErr != nil || home.Enabled {
		if c.applyLocked(nil, true) == nil {
			c.degraded = true
			return err
		}
	}
	c.degraded = true
	return err
}

// Keep the legacy WARP setup outside the one-connection apply transaction.
// A dual-inbound candidate never creates or changes its egress account.
func prepareLegacyWarp() {
	db := database.DB
	home, err := loadHomeReality(db)
	if err != nil || home.Enabled {
		return
	}
	value, err := inboundSetting(db, "warp_enabled")
	var enabled bool
	if err != nil || json.Unmarshal(value, &enabled) != nil || !enabled {
		return
	}
	var setting models.Setting
	if err := db.Where("key = ?", "warp_account").Limit(1).Find(&setting).Error; err != nil {
		return
	}
	var saved WarpAccount
	if len(setting.Value) != 0 && json.Unmarshal(setting.Value, &saved) == nil && saved.PrivateKey != "" {
		return
	}
	account, err := RegisterWarp()
	if err != nil {
		log.Println("[Core] WARP registration failed")
		return
	}
	value, err = json.Marshal(account)
	if err == nil {
		setting.Key, setting.Value = "warp_account", value
		err = db.Save(&setting).Error
	}
	if err != nil {
		log.Println("[Core] WARP account could not be saved")
	}
}

// ============================================================================
// 2. PREPARE, APPLY, COMMIT, PUBLISH
// ============================================================================

func (c *CoreService) applyLocked(change func(*gorm.DB) error, primaryOnly bool) error {
	if err := c.flushXrayLocked(); err != nil {
		return &ApplyError{Restored: c.primaryServer != nil, cause: err}
	}
	var candidate *CoreService
	var previousConfig *xray.Config
	var applied []vlessAddition
	switched := false
	err := database.DB.Transaction(func(tx *gorm.DB) error {
		if change != nil {
			if err := change(tx); err != nil {
				return err
			}
		}
		var err error
		candidate, err = buildCandidate(tx, primaryOnly)
		if err != nil {
			return err
		}
		if c.primaryServer != nil && c.CurrentEngine == candidate.CurrentEngine && bytes.Equal(c.ConfigContent, candidate.ConfigContent) && maps.Equal(c.UserLimits, candidate.UserLimits) {
			return nil
		}
		prepared, err := candidate.prepareXray()
		if err != nil {
			return err
		}
		previousConfig, err = c.prepareXray()
		if err != nil {
			return err
		}
		if change != nil {
			additions, err := planVLESSAdditions(c.xrayInstance, previousConfig, prepared)
			if err != nil {
				return err
			}
			if len(additions) != 0 {
				for _, entry := range additions {
					if err := entry.manager.AddUser(context.Background(), entry.user); err != nil {
						return err
					}
					applied = append(applied, entry)
				}
				return nil
			}
		}
		switched = true
		c.killLocked(false)
		return candidate.startPrepared(prepared)
	})
	if errors.Is(err, errUnchanged) {
		return nil
	}
	if err != nil {
		restored := c.primaryServer != nil
		if len(applied) != 0 && undoVLESSAdditions(applied) != nil {
			// Rebuild the committed configuration if the live rollback failed.
			c.killLocked(false)
			switched = true
		}
		if switched {
			candidate.killLocked(false)
			if recoveryErr := c.startPrepared(previousConfig); recoveryErr != nil {
				c.killLocked(true)
				c.degraded = true
				restored = false
				log.Println("[Core] failed to restore the previous listeners")
			}
			c.traffic = nil
		}
		if errors.Is(err, syscall.EADDRINUSE) {
			err = ConfigConflict
		}
		return &ApplyError{Restored: restored, cause: err}
	}
	if switched {
		c.install(candidate)
	} else {
		if len(applied) != 0 {
			c.ConfigContent, c.UserLimits, c.xrayUsers = candidate.ConfigContent, candidate.UserLimits, candidate.xrayUsers
			c.tracker.UpdateLimits(c.UserLimits)
		}
		c.primaryServer, c.homeServer, c.publicKey = candidate.primaryServer, candidate.homeServer, candidate.publicKey
	}
	c.degraded = false
	return nil
}

func (c *CoreService) prepareXray() (*xray.Config, error) {
	if c.CurrentEngine != "xray" || len(c.ConfigContent) == 0 {
		return nil, nil
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(c.ConfigContent))
	if err != nil {
		return nil, &startError{cause: err}
	}
	return cfg, nil
}

func (c *CoreService) install(candidate *CoreService) {
	c.ConfigContent, c.CurrentEngine, c.UserLimits = candidate.ConfigContent, candidate.CurrentEngine, candidate.UserLimits
	c.instance, c.xrayInstance, c.cancel = candidate.instance, candidate.xrayInstance, candidate.cancel
	c.tracker, c.TrafficManager, c.XrayStats = candidate.tracker, candidate.TrafficManager, candidate.XrayStats
	c.primaryServer, c.homeServer, c.publicKey = candidate.primaryServer, candidate.homeServer, candidate.publicKey
	c.xrayUsers, c.traffic, c.lastFlush = candidate.xrayUsers, nil, candidate.lastFlush
}

func buildCandidate(db *gorm.DB, primaryOnly bool) (*CoreService, error) {
	candidate := &CoreService{CurrentEngine: "singbox"}
	var s, t, key models.Setting
	for name, dest := range map[string]*models.Setting{"server": &s, "template": &t, "reality_public_key": &key} {
		if err := db.Where("key = ?", name).Limit(1).Find(dest).Error; err != nil {
			return nil, err
		}
	}
	if len(t.Value) == 0 && len(s.Value) == 0 {
		return candidate, nil
	}
	var name string
	if json.Unmarshal(t.Value, &name) != nil {
		name = string(t.Value)
	}
	if name == "" {
		return nil, InvalidConfig
	}
	tmpl, err := loadTemplate(db, name)
	if err != nil {
		return nil, err
	}
	var server map[string]interface{}
	if json.Unmarshal(s.Value, &server) != nil {
		var raw string
		if json.Unmarshal(s.Value, &raw) != nil || json.Unmarshal([]byte(raw), &server) != nil {
			return nil, InvalidConfig
		}
	}
	if len(server) == 0 {
		return nil, InvalidConfig
	}
	// The sing-box builder modifies its input, so keep the original node descriptor separately.
	if tmpl.Core != "xray" {
		original, err := json.Marshal(server)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(original, &candidate.primaryServer); err != nil {
			return nil, err
		}
	} else {
		candidate.primaryServer = server
	}
	if json.Unmarshal(key.Value, &candidate.publicKey) != nil {
		candidate.publicKey = string(key.Value)
	}
	var home homeReality
	if !primaryOnly {
		home, err = loadHomeReality(db)
		if err != nil {
			return nil, err
		}
	}
	if tmpl.Core == "xray" {
		candidate.CurrentEngine = "xray"
		if home.Enabled && name != "vless+ws+tls+cf" {
			return nil, ConfigConflict
		}
		return candidate, candidate.buildXray(db, server, tmpl, home, !home.Enabled)
	}
	if home.Enabled {
		return nil, ConfigConflict
	}
	return candidate, candidate.refreshSingbox(db, server, tmpl)
}

// IsRunning reports whether a committed core currently owns its listeners.
func (c *CoreService) IsRunning() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.xrayInstance != nil || c.instance != nil
}

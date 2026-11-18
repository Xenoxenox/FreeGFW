/*
File Name    : xray_traffic.go
Description  : Persists Xray user counters once per running core generation.
Project Name : FreeGFW
*/

package services

import (
	"log"
	"time"

	"freegfw/database"
	"freegfw/models"

	"gorm.io/gorm"
)

type trafficBytes struct{ up, down int64 }
type xrayTraffic struct {
	observed trafficBytes
	saved    trafficBytes
}

func (c *CoreService) sampleXrayLocked() (total, delta trafficBytes) {
	if c.XrayStats == nil {
		return total, delta
	}
	if c.traffic == nil {
		c.traffic = make(map[uint]xrayTraffic, len(c.xrayUsers))
	}
	for id, email := range c.xrayUsers {
		prefix := "user>>>" + email + ">>>traffic>>>"
		entry := c.traffic[id]
		curr := entry.observed
		if counter := c.XrayStats.GetCounter(prefix + "uplink"); counter != nil {
			curr.up = counter.Value()
		}
		if counter := c.XrayStats.GetCounter(prefix + "downlink"); counter != nil {
			curr.down = counter.Value()
		}
		total.up += curr.up
		total.down += curr.down
		delta.up += curr.up - entry.observed.up
		delta.down += curr.down - entry.observed.down
		entry.observed = curr
		c.traffic[id] = entry
	}
	return total, delta
}

func (c *CoreService) flushXrayLocked() error {
	c.sampleXrayLocked()
	return c.persistXrayLocked()
}

func (c *CoreService) persistXrayLocked() error {
	pending := false
	for _, entry := range c.traffic {
		if entry.saved != entry.observed {
			pending = true
			break
		}
	}
	if !pending {
		return nil
	}
	if err := database.DB.Transaction(func(tx *gorm.DB) error {
		for id, entry := range c.traffic {
			if entry.saved == entry.observed {
				continue
			}
			if err := tx.Model(&models.User{}).Where("id = ?", id).UpdateColumns(map[string]interface{}{
				"upload":   gorm.Expr("upload + ?", entry.observed.up-entry.saved.up),
				"download": gorm.Expr("download + ?", entry.observed.down-entry.saved.down),
			}).Error; err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for id, entry := range c.traffic {
		entry.saved = entry.observed
		c.traffic[id] = entry
	}
	return nil
}

func (c *CoreService) monitorXrayTick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.xrayInstance == nil {
		return
	}
	total, delta := c.sampleXrayLocked()
	if time.Since(c.lastFlush) >= 10*time.Second {
		if err := c.persistXrayLocked(); err != nil {
			log.Println("[Core] user traffic flush failed")
		}
		c.lastFlush = time.Now()
	}
	if Hub != nil {
		Hub.Broadcast("speed", map[string]float64{"up": float64(delta.up) * 8 / 1e6, "down": float64(delta.down) * 8 / 1e6})
		Hub.Broadcast("traffic", map[string]int64{"up": total.up, "down": total.down})
		Hub.Broadcast("connections", map[string]interface{}{"connections": []interface{}{}})
	}
}

// Shutdown flushes Xray's accumulated user traffic and stops all listeners.
func (c *CoreService) Shutdown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.flushXrayLocked(); err != nil {
		log.Println("[Core] final user traffic flush failed")
	}
	c.killLocked(true)
}

package services

import (
	"bytes"
	"encoding/json"
	"freegfw/database"
	"freegfw/models"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"gorm.io/gorm"
)

// syncHTTPClient is a shared HTTP client with connection pool limits.
// Reusing the same client across iterations ensures keep-alive connections
// are reused and the total number of open sockets stays bounded.
var syncHTTPClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          10,               // Maximum idle connections in the pool
		MaxIdleConnsPerHost:   3,                // Maximum idle connections per host
		MaxConnsPerHost:       5,                // Maximum concurrent connections per host (prevent connection spike)
		IdleConnTimeout:       60 * time.Second, // Idle connection timeout
		ResponseHeaderTimeout: 10 * time.Second, // Timeout waiting for response headers
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// maxResponseBodyBytes limits the response body size to prevent memory exhaustion
// from a malicious or misbehaving remote server.
const maxResponseBodyBytes = 1 << 20 // 1 MiB

func StartSyncLoop() {
	for {
		time.Sleep(1 * time.Second)

		var links []models.Link
		threshold := time.Now().Add(-1 * time.Minute).Unix()

		if err := database.DB.Where("last_sync_at < ? OR last_sync_status = ?", threshold, "pending").Find(&links).Error; err != nil {
			continue
		}

		for i := range links {
			syncOneLink(&links[i])
		}
	}
}

// syncOneLink applies authorization changes only after the new core can start.
func syncOneLink(link *models.Link) {
	apply := func(updates map[string]interface{}) {
		if err := NewCoreService().ApplyChange(func(tx *gorm.DB) error {
			return tx.Model(link).Updates(updates).Error
		}); err != nil {
			log.Println("[Sync] could not apply synchronized link")
		}
	}
	myLink, _ := GetMyLink(link.LocalCode)
	payload := map[string]string{"link": myLink}
	jsonData, _ := json.Marshal(payload)

	resp, err := syncHTTPClient.Post(link.Link, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		database.DB.Model(link).Updates(map[string]interface{}{"last_sync_at": time.Now().Unix(), "error": "Could not reach peer"})
		return
	}
	// defer runs immediately when function returns, preventing leaks
	defer resp.Body.Close()

	// Limit response body reading to prevent memory exhaustion from large responses
	bodyReader := io.LimitReader(resp.Body, maxResponseBodyBytes)
	body, err := io.ReadAll(bodyReader)
	if err != nil {
		log.Println("[Sync] Failed to read response body:", err)
		return
	}

	// Must read body to completion to allow connection reuse in the pool
	// (discard remaining data manually if any remains after LimitReader)
	io.Copy(io.Discard, resp.Body) //nolint:errcheck

	var data struct {
		Success bool            `json:"success"`
		ETag    string          `json:"eTag"`
		Server  json.RawMessage `json:"server"`
		Title   string          `json:"title"`
		Users   json.RawMessage `json:"users"`
		IP      string          `json:"ip"`
		Error   string          `json:"message"`
	}

	if err := json.Unmarshal(body, &data); err != nil {
		log.Println("[Sync] Failed to unmarshal response:", err)
		return
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		apply(map[string]interface{}{
			"last_sync_status": "failed", "last_sync_at": time.Now().Unix(),
			"error": "Peer rejected authorization", "users": nil, "server": nil, "e_tag": nil,
		})
		return
	}
	if resp.StatusCode != http.StatusOK || !data.Success {
		database.DB.Model(link).Updates(map[string]interface{}{"last_sync_at": time.Now().Unix(), "error": "Peer did not return a usable response"})
		return
	}
	if link.LastSyncStatus == "success" && link.ETag != nil && *link.ETag == data.ETag {
		database.DB.Model(link).Updates(map[string]interface{}{"last_sync_at": time.Now().Unix(), "error": nil})
		return
	}

	serverBytes, _ := data.Server.MarshalJSON()

	var serverMap map[string]interface{}
	if err := json.Unmarshal(serverBytes, &serverMap); err != nil || serverMap == nil {
		serverMap = make(map[string]interface{})
	}
	if data.Title != "" {
		serverMap["title"] = data.Title
		serverBytes, _ = json.Marshal(serverMap)
	}

	usersBytes, _ := data.Users.MarshalJSON()

	updates := map[string]interface{}{
		"last_sync_status": "success",
		"last_sync_at":     time.Now().Unix(),
		"server":           models.JSON(serverBytes),
		"users":            models.JSON(usersBytes),
		"ip":               data.IP,
		"error":            nil,
		"e_tag":            data.ETag,
	}
	if data.Title != "" {
		updates["name"] = data.Title
	}
	apply(updates)
}

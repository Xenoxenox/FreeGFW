/*
File Name    : xray_hot_add_test.go
Description  : Exercises live VLESS admission and rollback through the running core.
Project Name : FreeGFW
Author       : FreeGFW contributors
Created On   : 2026-12-03
*/
package services

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"freegfw/database"
	"freegfw/models"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"gorm.io/gorm"
)

func TestAddVLESSUserPreservesLiveCore(t *testing.T) {
	db, tmpl := inboundTestDB(t)
	prior := database.DB
	database.DB = db
	t.Cleanup(func() { database.DB = prior })
	if err := db.Exec("PRAGMA foreign_keys = ON").Error; err != nil {
		t.Fatal(err)
	}

	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reservation.Addr().(*net.TCPAddr).Port
	reservation.Close()
	tmpl.Server["listen_port"] = port
	delete(tmpl.Server, "tls")
	inboundTestSetting(t, db, "server", tmpl.Server)

	c := &CoreService{}
	if err := c.Boot(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Shutdown)
	running := c.xrayInstance
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "through-vless")
	}))
	t.Cleanup(target.Close)

	newUser := models.User{Username: "charlie", UUID: "51e07bd8-2f12-45b1-b667-52319ccb4cee", SpeedLimit: 65536}
	assertVLESSResponse(t, port, target.URL, "5a2131af-f984-44c9-8edd-7289060eb041", true)
	assertVLESSResponse(t, port, target.URL, newUser.UUID, false)
	if err := c.ApplyChange(func(tx *gorm.DB) error { return tx.Create(&newUser).Error }); err != nil {
		t.Fatal(err)
	}
	assertVLESSResponse(t, port, target.URL, newUser.UUID, true)
	assertVLESSResponse(t, port, target.URL, "5a2131af-f984-44c9-8edd-7289060eb041", true)
	if c.xrayInstance != running {
		t.Fatal("adding a user replaced the live Xray core and its outbound sessions")
	}

	// The deferred constraint rejects COMMIT after the candidate account was applied.
	for _, stmt := range []string{
		"CREATE TABLE test_parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE test_child (id INTEGER REFERENCES test_parent(id) DEFERRABLE INITIALLY DEFERRED)",
	} {
		if err := db.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	failed := models.User{Username: "rolled-back", UUID: "8f0bac6b-e008-4e52-8bd5-4037247be922"}
	if err := c.ApplyChange(func(tx *gorm.DB) error {
		if err := tx.Create(&failed).Error; err != nil {
			return err
		}
		return tx.Exec("INSERT INTO test_child VALUES (1)").Error
	}); err == nil {
		t.Fatal("deferred foreign key should reject COMMIT")
	}
	assertVLESSResponse(t, port, target.URL, failed.UUID, false)
	assertVLESSResponse(t, port, target.URL, newUser.UUID, true)
	if c.xrayInstance != running {
		t.Fatal("failed COMMIT replaced the live Xray core")
	}
}

func assertVLESSResponse(t *testing.T, port int, target, credential string, allowed bool) {
	t.Helper()
	config := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":%s,"encryption":"none"}]}]},"streamSettings":{"network":"ws","wsSettings":{"path":"/ws"}}}]}`, port, quoted(credential))
	instance, err := core.StartInstance("json", []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	addr := strings.TrimPrefix(target, "http://")
	destination, err := xnet.ParseDestination("tcp:" + addr)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return core.Dial(ctx, instance, destination)
	}, DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		if allowed {
			t.Fatal(err)
		}
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !allowed || resp.StatusCode != 200 || string(body) != "through-vless" {
		t.Fatalf("VLESS response status=%d body=%q allowed=%v", resp.StatusCode, body, allowed)
	}
}

func quoted(s string) string {
	value, _ := json.Marshal(s)
	return string(value)
}

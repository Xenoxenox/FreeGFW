// ============================================================================
// File Name    : config_test.go
// Description  : Covers strict IPv6 settings requests and sanitized API failures.
// Project Name: FreeGFW
// Author      : FreeGFW contributors
// Created On  : 2026-11-18
// ============================================================================
package controllers

import (
	"encoding/json"
	"errors"
	"freegfw/database"
	"freegfw/models"
	"freegfw/services"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestReadHomeRealityRequest(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		enabled bool
		address string
		port    int
		invalid bool
	}{
		{name: "disable", body: `{"enabled":false}`},
		{name: "enable with default port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2"}`, enabled: true, address: "2001:db8::2"},
		{name: "enable with explicit port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":24443}`, enabled: true, address: "2001:db8::2", port: 24443},
		{name: "missing enabled", body: `{}`, invalid: true},
		{name: "null enabled", body: `{"enabled":null}`, invalid: true},
		{name: "string enabled", body: `{"enabled":"false"}`, invalid: true},
		{name: "null address", body: `{"enabled":true,"listen_ipv6":null}`, invalid: true},
		{name: "missing address", body: `{"enabled":true}`, invalid: true},
		{name: "empty address", body: `{"enabled":true,"listen_ipv6":""}`, invalid: true},
		{name: "null port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":null}`, invalid: true},
		{name: "string port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":"24443"}`, invalid: true},
		{name: "fractional port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":24443.5}`, invalid: true},
		{name: "zero explicit port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":0}`, invalid: true},
		{name: "out of range port", body: `{"enabled":true,"listen_ipv6":"2001:db8::2","listen_port":65536}`, invalid: true},
		{name: "unknown private key", body: `{"enabled":false,"private_key":"never accepted"}`, invalid: true},
		{name: "unexpected casing", body: `{"Enabled":false}`, invalid: true},
		{name: "duplicate field", body: `{"enabled":true,"enabled":false}`, invalid: true},
		{name: "disabled with changes", body: `{"enabled":false,"listen_port":24443}`, invalid: true},
		{name: "trailing JSON", body: `{"enabled":false}{}`, invalid: true},
		{name: "truncated JSON", body: `{"enabled":false`, invalid: true},
		{name: "array", body: `[]`, invalid: true},
		{name: "empty body", invalid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enabled, address, port, err := readHomeRealityRequest(strings.NewReader(tc.body))
			if tc.invalid {
				if !errors.Is(err, services.InvalidConfig) {
					t.Fatalf("expected invalid request, got %v", err)
				}
				return
			}
			if err != nil || enabled != tc.enabled || address != tc.address || port != tc.port {
				t.Fatalf("got (%v, %q, %d, %v)", enabled, address, port, err)
			}
		})
	}
}

func TestWriteHomeRealityErrorIsSanitized(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"invalid", services.InvalidConfig, http.StatusBadRequest},
		{"conflict", services.ConfigConflict, http.StatusConflict},
		{"database", errors.New("private_key=SECRET database failure"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(recorder)
			writeHomeRealityError(context, tc.err)
			if recorder.Code != tc.status || strings.Contains(recorder.Body.String(), "SECRET") {
				t.Fatalf("unexpected response %d: %s", recorder.Code, recorder.Body.String())
			}
			var response struct {
				Error    string `json:"error"`
				Restored *bool  `json:"restored"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response.Error == "" || response.Restored == nil {
				t.Fatalf("missing safe error shape: %s", recorder.Body.String())
			}
		})
	}
}

func TestWriteHomeRealityErrorReportsRecoveryFailure(t *testing.T) {
	recorder := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(recorder)
	writeHomeRealityError(context, &services.ApplyError{Restored: false})
	if recorder.Code != http.StatusInternalServerError || !strings.Contains(recorder.Body.String(), `"restored":false`) {
		t.Fatalf("expected unrecovered apply failure, got %d: %s", recorder.Code, recorder.Body.String())
	}
}

func TestUpdateHomeRealityRequiresStoredCredentials(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "settings.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.Setting{}); err != nil {
		t.Fatal(err)
	}
	previous := database.DB
	database.DB = db
	t.Cleanup(func() {
		database.DB = previous
		connection, err := db.DB()
		if err == nil {
			connection.Close()
		}
	})
	for _, tc := range []struct {
		name     string
		username string
		password string
	}{
		{name: "neither configured"},
		{name: "username only", username: `"admin"`},
		{name: "password only", password: `"password"`},
		{name: "empty password", username: `"admin"`, password: `""`},
		{name: "malformed credentials", username: `true`, password: `"password"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := db.Where("1 = 1").Delete(&models.Setting{}).Error; err != nil {
				t.Fatal(err)
			}
			for key, value := range map[string]string{"username": tc.username, "password": tc.password} {
				if value != "" {
					if err := db.Create(&models.Setting{Key: key, Value: models.JSON(value)}).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
			recorder := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(recorder)
			context.Request = httptest.NewRequest(http.MethodPut, "/configs/home-reality", strings.NewReader(`{"enabled":false}`))
			UpdateHomeReality(context)
			if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"restored":true`) {
				t.Fatalf("expected credential refusal, got %d: %s", recorder.Code, recorder.Body.String())
			}
		})
	}
}

package controllers

import (
	"freegfw/database"
	"freegfw/models"
	"freegfw/services"
	"freegfw/utils"
	"net"
	"net/http"
	"net/url"

	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
	"gorm.io/gorm"
)

func AddUsers(c *gin.Context) {
	var payload struct {
		Count      int    `json:"count"`
		Title      string `json:"title"`
		Name       string `json:"name"`
		Username   string `json:"username"`
		SpeedLimit uint64 `json:"speedLimit"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	title := payload.Title
	if title == "" {
		title = payload.Name
	}
	if title == "" {
		title = payload.Username
	}

	if payload.Count == 0 && title != "" {
		payload.Count = 1
	}

	if payload.Count < 1 || payload.Count > 100 || title == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "A username and a count between 1 and 100 are required"})
		return
	}
	applyUserChange(c, func(tx *gorm.DB) error {
		for i := range payload.Count {
			name := title
			if i > 0 {
				name += "-" + strconv.Itoa(i+1)
			}
			if err := checkUsername(tx, name, 0); err != nil {
				return err
			}
			if err := tx.Create(&models.User{Username: name, UUID: utils.RandomUUID(), SpeedLimit: payload.SpeedLimit}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func UpdateUser(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	var payload struct {
		Username   *string `json:"username"`
		SpeedLimit *uint64 `json:"speedLimit"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	applyUserChange(c, func(tx *gorm.DB) error {
		var user models.User
		if err := tx.First(&user, id).Error; err != nil {
			return err
		}
		if payload.Username != nil && *payload.Username != "" {
			if err := checkUsername(tx, *payload.Username, user.ID); err != nil {
				return err
			}
			user.Username = *payload.Username
		}
		if payload.SpeedLimit != nil {
			user.SpeedLimit = *payload.SpeedLimit
		}
		return tx.Save(&user).Error
	})
}

func GetUsers(c *gin.Context) {
	var users []models.User
	database.DB.Find(&users)
	c.JSON(http.StatusOK, users)
}

func DeleteUser(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	applyUserChange(c, func(tx *gorm.DB) error {
		return tx.Delete(&models.User{}, id).Error
	})
}

var errUsernameExists = errors.New("username already exists")

func checkUsername(tx *gorm.DB, name string, except uint) error {
	var count int64
	if err := tx.Model(&models.User{}).Where("username = ? AND id <> ?", name, except).Count(&count).Error; err != nil {
		return err
	}
	if count != 0 {
		return errUsernameExists
	}
	return nil
}

func applyUserChange(c *gin.Context, change func(*gorm.DB) error) {
	err := services.NewCoreService().ApplyChange(change)
	switch {
	case err == nil:
		c.JSON(http.StatusOK, gin.H{"success": true})
	case errors.Is(err, gorm.ErrRecordNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
	case errors.Is(err, errUsernameExists):
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username already exists"})
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not apply user change"})
	}
}

// ============================================================================
// 1. SUBSCRIPTION HTTP RESPONSE
// ============================================================================
// GetSubscribe returns the user's committed local endpoints and synchronized peers.
// UUID is a route parameter; User-Agent selects HTML, Clash YAML or Base64 URIs.
// Unknown users return 404, an unavailable core returns 503, and read errors return 500.
func GetSubscribe(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	uuid := c.Param("uuid")
	isClash, isBrowser := subscriptionUserAgent(c.GetHeader("User-Agent"))
	title := "FreeGFW"
	var links []string
	var clashProxies []map[string]interface{}
	var ipv6Name string
	err := services.NewCoreService().SubscriptionView(func(primary, secondary map[string]interface{}, publicKey string) error {
		var user models.User
		if err := database.DB.Where("uuid = ?", uuid).First(&user).Error; err != nil {
			return err
		}
		var titleSetting models.Setting
		if err := database.DB.Where("key = ?", "title").Limit(1).Find(&titleSetting).Error; err != nil {
			return err
		}
		if len(titleSetting.Value) > 0 {
			if err := json.Unmarshal(titleSetting.Value, &title); err != nil {
				return err
			}
		}
		if isBrowser {
			return nil
		}
		var ipSetting models.Setting
		if err := database.DB.Where("key = ?", "ip").Limit(1).Find(&ipSetting).Error; err != nil {
			return err
		}
		var localIP string
		if len(ipSetting.Value) > 0 {
			if err := json.Unmarshal(ipSetting.Value, &localIP); err != nil {
				return err
			}
		}
		if localIP == "" {
			localIP = c.Request.Host
			if host, _, err := net.SplitHostPort(localIP); err == nil {
				localIP = host
			}
			localIP = strings.Trim(localIP, "[]")
		}
		var remoteLinks []models.Link
		if err := database.DB.Where("last_sync_status = ?", "success").Find(&remoteLinks).Error; err != nil {
			return err
		}
		links, clashProxies, ipv6Name = buildSubscription(user, primary, secondary, publicKey, localIP, title, remoteLinks, isClash)
		return nil
	})
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, services.ErrUnavailable) {
			status = http.StatusServiceUnavailable
			// A missing runtime must not turn deleted-user subscription URLs into 503s.
			var user models.User
			if lookupErr := database.DB.Where("uuid = ?", uuid).First(&user).Error; errors.Is(lookupErr, gorm.ErrRecordNotFound) {
				status = http.StatusNotFound
			} else if lookupErr != nil {
				status = http.StatusInternalServerError
			}
		} else if errors.Is(err, gorm.ErrRecordNotFound) {
			status = http.StatusNotFound
		}
		c.String(status, "")
		return
	}

	if isBrowser {

		scheme := "http"
		if c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https" {
			scheme = "https"
		}
		host := c.Request.Host
		fullURL := fmt.Sprintf("%s://%s%s", scheme, host, c.Request.RequestURI)
		encodedURL := url.QueryEscape(fullURL)
		encodedName := url.QueryEscape(title)
		subB64 := base64.StdEncoding.EncodeToString([]byte(fullURL + "#" + title))

		html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; background: #f9f9f9; }
.card { background: white; padding: 2rem; border-radius: 16px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); width: 90%%; max-width: 400px; text-align: center; }
h1 { font-size: 1.5rem; margin-bottom: 2rem; color: #1a1a1a; font-weight: 700; }
.btn { display: block; width: 100%%; padding: 14px 0; margin-bottom: 12px; border-radius: 12px; font-weight: 600; text-decoration: none; color: white; transition: opacity 0.2s, transform 0.1s; box-sizing: border-box; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
.btn:active { transform: scale(0.98); }
.btn:hover { opacity: 0.9; }
.sr { background: linear-gradient(135deg, #3b82f6, #2563eb); }
.hf { background: linear-gradient(135deg, #8b5cf6, #7c3aed); }
.cl { background: linear-gradient(135deg, #10b981, #059669); }
</style>
</head>
<body>
<div class="card">
<h1>%s</h1>
<a href="sub://%s" class="btn sr">导入到小火箭</a>
<a href="hiddify://import/%s" class="btn hf">导入到Hiddify</a>
<a href="clash://install-config?url=%s&name=%s" class="btn cl">导入到Clash</a>
</div>
</body>
</html>`, title, title, subB64, fullURL, encodedURL, encodedName)

		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, html)
		return
	}

	if isClash {
		clashConfig := utils.GenClashConfig(clashProxies, ipv6Name)
		y, err := yaml.Marshal(clashConfig)
		if err == nil {
			c.String(http.StatusOK, string(y))
			return
		}
		c.String(http.StatusInternalServerError, "")
		return
	}

	c.String(http.StatusOK, base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))
}

// ============================================================================
// 2. PUBLIC ENDPOINT PROJECTION
// ============================================================================
func resolveServerEndpoint(server map[string]interface{}, fallback string) string {
	if host, ok := server["public_host"].(string); ok && host != "" {
		return host
	}
	return fallback
}

func subscriptionUserAgent(ua string) (isClash, isBrowser bool) {
	ua = strings.ToLower(ua)
	isClash = strings.Contains(ua, "clash") || strings.Contains(ua, "mihomo")
	isBrowser = !isClash && strings.Contains(ua, "mozilla") &&
		!strings.Contains(ua, "shadowrocket") && !strings.Contains(ua, "hiddify") &&
		!strings.Contains(ua, "stash") && !strings.Contains(ua, "quantumult")
	return
}

func buildSubscription(user models.User, localServer, secondary map[string]interface{}, publicKey, localIP, title string, remoteLinks []models.Link, isClash bool) ([]string, []map[string]interface{}, string) {
	uuid := user.UUID
	var links []string
	var clashProxies []map[string]interface{}
	nodeNames := map[string]bool{title: true}
	generateLink := func(server map[string]interface{}, ip, titleAlias, keyFallback string, canonical bool) string {
		if server == nil {
			return ""
		}
		effectiveIP := resolveServerEndpoint(server, ip)
		serverType, _ := server["type"].(string)
		effectiveIP = strings.Trim(effectiveIP, "[]")
		portVal := server["listen_port"]
		port := fmt.Sprintf("%v", portVal)

		// Handles float64 from json
		if f, ok := portVal.(float64); ok {
			port = fmt.Sprintf("%d", int(f))
		}

		if isClash {
			if p := utils.ToClashProxy(server, effectiveIP, port, uuid, titleAlias); p != nil {
				if reality, ok := p["reality-opts"].(map[string]interface{}); ok && reality["public-key"] == "" {
					reality["public-key"] = keyFallback
				}
				clashProxies = append(clashProxies, p)
			}
		}

		tlsConfig, _ := server["tls"].(map[string]interface{})
		isTLS := false
		serverName := ""
		isReality := false
		realityPub := ""
		realitySid := ""

		if tlsConfig != nil && tlsConfig["enabled"] == true {
			isTLS = true
			serverName, _ = tlsConfig["server_name"].(string)
			if serverName == "" {
				serverName = effectiveIP
			}
			if reality, ok := tlsConfig["reality"].(map[string]interface{}); ok {
				if rEnabled, ok := reality["enabled"].(bool); ok && rEnabled {
					isReality = true
					if pk, ok := reality["public_key"].(string); ok {
						realityPub = pk
					}
					if realityPub == "" {
						realityPub = keyFallback
					}

					if sids, ok := reality["short_id"].([]interface{}); ok && len(sids) > 0 {
						if sid, ok := sids[0].(string); ok {
							realitySid = sid
						}
					}
				}
			}
		}

		// Handle IPv6 formatting for URI authority
		hostname := effectiveIP
		if strings.Contains(effectiveIP, ":") && !strings.HasPrefix(effectiveIP, "[") {
			hostname = "[" + effectiveIP + "]"
		}

		transport, _ := server["transport"].(map[string]interface{})
		netType := "tcp" // default
		path := ""
		host := ""

		if transport != nil {
			if t, ok := transport["type"].(string); ok && t != "" {
				netType = t
			}
			if p, ok := transport["path"].(string); ok && p != "" {
				path = p
			}
			if h, ok := transport["host"].(string); ok && h != "" {
				host = h
			} else if hVal, ok := transport["host"].([]interface{}); ok && len(hVal) > 0 {
				if s, ok := hVal[0].(string); ok {
					host = s
				}
			}
		}

		var link string
		switch serverType {
		case "vmess":
			v := map[string]interface{}{
				"v":    "2",
				"ps":   titleAlias,
				"add":  effectiveIP,
				"port": port,
				"id":   uuid,
				"aid":  "0",
				"scy":  "auto",
				"net":  netType,
				"type": "none",
				"host": host,
				"path": path,
				"tls":  "",
			}
			if isTLS {
				v["tls"] = "tls"
				if serverName != "" {
					v["sni"] = serverName
				}
			}
			b, _ := json.Marshal(v)
			link = "vmess://" + base64.StdEncoding.EncodeToString(b)

		case "vless":
			// vless://uuid@ip:port?security=reality&sni=...&fp=...&type=tcp&headerType=none#title
			flowVal, _ := server["flow"].(string)
			if canonical {
				query := url.Values{"security": {"none"}, "type": {netType}}
				if isTLS {
					query.Set("security", "tls")
					query.Set("sni", serverName)
					if isReality {
						query.Set("security", "reality")
						query.Set("pbk", realityPub)
						query.Set("sid", realitySid)
						query.Set("fp", "chrome")
					}
					if flowVal != "" {
						query.Set("flow", flowVal)
					}
				}
				if path != "" {
					query.Set("path", path)
				}
				if host != "" {
					query.Set("host", host)
				}
				return (&url.URL{Scheme: "vless", User: url.User(uuid), Host: net.JoinHostPort(effectiveIP, port), RawQuery: query.Encode(), Fragment: titleAlias}).String()
			}

			params := []string{}
			if isTLS {
				if isReality {
					params = append(params, "security=reality")
					params = append(params, "sni="+serverName)
					if realityPub != "" {
						params = append(params, "pbk="+realityPub)
					}
					if realitySid != "" {
						params = append(params, "sid="+realitySid)
					}
					params = append(params, "fp=chrome")
				} else {
					params = append(params, "security=tls")
					params = append(params, "sni="+serverName)
				}
				if flowVal != "" {
					params = append(params, "flow="+flowVal)
				}
			} else {
				params = append(params, "security=none")
			}
			params = append(params, "type="+netType)
			if path != "" {
				params = append(params, "path="+url.QueryEscape(path))
			}
			if host != "" {
				params = append(params, "host="+url.QueryEscape(host))
			}

			link = fmt.Sprintf("vless://%s@%s:%s?%s#%s", uuid, hostname, port, strings.Join(params, "&"), titleAlias)

		case "trojan":
			params := []string{}
			if isTLS {
				params = append(params, "security=tls")
				params = append(params, "sni="+serverName)
			}
			link = fmt.Sprintf("trojan://%s@%s:%s?%s#%s", uuid, hostname, port, strings.Join(params, "&"), titleAlias)

		case "shadowsocks":
			method, _ := server["method"].(string)
			userInfo := fmt.Sprintf("%s:%s", method, uuid) // uuid used as password
			base64User := base64.URLEncoding.EncodeToString([]byte(userInfo))
			link = fmt.Sprintf("ss://%s@%s:%s#%s", base64User, hostname, port, titleAlias)

		case "tuic":
			// tuic implementation
		case "hysteria2":
			params := []string{}
			if isTLS {
				params = append(params, "sni="+serverName)
				params = append(params, "alpn=h3")
			}
			link = fmt.Sprintf("hy2://%s@%s:%s?%s#%s", uuid, hostname, port, strings.Join(params, "&"), titleAlias)

		case "naive":
			b64Data := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s:%s@%s:%s", user.Username, uuid, hostname, port)))
			link = fmt.Sprintf("http2://%s?padding=1&method=auto&peer=%s#%s", b64Data, serverName, titleAlias)

		case "anytls":
			params := []string{}
			if isTLS && serverName != "" {
				params = append(params, "sni="+url.QueryEscape(serverName))
			}
			query := ""
			if len(params) > 0 {
				query = "?" + strings.Join(params, "&")
			}
			link = fmt.Sprintf("anytls://%s@%s:%s%s#%s", url.QueryEscape(uuid), hostname, port, query, titleAlias)
		}
		return link
	}

	// Add local node if configured
	if localServer != nil {
		if l := generateLink(localServer, localIP, title, publicKey, false); l != "" {
			links = append(links, l)
		}
	}

	for _, rl := range remoteLinks {
		var remoteServer map[string]interface{}
		if err := json.Unmarshal(rl.Server, &remoteServer); err == nil {
			ip := ""
			if rl.IP != nil {
				ip = *rl.IP
			}

			itemTitle := ""
			if t, ok := remoteServer["title"].(string); ok && t != "" {
				itemTitle = t
			} else {
				itemTitle = title
				if ip != "" && ip != localIP {
					itemTitle = fmt.Sprintf("%s (%s)", title, ip)
				}
			}

			if l := generateLink(remoteServer, ip, itemTitle, "", false); l != "" {
				nodeNames[itemTitle] = true
				links = append(links, l)
			}
		}
	}
	ipv6Name := ""
	if secondary != nil && localServer != nil && len(links) > 0 {
		for _, proxy := range clashProxies {
			if name, ok := proxy["name"].(string); ok {
				nodeNames[name] = true
			}
		}
		ipv6Name = uniqueIPv6Name(nodeNames)
		// The secondary projection owns its public key; never inherit the primary's.
		if l := generateLink(secondary, "", ipv6Name, "", true); l != "" {
			links = append(links, l)
			copy(links[2:], links[1:len(links)-1])
			links[1] = l
			if isClash && len(clashProxies) > 1 {
				p := clashProxies[len(clashProxies)-1]
				copy(clashProxies[2:], clashProxies[1:len(clashProxies)-1])
				clashProxies[1] = p
			}
		} else {
			ipv6Name = ""
		}
	}
	return links, clashProxies, ipv6Name
}

func uniqueIPv6Name(used map[string]bool) string {
	if !used["FreeGFW IPv6"] {
		return "FreeGFW IPv6"
	}
	if !used["FreeGFW IPv6 (local)"] {
		return "FreeGFW IPv6 (local)"
	}
	for n := 2; ; n++ {
		name := fmt.Sprintf("FreeGFW IPv6 (local %d)", n)
		if !used[name] {
			return name
		}
	}
}

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func ToSingboxOutbound(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	protocol := getString(xrayOutbound, "protocol")
	switch protocol {
	case "vless":
		return convertVLESS(xrayOutbound, name)
	case "vmess":
		return convertVMess(xrayOutbound, name)
	case "trojan":
		return convertTrojan(xrayOutbound, name)
	case "shadowsocks":
		return convertSS(xrayOutbound, name)
	case "socks":
		return convertSocks(xrayOutbound, name)
	case "hysteria", "hysteria2":
		return convertHysteria(xrayOutbound, name)
	default:
		return nil
	}
}

func convertVLESS(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	vnext := getSlice(settings, "vnext")
	if len(vnext) == 0 {
		return nil
	}
	server := getMapItem(vnext[0])
	address := getString(server, "address")
	port := getInt(server, "port")
	users := getSlice(server, "users")
	if len(users) == 0 {
		return nil
	}
	user := getMapItem(users[0])
	id := getString(user, "id")
	flow := getString(user, "flow")

	streamSettings := getMap(xrayOutbound, "streamSettings")
	network := getString(streamSettings, "network")
	security := getString(streamSettings, "security")

	out := map[string]interface{}{
		"type":            "vless",
		"tag":             name,
		"server":          address,
		"server_port":     port,
		"uuid":            id,
		"flow":            flow,
		"packet_encoding": "xudp",
	}

	if network == "tcp" {
		out["network"] = "tcp"
	}
	if network == "ws" {
		wsSettings := getMap(streamSettings, "wsSettings")
		path := getString(wsSettings, "path")
		headers := getMap(wsSettings, "headers")
		host := getString(headers, "Host")
		out["transport"] = map[string]interface{}{
			"type": "ws",
			"path": path,
			"headers": map[string]string{
				"Host": host,
			},
		}
	}

	if security == "tls" || security == "reality" {
		tls := map[string]interface{}{
			"enabled": true,
		}
		if security == "reality" {
			realitySettings := getMap(streamSettings, "realitySettings")
			tls["reality"] = map[string]interface{}{
				"enabled":    true,
				"public_key": getString(realitySettings, "publicKey"),
				"short_id":   getString(realitySettings, "shortId"),
			}
			tls["server_name"] = getString(realitySettings, "serverName")
			tls["utls"] = map[string]interface{}{
				"enabled":     true,
				"fingerprint": getString(realitySettings, "fingerprint"),
			}
		} else {
			tlsSettings := getMap(streamSettings, "tlsSettings")
			tls["server_name"] = getString(tlsSettings, "serverName")
			tls["insecure"] = false
		}
		out["tls"] = tls
	}

	return out
}

func convertVMess(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	vnext := getSlice(settings, "vnext")
	if len(vnext) == 0 {
		return nil
	}
	server := getMapItem(vnext[0])
	address := getString(server, "address")
	port := getInt(server, "port")
	users := getSlice(server, "users")
	if len(users) == 0 {
		return nil
	}
	user := getMapItem(users[0])
	id := getString(user, "id")
	security := getString(user, "security")
	if security == "" {
		security = "auto"
	}

	streamSettings := getMap(xrayOutbound, "streamSettings")
	network := getString(streamSettings, "network")

	out := map[string]interface{}{
		"type":        "vmess",
		"tag":         name,
		"server":      address,
		"server_port": port,
		"uuid":        id,
		"security":    security,
	}

	if network == "ws" {
		wsSettings := getMap(streamSettings, "wsSettings")
		path := getString(wsSettings, "path")
		headers := getMap(wsSettings, "headers")
		host := getString(headers, "Host")
		out["transport"] = map[string]interface{}{
			"type": "ws",
			"path": path,
			"headers": map[string]string{
				"Host": host,
			},
		}
	}

	return out
}

func convertTrojan(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	servers := getSlice(settings, "servers")
	if len(servers) == 0 {
		return nil
	}
	server := getMapItem(servers[0])
	address := getString(server, "address")
	port := getInt(server, "port")
	password := getString(server, "password")

	streamSettings := getMap(xrayOutbound, "streamSettings")
	security := getString(streamSettings, "security")

	out := map[string]interface{}{
		"type":        "trojan",
		"tag":         name,
		"server":      address,
		"server_port": port,
		"password":    password,
	}

	if security == "tls" {
		tlsSettings := getMap(streamSettings, "tlsSettings")
		out["tls"] = map[string]interface{}{
			"enabled":     true,
			"server_name": getString(tlsSettings, "serverName"),
			"insecure":    false,
		}
	}

	return out
}

func convertSS(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	servers := getSlice(settings, "servers")
	if len(servers) == 0 {
		return nil
	}
	server := getMapItem(servers[0])
	address := getString(server, "address")
	port := getInt(server, "port")
	method := getString(server, "method")
	password := getString(server, "password")

	return map[string]interface{}{
		"type":        "shadowsocks",
		"tag":         name,
		"server":      address,
		"server_port": port,
		"method":      method,
		"password":    password,
	}
}

func convertSocks(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	servers := getSlice(settings, "servers")
	if len(servers) == 0 {
		return nil
	}
	server := getMapItem(servers[0])
	address := getString(server, "address")
	port := getInt(server, "port")

	out := map[string]interface{}{
		"type":        "socks",
		"tag":         name,
		"server":      address,
		"server_port": port,
		"version":     "5",
	}

	users := getSlice(server, "users")
	if len(users) > 0 {
		user := getMapItem(users[0])
		out["username"] = getString(user, "user")
		out["password"] = getString(user, "pass")
	}

	return out
}

func convertHysteria(xrayOutbound map[string]interface{}, name string) map[string]interface{} {
	settings := getMap(xrayOutbound, "settings")
	address := getString(settings, "address")
	port := getInt(settings, "port")
	version := getInt(settings, "version")

	streamSettings := getMap(xrayOutbound, "streamSettings")
	hysteriaSettings := getMap(streamSettings, "hysteriaSettings")
	auth := getString(hysteriaSettings, "auth")

	out := map[string]interface{}{
		"type":        "hysteria2",
		"tag":         name,
		"server":      address,
		"server_port": port,
		"password":    auth,
	}

	if version == 2 {
		tlsSettings := getMap(streamSettings, "tlsSettings")
		out["tls"] = map[string]interface{}{
			"enabled":     true,
			"server_name": getString(tlsSettings, "serverName"),
			"insecure":    false,
			"alpn":        []string{"h3"},
		}
	}

	return out
}

func ToShareLink(sb map[string]interface{}) string {
	typ := getString(sb, "type")
	tag := getString(sb, "tag")
	server := getString(sb, "server")
	port := getInt(sb, "server_port")

	switch typ {
	case "vless":
		uuid := getString(sb, "uuid")
		flow := getString(sb, "flow")
		tls := getMap(sb, "tls")
		serverName := getString(tls, "server_name")
		reality := getMap(tls, "reality")
		publicKey := getString(reality, "public_key")
		shortID := getString(reality, "short_id")
		fp := getString(getMap(tls, "utls"), "fingerprint")

		q := url.Values{}
		q.Set("type", "tcp")
		if flow != "" {
			q.Set("flow", flow)
		}
		if serverName != "" {
			q.Set("sni", serverName)
		}
		if publicKey != "" {
			q.Set("security", "reality")
			q.Set("pbk", publicKey)
			q.Set("sid", shortID)
		} else {
			q.Set("security", "tls")
		}
		if fp != "" {
			q.Set("fp", fp)
		}

		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", uuid, server, port, q.Encode(), url.QueryEscape(tag))

	case "vmess":
		uuid := getString(sb, "uuid")
		security := getString(sb, "security")
		vm := map[string]interface{}{
			"v":    "2",
			"ps":   tag,
			"add":  server,
			"port": strconv.Itoa(port),
			"id":   uuid,
			"aid":  "0",
			"net":  "tcp",
			"type": "none",
			"host": "",
			"path": "",
			"tls":  "",
		}
		if security != "" {
			vm["scy"] = security
		}
		b, _ := json.Marshal(vm)
		return "vmess://" + base64.StdEncoding.EncodeToString(b)

	case "trojan":
		password := getString(sb, "password")
		tls := getMap(sb, "tls")
		sni := getString(tls, "server_name")
		q := url.Values{}
		if sni != "" {
			q.Set("sni", sni)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", password, server, port, q.Encode(), url.QueryEscape(tag))

	case "shadowsocks":
		method := getString(sb, "method")
		password := getString(sb, "password")
		auth := base64.StdEncoding.EncodeToString([]byte(method + ":" + password))
		return fmt.Sprintf("ss://%s@%s:%d#%s", auth, server, port, url.QueryEscape(tag))

	default:
		return ""
	}
}

func getMap(m map[string]interface{}, key string) map[string]interface{} {
	if v, ok := m[key]; ok {
		if vm, ok := v.(map[string]interface{}); ok {
			return vm
		}
	}
	return nil
}

func getMapItem(item interface{}) map[string]interface{} {
	if m, ok := item.(map[string]interface{}); ok {
		return m
	}
	return nil
}

func getSlice(m map[string]interface{}, key string) []interface{} {
	if v, ok := m[key]; ok {
		if vs, ok := v.([]interface{}); ok {
			return vs
		}
	}
	return nil
}

func getString(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func getInt(m map[string]interface{}, key string) int {
	s := getString(m, key)
	if s == "" {
		if v, ok := m[key]; ok {
			if f, ok := v.(float64); ok {
				return int(f)
			}
		}
	}
	v, _ := strconv.Atoi(s)
	return v
}

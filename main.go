package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	appDir       = "/opt/etc/happ-keenetic"
	stateFile    = "state.json"
	settingsFile = "settings.json"
	subMetaFile  = "sub_meta.json"
	staticFile   = "static.html"
	xrayBin      = "/opt/sbin/xray"
	singBoxBin   = "/opt/sbin/sing-box"
	xrayConfig   = "/opt/etc/xray/config.json"
	singConfig   = "/opt/etc/sing-box/config.json"
	cronFile     = "/opt/etc/crontab"
)

type AppSettings struct {
	ListenAddr       string `json:"listen_addr"`
	SocksPort        int    `json:"socks_port"`
	HttpPort         int    `json:"http_port"`
	RedirPort        int    `json:"redir_port"`
	CronCheck        bool   `json:"cron_check"`
	Engine           string `json:"engine"`
	RoutingMode      string `json:"routing_mode"`
	FailoverEnabled  bool   `json:"failover_enabled"`
	FailoverInterval int    `json:"failover_interval"`
	AuthUser         string `json:"auth_user"`
	AuthPass         string `json:"auth_pass"`
	TProxyEnabled    bool   `json:"tproxy_enabled"`
	DNSOverTunnel    bool   `json:"dns_over_tunnel"`
	DirectDomains    string `json:"direct_domains"`
}

type AppState struct {
	Subscriptions []SubEntry `json:"subscriptions"`
	ActiveSubID   string     `json:"active_sub_id"`
	ActiveTag     string     `json:"active_tag"`
	Connected     bool       `json:"connected"`
}

type SubEntry struct {
	ID       string            `json:"id"`
	URL      string            `json:"url"`
	Fallback string            `json:"fallback"`
	Title    string            `json:"title"`
	Headers  map[string]string `json:"headers"`
}

var (
	mu       sync.RWMutex
	settings AppSettings
	state    AppState
	subMeta  SubMeta

	failoverMu        sync.Mutex
	failoverFails     int
	lastFailoverCheck time.Time
)

func main() {
	os.MkdirAll(appDir, 0755)
	os.MkdirAll("/opt/etc/xray", 0755)
	os.MkdirAll("/opt/etc/sing-box", 0755)
	os.MkdirAll("/opt/var/log/xray", 0755)

	loadSettings()
	loadState()
	loadSubMeta()

	if settings.ListenAddr == "" {
		settings.ListenAddr = ":3333"
	}
	if settings.SocksPort == 0 {
		settings.SocksPort = 10808
	}
	if settings.HttpPort == 0 {
		settings.HttpPort = 10809
	}
	if settings.RedirPort == 0 {
		settings.RedirPort = 12345
	}
	if settings.Engine == "" {
		settings.Engine = "xray"
	}
	if settings.RoutingMode == "" {
		settings.RoutingMode = "none"
	}
	if settings.FailoverInterval == 0 {
		settings.FailoverInterval = 30
	}

	if !settings.TProxyEnabled && detectTProxySupport() {
		settings.TProxyEnabled = true
		saveSettings()
		log.Printf("TProxy support detected and enabled")
	}

	origAddr := settings.ListenAddr
	settings.ListenAddr = autoListenAddr(settings.ListenAddr)
	if settings.ListenAddr != origAddr {
		saveSettings()
		log.Printf("WARNING: web UI port busy, switched to %s", settings.ListenAddr)
	}

	mux := http.NewServeMux()
	api := func(fn http.HandlerFunc) http.HandlerFunc {
		return authMiddleware(fn)
	}

	mux.HandleFunc("/api/status", api(handleStatus))
	mux.HandleFunc("/api/settings", api(handleSettings))
	mux.HandleFunc("/api/subscriptions", api(handleSubscriptions))
	mux.HandleFunc("/api/sync", api(handleSync))
	mux.HandleFunc("/api/connect", api(handleConnect))
	mux.HandleFunc("/api/disconnect", api(handleDisconnect))
	mux.HandleFunc("/api/ping", api(handlePing))
	mux.HandleFunc("/api/awg-sub/", api(handleAWGSub))
	mux.HandleFunc("/api/share-links/", api(handleShareLinks))
	mux.HandleFunc("/api/singbox-config/", api(handleSingboxConfig))
	mux.HandleFunc("/", handleStatic)

	go failoverLoop()

	log.Printf("happ-keenetic v2.5 starting on %s", settings.ListenAddr)
	log.Fatal(http.ListenAndServe(settings.ListenAddr, mux))
}

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		user := settings.AuthUser
		pass := settings.AuthPass
		mu.RUnlock()

		if user != "" || pass != "" {
			u, p, ok := r.BasicAuth()
			if !ok || u != user || p != pass {
				w.Header().Set("WWW-Authenticate", `Basic realm="happ-keenetic"`)
				http.Error(w, "Unauthorized", 401)
				return
			}
		}
		next(w, r)
	}
}

func checkPortAvailable(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func findFreePort(host string, start int) int {
	if host == "" {
		host = "127.0.0.1"
	}
	for p := start; p < start+100; p++ {
		addr := fmt.Sprintf("%s:%d", host, p)
		if host == "" || host == "0.0.0.0" {
			addr = fmt.Sprintf(":%d", p)
		}
		if checkPortAvailable(addr) {
			return p
		}
	}
	return 0
}

func autoListenAddr(addr string) string {
	if checkPortAvailable(addr) {
		return addr
	}
	_, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 3333
	}
	free := findFreePort("", port+1)
	if free == 0 {
		log.Fatal("no free port found for web UI")
	}
	return fmt.Sprintf(":%d", free)
}

func detectTProxySupport() bool {
	err := exec.Command("sh", "-c", "lsmod | grep -q TPROXY || modprobe xt_TPROXY 2>/dev/null").Run()
	return err == nil
}

func proxyHealthCheck(socksPort int) bool {
	cmd := exec.Command("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
		"--connect-timeout", "3", "--max-time", "5",
		"--socks5-hostname", fmt.Sprintf("127.0.0.1:%d", socksPort),
		"http://www.gstatic.com/generate_204")
	out, err := cmd.Output()
	if err == nil {
		code := strings.TrimSpace(string(out))
		return code == "204" || code == "200"
	}
	return false
}

func failoverLoop() {
	for {
		time.Sleep(5 * time.Second)

		mu.RLock()
		enabled := settings.FailoverEnabled
		interval := settings.FailoverInterval
		connected := state.Connected
		socksPort := settings.SocksPort
		mu.RUnlock()

		if !enabled || interval <= 0 || !connected {
			continue
		}

		time.Sleep(time.Duration(interval-5) * time.Second)

		mu.RLock()
		if !state.Connected {
			mu.RUnlock()
			continue
		}
		subID := state.ActiveSubID
		tag := state.ActiveTag
		servers := subMeta.Servers[subID]
		mu.RUnlock()

		if len(servers) == 0 {
			continue
		}

		var currentSrv *ServerConfig
		var currentIdx int
		for i := range servers {
			if servers[i].Tag == tag {
				currentSrv = &servers[i]
				currentIdx = i
				break
			}
		}
		if currentSrv == nil {
			continue
		}

		failoverMu.Lock()
		lastFailoverCheck = time.Now()
		failoverMu.Unlock()

		ok := proxyHealthCheck(socksPort)
		if ok {
			failoverMu.Lock()
			failoverFails = 0
			failoverMu.Unlock()
			continue
		}

		failoverMu.Lock()
		failoverFails++
		ff := failoverFails
		failoverMu.Unlock()

		log.Printf("failover: proxy health check failed for %s (%s:%d), fail count: %d", tag, currentSrv.Address, currentSrv.Port, ff)

		if ff < 3 {
			continue
		}

		nextIdx := (currentIdx + 1) % len(servers)
		nextSrv := &servers[nextIdx]

		log.Printf("failover: switching from %s to %s (%s:%d)", tag, nextSrv.Tag, nextSrv.Address, nextSrv.Port)

		mu.Lock()
		state.ActiveTag = nextSrv.Tag
		mu.Unlock()
		saveState()

		if err := restartEngine(servers); err != nil {
			log.Printf("failover: restartEngine error: %v", err)
			continue
		}

		failoverMu.Lock()
		failoverFails = 0
		failoverMu.Unlock()
	}
}

func loadSettings() {
	p := filepath.Join(appDir, settingsFile)
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &settings)
}

func saveSettings() {
	b, _ := json.MarshalIndent(settings, "", "  ")
	os.WriteFile(filepath.Join(appDir, settingsFile), b, 0644)
}

func loadState() {
	p := filepath.Join(appDir, stateFile)
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &state)
}

func saveState() {
	b, _ := json.MarshalIndent(state, "", "  ")
	os.WriteFile(filepath.Join(appDir, stateFile), b, 0644)
}

func loadSubMeta() {
	p := filepath.Join(appDir, subMetaFile)
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &subMeta)
}

func saveSubMeta() {
	b, _ := json.MarshalIndent(subMeta, "", "  ")
	os.WriteFile(filepath.Join(appDir, subMetaFile), b, 0644)
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	mu.RLock()
	defer mu.RUnlock()

	portStatus := map[string]interface{}{}
	if state.Connected {
		portStatus["socks"] = true
		portStatus["http"] = true
		portStatus["redir"] = true
	} else {
		portStatus["socks"] = checkPortAvailable(fmt.Sprintf("127.0.0.1:%d", settings.SocksPort))
		portStatus["http"] = checkPortAvailable(fmt.Sprintf("127.0.0.1:%d", settings.HttpPort))
		portStatus["redir"] = checkPortAvailable(fmt.Sprintf("0.0.0.0:%d", settings.RedirPort))
	}

	failoverMu.Lock()
	ff := failoverFails
	lfc := lastFailoverCheck
	failoverMu.Unlock()

	tproxySupported := detectTProxySupport()

	resp := map[string]interface{}{
		"settings": settings,
		"state":    state,
		"sub_meta": subMeta,
		"engines":  []string{"xray", "sing-box"},
		"routing_modes":    []string{"none", "redirect"},
		"port_status":      portStatus,
		"tproxy_supported": tproxySupported,
		"failover": map[string]interface{}{
			"fails":           ff,
			"last_check":      lfc.Format("15:04:05"),
			"last_check_unix": lfc.Unix(),
		},
	}
	json.NewEncoder(w).Encode(resp)
}

func handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var s AppSettings
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		if s.ListenAddr != "" {
			settings.ListenAddr = s.ListenAddr
		}
		if s.Engine != "" {
			settings.Engine = s.Engine
		}
		if s.RoutingMode != "" {
			settings.RoutingMode = s.RoutingMode
		}
		if s.SocksPort != 0 {
			settings.SocksPort = s.SocksPort
		}
		if s.HttpPort != 0 {
			settings.HttpPort = s.HttpPort
		}
		if s.RedirPort != 0 {
			settings.RedirPort = s.RedirPort
		}
		settings.CronCheck = s.CronCheck
		settings.FailoverEnabled = s.FailoverEnabled
		if s.FailoverInterval > 0 {
			settings.FailoverInterval = s.FailoverInterval
		}
		settings.AuthUser = s.AuthUser
		settings.AuthPass = s.AuthPass
		settings.TProxyEnabled = s.TProxyEnabled
		settings.DNSOverTunnel = s.DNSOverTunnel
		if s.DirectDomains != "" {
			settings.DirectDomains = s.DirectDomains
		}
		mu.Unlock()
		saveSettings()
		updateCron()
	}
	handleStatus(w, r)
}

func handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()

	switch r.Method {
	case http.MethodGet:
		json.NewEncoder(w).Encode(state.Subscriptions)

	case http.MethodPost:
		var sub SubEntry
		if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if sub.ID == "" {
			sub.ID = hashURL(sub.URL)
		}
		if sub.Headers == nil {
			sub.Headers = map[string]string{}
		}
		state.Subscriptions = append(state.Subscriptions, sub)
		saveState()
		json.NewEncoder(w).Encode(sub)

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		filtered := make([]SubEntry, 0, len(state.Subscriptions))
		for _, s := range state.Subscriptions {
			if s.ID != id {
				filtered = append(filtered, s)
			}
		}
		state.Subscriptions = filtered
		if state.ActiveSubID == id {
			state.ActiveSubID = ""
			state.ActiveTag = ""
			state.Connected = false
			stopEngine()
		}
		saveState()
		w.WriteHeader(204)
	}
}

func handleSync(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()

	var allServers []ServerConfig
	newMeta := SubMeta{Servers: map[string][]ServerConfig{}}

	for _, sub := range state.Subscriptions {
		if sub.URL == "" {
			continue
		}
		result, err := fetchSubscription(sub.URL, sub.Fallback, sub.Headers)
		if err != nil {
			log.Printf("sync error for %s: %v", sub.URL, err)
			if cached, ok := subMeta.Servers[sub.ID]; ok && len(cached) > 0 {
				log.Printf("sync: using cached servers for %s (%d servers)", sub.ID, len(cached))
				newMeta.Servers[sub.ID] = cached
				allServers = append(allServers, cached...)
			}
			continue
		}
		newMeta.ProfileTitle = result.ProfileTitle
		newMeta.ProfileUpdateInterval = result.ProfileUpdateInterval
		newMeta.SubscriptionUserinfo = result.SubscriptionUserinfo
		newMeta.SupportURL = result.SupportURL
		newMeta.FallbackURL = result.FallbackURL
		newMeta.Announce = result.Announce

		activeFound := false
		for i := range result.Servers {
			result.Servers[i].SubID = sub.ID
			if result.Servers[i].Tag == state.ActiveTag {
				activeFound = true
			}
		}
		if !activeFound && state.ActiveSubID == sub.ID && len(result.Servers) > 0 {
			state.ActiveTag = result.Servers[0].Tag
		}

		newMeta.Servers[sub.ID] = result.Servers
		allServers = append(allServers, result.Servers...)
	}

	subMeta = newMeta
	saveSubMeta()
	saveState()

	updateCron()

	resp := map[string]interface{}{
		"ok":      true,
		"servers": allServers,
		"meta":    subMeta,
	}
	json.NewEncoder(w).Encode(resp)
}

func handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	var req struct {
		SubID string `json:"sub_id"`
		Tag   string `json:"tag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}

	mu.Lock()
	defer mu.Unlock()

	servers, ok := subMeta.Servers[req.SubID]
	if !ok {
		http.Error(w, "subscription not found", 404)
		return
	}

	var selected *ServerConfig
	for i := range servers {
		if servers[i].Tag == req.Tag {
			selected = &servers[i]
			break
		}
	}
	if selected == nil {
		http.Error(w, "server not found", 404)
		return
	}

	state.ActiveSubID = req.SubID
	state.ActiveTag = req.Tag
	state.Connected = true
	saveState()

	if err := restartEngine(servers); err != nil {
		state.Connected = false
		saveState()
		http.Error(w, err.Error(), 500)
		return
	}

	w.WriteHeader(204)
}

func handleDisconnect(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	state.Connected = false
	state.ActiveTag = ""
	saveState()
	stopEngine()
	w.WriteHeader(204)
}

func handlePing(w http.ResponseWriter, r *http.Request) {
	tag := r.URL.Query().Get("tag")
	subID := r.URL.Query().Get("sub_id")

	mu.RLock()
	servers, ok := subMeta.Servers[subID]
	mu.RUnlock()
	if !ok {
		http.Error(w, "not found", 404)
		return
	}

	var srv *ServerConfig
	for i := range servers {
		if servers[i].Tag == tag {
			srv = &servers[i]
			break
		}
	}
	if srv == nil {
		http.Error(w, "server not found", 404)
		return
	}

	timeout := 3 * time.Second
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(srv.Address, strconv.Itoa(srv.Port)), timeout)
	duration := time.Since(start)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "error": err.Error(), "ms": int(duration.Milliseconds())})
		return
	}
	conn.Close()
	json.NewEncoder(w).Encode(map[string]interface{}{"ok": true, "ms": int(duration.Milliseconds())})
}

func handleAWGSub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", 405)
		return
	}
	subID := strings.TrimPrefix(r.URL.Path, "/api/awg-sub/")
	if subID == "" {
		http.Error(w, "missing sub_id", 400)
		return
	}

	mu.RLock()
	servers, ok := subMeta.Servers[subID]
	mu.RUnlock()
	if !ok {
		http.Error(w, "subscription not found", 404)
		return
	}

	outbounds := make([]map[string]interface{}, 0, len(servers))
	for _, srv := range servers {
		sb := ToSingboxOutbound(srv.Outbound, srv.Name)
		if sb != nil {
			outbounds = append(outbounds, sb)
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Subscription-Userinfo", subMeta.SubscriptionUserinfo)
	w.Header().Set("Profile-Title", subMeta.ProfileTitle)
	w.Header().Set("Profile-Update-Interval", subMeta.ProfileUpdateInterval)
	json.NewEncoder(w).Encode(outbounds)
}

func handleShareLinks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", 405)
		return
	}
	subID := strings.TrimPrefix(r.URL.Path, "/api/share-links/")
	if subID == "" {
		http.Error(w, "missing sub_id", 400)
		return
	}

	mu.RLock()
	servers, ok := subMeta.Servers[subID]
	mu.RUnlock()
	if !ok {
		http.Error(w, "subscription not found", 404)
		return
	}

	var lines []string
	for _, srv := range servers {
		sb := ToSingboxOutbound(srv.Outbound, srv.Name)
		if sb != nil {
			if link := ToShareLink(sb); link != "" {
				lines = append(lines, link)
			}
		}
	}

	body := strings.Join(lines, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(body))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Subscription-Userinfo", subMeta.SubscriptionUserinfo)
	w.Header().Set("Profile-Title", subMeta.ProfileTitle)
	w.Write([]byte(encoded))
}

func handleSingboxConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", 405)
		return
	}
	subID := strings.TrimPrefix(r.URL.Path, "/api/singbox-config/")
	if subID == "" {
		http.Error(w, "missing sub_id", 400)
		return
	}

	mu.RLock()
	servers, ok := subMeta.Servers[subID]
	mu.RUnlock()
	if !ok {
		http.Error(w, "subscription not found", 404)
		return
	}

	tag := r.URL.Query().Get("tag")
	var selected *ServerConfig
	for i := range servers {
		if tag == "" || servers[i].Tag == tag {
			selected = &servers[i]
			break
		}
	}
	if selected == nil {
		http.Error(w, "server not found", 404)
		return
	}

	sb := ToSingboxOutbound(selected.Outbound, selected.Name)
	if sb == nil {
		http.Error(w, "unsupported protocol", 500)
		return
	}

	cfg := map[string]interface{}{
		"log": map[string]interface{}{
			"level":  "warn",
			"output": "/opt/var/log/xray/error.log",
		},
		"inbounds": []map[string]interface{}{
			{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": settings.SocksPort},
			{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": settings.HttpPort},
		},
		"outbounds": []map[string]interface{}{
			sb,
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"},
		},
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	b, _ := json.MarshalIndent(cfg, "", "  ")
	w.Write(b)
}

func handleStatic(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(filepath.Join(appDir, staticFile))
	if err != nil {
		http.Error(w, "UI not found", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

func restartEngine(servers []ServerConfig) error {
	stopEngine()

	socksPort := settings.SocksPort
	httpPort := settings.HttpPort
	redirPort := settings.RedirPort

	if !checkPortAvailable(fmt.Sprintf("127.0.0.1:%d", socksPort)) {
		free := findFreePort("127.0.0.1", socksPort+1)
		if free == 0 {
			return fmt.Errorf("no free port for socks")
		}
		log.Printf("WARNING: socks port %d busy, using %d", socksPort, free)
		socksPort = free
	}
	if !checkPortAvailable(fmt.Sprintf("127.0.0.1:%d", httpPort)) {
		free := findFreePort("127.0.0.1", httpPort+1)
		if free == 0 {
			return fmt.Errorf("no free port for http")
		}
		log.Printf("WARNING: http port %d busy, using %d", httpPort, free)
		httpPort = free
	}
	if settings.RoutingMode == "redirect" && !checkPortAvailable(fmt.Sprintf(":%d", redirPort)) {
		free := findFreePort("", redirPort+1)
		if free == 0 {
			return fmt.Errorf("no free port for redirect")
		}
		log.Printf("WARNING: redirect port %d busy, using %d", redirPort, free)
		redirPort = free
	}

	var cfg map[string]interface{}
	activeTag := ""
	if len(servers) > 0 {
		mu.RLock()
		activeTag = state.ActiveTag
		mu.RUnlock()
		if activeTag == "" {
			activeTag = servers[0].Tag
		}
	}

	if settings.Engine == "xray" {
		cfg = buildXrayConfig(servers, activeTag, socksPort, httpPort, redirPort)
	} else {
		cfg = buildSingboxConfig(servers, activeTag, socksPort, httpPort, redirPort)
	}

	b, _ := json.MarshalIndent(cfg, "", "  ")
	configPath := xrayConfig
	if settings.Engine == "sing-box" {
		configPath = singConfig
	}
	if err := os.WriteFile(configPath, b, 0644); err != nil {
		return err
	}

	bin := xrayBin
	if settings.Engine == "sing-box" {
		bin = singBoxBin
	}
	cmd := exec.Command(bin, "-c", configPath)
	if err := cmd.Start(); err != nil {
		return err
	}

	time.Sleep(500 * time.Millisecond)

	if settings.RoutingMode == "redirect" {
		applyRedirectRules(true, redirPort)
	}

	return nil
}

func stopEngine() {
	exec.Command("killall", "-9", "xray").Run()
	exec.Command("killall", "-9", "sing-box").Run()
	applyRedirectRules(false, 0)
}

func applyRedirectRules(enable bool, redirPort int) {
	if enable {
		if settings.TProxyEnabled {
			exec.Command("sh", "-c", fmt.Sprintf(`ip rule add fwmark 1 table 100 2>/dev/null
ip route add local 0.0.0.0/0 dev lo table 100 2>/dev/null
iptables -t mangle -N HAPP_REDIR 2>/dev/null
iptables -t mangle -F HAPP_REDIR
iptables -t mangle -A HAPP_REDIR -d 0.0.0.0/8 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 10.0.0.0/8 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 127.0.0.0/8 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 169.254.0.0/16 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 172.16.0.0/12 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 192.168.0.0/16 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 224.0.0.0/4 -j RETURN
iptables -t mangle -A HAPP_REDIR -d 240.0.0.0/4 -j RETURN
iptables -t mangle -A HAPP_REDIR -p tcp -j TPROXY --on-port %d --tproxy-mark 1
iptables -t mangle -A HAPP_REDIR -p udp -j TPROXY --on-port %d --tproxy-mark 1
iptables -t mangle -C PREROUTING -j HAPP_REDIR 2>/dev/null || iptables -t mangle -A PREROUTING -j HAPP_REDIR`, redirPort, redirPort)).Run()
		} else {
			exec.Command("sh", "-c", fmt.Sprintf(`iptables -t nat -N HAPP_REDIR 2>/dev/null
iptables -t nat -F HAPP_REDIR
iptables -t nat -A HAPP_REDIR -d 127.0.0.0/8 -j RETURN
iptables -t nat -A HAPP_REDIR -d 192.168.0.0/16 -j RETURN
iptables -t nat -A HAPP_REDIR -d 10.0.0.0/8 -j RETURN
iptables -t nat -A HAPP_REDIR -p tcp --dport 80 -j REDIRECT --to-ports %d
iptables -t nat -A HAPP_REDIR -p tcp --dport 443 -j REDIRECT --to-ports %d
iptables -t nat -A HAPP_REDIR -p udp --dport 53 -j REDIRECT --to-ports %d
iptables -t nat -C PREROUTING -j HAPP_REDIR 2>/dev/null || iptables -t nat -A PREROUTING -j HAPP_REDIR`, redirPort, redirPort, redirPort)).Run()
		}
	} else {
		exec.Command("sh", "-c", `iptables -t nat -D PREROUTING -j HAPP_REDIR 2>/dev/null
iptables -t nat -F HAPP_REDIR 2>/dev/null
iptables -t nat -X HAPP_REDIR 2>/dev/null
iptables -t mangle -D PREROUTING -j HAPP_REDIR 2>/dev/null
iptables -t mangle -F HAPP_REDIR 2>/dev/null
iptables -t mangle -X HAPP_REDIR 2>/dev/null
ip rule del fwmark 1 table 100 2>/dev/null
ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null`).Run()
	}
}

func deepCopyMap(m map[string]interface{}) map[string]interface{} {
	b, _ := json.Marshal(m)
	var out map[string]interface{}
	json.Unmarshal(b, &out)
	return out
}

func buildXrayConfig(servers []ServerConfig, activeTag string, socksPort, httpPort, redirPort int) map[string]interface{} {
	inbounds := []map[string]interface{}{
		{
			"tag":      "socks-in",
			"listen":   "127.0.0.1",
			"port":     socksPort,
			"protocol": "socks",
			"settings": map[string]interface{}{"auth": "noauth", "udp": true},
		},
		{
			"tag":      "http-in",
			"listen":   "127.0.0.1",
			"port":     httpPort,
			"protocol": "http",
			"settings": map[string]interface{}{},
		},
	}

	if settings.RoutingMode == "redirect" {
		redirInbound := map[string]interface{}{
			"tag":      "redir-in",
			"protocol": "dokodemo-door",
			"listen":   "0.0.0.0",
			"port":     redirPort,
			"settings": map[string]interface{}{"network": "tcp,udp", "followRedirect": true},
			"sniffing": map[string]interface{}{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
			},
		}
		if settings.TProxyEnabled {
			redirInbound["streamSettings"] = map[string]interface{}{
				"sockopt": map[string]interface{}{"tproxy": "tproxy"},
			}
		}
		inbounds = append(inbounds, redirInbound)
	}

	outbounds := make([]map[string]interface{}, 0, len(servers)+2)
	proxyTags := make([]string, 0, len(servers))

	for i, srv := range servers {
		ob := deepCopyMap(srv.Outbound)
		tag := fmt.Sprintf("proxy-%d", i+1)
		if i == 0 {
			tag = "proxy"
		}
		ob["tag"] = tag
		outbounds = append(outbounds, ob)
		proxyTags = append(proxyTags, tag)
	}

	outbounds = append(outbounds,
		map[string]interface{}{"protocol": "freedom", "tag": "direct", "settings": map[string]interface{}{"domainStrategy": "UseIP"}},
		map[string]interface{}{"protocol": "blackhole", "tag": "block", "settings": map[string]interface{}{"response": map[string]interface{}{"type": "http"}}},
	)

	cfg := map[string]interface{}{
		"log": map[string]interface{}{
			"access":   "",
			"error":    "/opt/var/log/xray/error.log",
			"loglevel": "warning",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}

	if settings.DNSOverTunnel {
		cfg["dns"] = map[string]interface{}{
			"tag": "dns-internal",
			"servers": []map[string]interface{}{
				{"address": "8.8.8.8", "port": 53, "domains": []string{"geosite:google", "geosite:netflix", "geosite:telegram"}},
				{"address": "1.1.1.1", "port": 53, "domains": []string{"geosite:google"}},
				{"address": "77.88.8.8", "port": 53, "domains": []string{"geosite:category-ru"}, "expectIPs": []string{"geoip:ru"}},
				{"address": "localhost", "port": 53},
			},
			"queryStrategy": "UseIP",
		}
	}

	if len(servers) > 1 {
		cfg["burstObservatory"] = map[string]interface{}{
			"pingConfig": map[string]interface{}{
				"destination":  "http://www.gstatic.com/generate_204",
				"interval":     "2m",
				"connectivity": "",
				"timeout":      "3s",
				"sampling":     3,
			},
			"subjectSelector": []string{"proxy-"},
		}
		cfg["observatory"] = map[string]interface{}{
			"pingConfig": map[string]interface{}{
				"destination":  "http://www.gstatic.com/generate_204",
				"interval":     "2m",
				"connectivity": "",
				"timeout":      "3s",
				"sampling":     3,
			},
			"subjectSelector": []string{"proxy-"},
		}
	}

	rules := []map[string]interface{}{
		{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "direct"},
		{"type": "field", "domain": []string{"geosite:category-ads-all", "geosite:google-ads"}, "outboundTag": "block"},
	}

	if settings.DirectDomains != "" {
		domains := strings.Split(settings.DirectDomains, ",")
		for i := range domains {
			domains[i] = strings.TrimSpace(domains[i])
		}
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"domain":      domains,
			"outboundTag": "direct",
		})
	}

	rules = append(rules,
		map[string]interface{}{"type": "field", "ip": []string{"geoip:private", "geoip:ru"}, "outboundTag": "direct"},
	)

	if len(servers) > 1 {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"network":     "tcp,udp",
			"balancerTag": "Auto_Balancer",
		})
		cfg["routing"] = map[string]interface{}{
			"domainStrategy": "IPIfNonMatch",
			"domainMatcher":  "hybrid",
			"balancers": []map[string]interface{}{
				{
					"tag":      "Auto_Balancer",
					"selector": []string{"proxy-"},
					"strategy": map[string]interface{}{
						"type": "leastLoad",
						"settings": map[string]interface{}{
							"maxRTT":    "1500ms",
							"expected":  7,
							"baselines": []string{"200ms", "500ms"},
							"tolerance": 0,
						},
					},
					"fallbackTag": "proxy-1",
				},
			},
			"rules": rules,
		}
	} else {
		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"network":     "tcp,udp",
			"outboundTag": "proxy",
		})
		cfg["routing"] = map[string]interface{}{
			"domainStrategy": "IPIfNonMatch",
			"domainMatcher":  "hybrid",
			"rules":          rules,
		}
	}

	return cfg
}

func buildSingboxConfig(servers []ServerConfig, activeTag string, socksPort, httpPort, redirPort int) map[string]interface{} {
	inbounds := []map[string]interface{}{
		{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort},
		{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": httpPort},
	}

	if settings.RoutingMode == "redirect" {
		redir := map[string]interface{}{
			"type":                       "redirect",
			"tag":                        "redir-in",
			"listen":                     "0.0.0.0",
			"listen_port":                redirPort,
			"sniff":                      true,
			"sniff_override_destination": false,
		}
		inbounds = append(inbounds, redir)
	}

	outbounds := make([]map[string]interface{}, 0, len(servers)+2)
	for i, srv := range servers {
		sb := ToSingboxOutbound(srv.Outbound, srv.Name)
		if sb == nil {
			continue
		}
		tag := fmt.Sprintf("proxy-%d", i+1)
		if i == 0 {
			tag = "proxy"
		}
		sb["tag"] = tag
		outbounds = append(outbounds, sb)
	}

	outbounds = append(outbounds,
		map[string]interface{}{"type": "direct", "tag": "direct"},
		map[string]interface{}{"type": "block", "tag": "block"},
	)

	cfg := map[string]interface{}{
		"log": map[string]interface{}{
			"level":  "warn",
			"output": "/opt/var/log/xray/error.log",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}

	if settings.DNSOverTunnel {
		cfg["dns"] = map[string]interface{}{
			"servers": []map[string]interface{}{
				{"tag": "dns-proxy", "address": "tls://1.1.1.1", "address_resolver": "dns-direct", "detour": "proxy"},
				{"tag": "dns-direct", "address": "udp://77.88.8.8", "detour": "direct"},
			},
			"rules": []map[string]interface{}{
				{"domain_suffix": []string{".ru", ".рф"}, "server": "dns-direct"},
				{"outbound": "any", "server": "dns-proxy"},
			},
		}
	}

	rules := []map[string]interface{}{
		{"protocol": "dns", "outbound": "direct"},
		{"protocol": "bittorrent", "outbound": "direct"},
	}

	if settings.DirectDomains != "" {
		domains := strings.Split(settings.DirectDomains, ",")
		for i := range domains {
			domains[i] = strings.TrimSpace(domains[i])
		}
		rules = append(rules, map[string]interface{}{
			"domain_suffix": domains,
			"outbound":      "direct",
		})
	}

	rules = append(rules,
		map[string]interface{}{"ip_is_private": true, "outbound": "direct"},
		map[string]interface{}{"network": "tcp,udp", "outbound": "proxy"},
	)

	cfg["route"] = map[string]interface{}{
		"auto_detect_interface": true,
		"rules":                 rules,
	}

	return cfg
}

func fetchSubscription(urlStr, fallback string, headers map[string]string) (*SubscriptionResult, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("GET", urlStr, nil)
	if err != nil {
		if fallback != "" {
			return fetchSubscription(fallback, "", headers)
		}
		return nil, err
	}

	req.Header.Set("User-Agent", "happ-keenetic/2.5")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		if fallback != "" {
			return fetchSubscription(fallback, "", headers)
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode <= 599 && fallback != "" {
		return fetchSubscription(fallback, "", headers)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	result := &SubscriptionResult{}
	if v := resp.Header.Get("Subscription-Userinfo"); v != "" {
		result.SubscriptionUserinfo = v
	}
	if v := resp.Header.Get("Profile-Title"); v != "" {
		result.ProfileTitle = v
	}
	if v := resp.Header.Get("Profile-Update-Interval"); v != "" {
		result.ProfileUpdateInterval = v
	}
	if v := resp.Header.Get("Support-Url"); v != "" {
		result.SupportURL = v
	}
	if v := resp.Header.Get("Fallback-Url"); v != "" {
		result.FallbackURL = v
	}
	if v := resp.Header.Get("Announce"); v != "" {
		result.Announce = v
	}

	servers, err := ParseSubscription(body)
	if err != nil {
		return nil, err
	}
	result.Servers = servers
	return result, nil
}

func updateCron() {
	mu.RLock()
	enabled := settings.CronCheck
	mu.RUnlock()

	var content string
	if enabled {
		content = fmt.Sprintf("*/5 * * * * root cd %s && ./happ-keenetic -sync 2>&1 | logger -t happ-keenetic\n", appDir)
	}
	os.WriteFile(cronFile, []byte(content), 0644)
}

func hashURL(s string) string {
	h := sha256.New()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))[:8]
}

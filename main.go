// Tsubasa 节点管理面板：模仿 mio-panel 的管理方式，管理多节点 tsubasa-tun 服务。
// 全部节点为 slugger 313.05 拟态型（Wire Protocol v2，look=quic）：
// 每节点独立端口块、独立随机密码、独立 tun 网段与独立进程；
// iptables 计数流量，配额/到期自动停用，崩溃自动拉起。
// 旧 300.07（Wire v1）节点不保留：升级后旧链接失效，需用新链接重新导入，
// 客户端须为 slugger v3.3.2 或官方 313（自研 v300.07 核心客户端连不了）。
package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	panelVersion = "313.05-panel.3"
	autoPortMin  = 30000
	autoPortMax  = 40000
	// 每节点占连续 33 个端口：主端口 P（UDP+TCP 同号）、跳跃段
	// P..P+31（313 服务端原生 -listen 端口段，不挂 nft 转发）、
	// Fake-TCP 端口 P+32。
	hopSpan       = 32
	portBlockSize = hopSpan + 1
	lookSite      = "www.cloudflare.com:443"
	lookSNI       = "www.cloudflare.com"
	// 每节点 tun 网段 10.10.<seq>.0/24，seq 1..250
	subnetSeqMax = 250
	fwComment    = "tsubasa-panel"

	// 节点进程跑久了会卡死（收到握手 init 不回 PQ 包，2026-12-23 与
	// 2026-12-25 在 joy 两次复现，间隔约 2 天，重启即愈，根因未定）。
	// 预防式滚动重启：进程年龄满 40 小时且 10 分钟无流量时自动重启，
	// 不打断正在用的连接；满 72 小时无条件重启兜底（卡死后握手重试
	// 本身会产生流量、看起来像"活跃"，只能靠硬上限收尾）。
	nodeRestartAge     = 40 * time.Hour
	nodeRestartHardAge = 72 * time.Hour
	nodeRestartIdle    = 10 * time.Minute
)

var (
	errBadName   = errors.New("bad name")
	errBadPort   = errors.New("bad port")
	errPortUsed  = errors.New("port used")
	errNoPort    = errors.New("no free port")
	errNoSubnet  = errors.New("no free subnet")
	errBadQuota  = errors.New("bad quota")
	errBadExpire = errors.New("bad expire")
)

var okMessages = map[string]string{
	"created": "节点已创建并启动。",
	"deleted": "节点已删除，端口与密码已失效。",
	"limits":  "流量上限和到期时间已保存。",
	"batch":   "批量操作已成功完成。",
}

var errMessages = map[string]string{
	"name":     "节点名称不能超过 128 个字，也不能包含控制字符。",
	"port":     "主端口须满足主端口+32 不超过 65535（每节点占连续 33 个端口）。",
	"portused": "该主端口的 33 端口块（主端口到主端口+32）与已有节点或系统监听冲突（TCP 或 UDP）。",
	"noport":   "30000 到 40000 之间已无可用的连续 33 端口块。",
	"nosubnet": "tun 网段已用完（最多 250 个节点）。",
	"quota":    "流量上限需要是不小于 0 的数字（支持 GB/MB），留空表示不限制。",
	"expire":   "到期时间格式不正确，请重新选择，留空表示不限期。",
	"missing":  "节点不存在。",
	"save":     "保存失败，请查看面板日志。",
}

type Node struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Port           int    `json:"port"`
	Password       string `json:"password"`
	SubnetSeq      int    `json:"subnet_seq"`
	Enabled        bool   `json:"enabled"`
	ManualDisabled bool   `json:"manual_disabled,omitempty"`
	QuotaDisabled  bool   `json:"quota_disabled,omitempty"`
	QuotaBytes     uint64 `json:"quota_bytes"`
	ExpireAt       string `json:"expire_at"`
	CreatedAt      string `json:"created_at"`
	Traffic        uint64 `json:"traffic_bytes"`
	LastSeen       int64  `json:"last_seen,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	lastCount      uint64
}

func (n *Node) subnet() string  { return fmt.Sprintf("10.10.%d.0/24", n.SubnetSeq) }
func (n *Node) tunAddr() string { return fmt.Sprintf("10.10.%d.1/24", n.SubnetSeq) }

// Port 是端口块的起始（主端口）；跳跃段与 Fake-TCP 端口由此派生，
// 不单独存 state，旧 state 节点迁移时只需校验/重分配 Port。
func (n *Node) hopStart() int    { return n.Port }
func (n *Node) hopEnd() int      { return n.Port + hopSpan - 1 }
func (n *Node) fakeTCPPort() int { return n.Port + hopSpan }
func (n *Node) hopRange() string { return fmt.Sprintf("%d-%d", n.hopStart(), n.hopEnd()) }

type State struct {
	AdminUser  string  `json:"admin_user"`
	AdminHash  string  `json:"admin_hash"`
	APIToken   string  `json:"api_token,omitempty"`
	NextSubnet int     `json:"next_subnet,omitempty"`
	Nodes      []*Node `json:"nodes"`
}

type session struct {
	CSRF string
	Exp  time.Time
}

type failState struct {
	n     int
	start time.Time
	block time.Time
}

type Panel struct {
	mu       sync.Mutex
	state    *State
	dataDir  string
	tunBin   string
	host     string
	sessions map[string]session
	fails    map[string]*failState
	procs    map[string]*exec.Cmd
	// procStarted 记录每个节点进程的启动时刻，用于年龄滚动重启。
	// 只存内存：面板重启时节点本来就会被重新拉起，年龄从零算起。
	procStarted map[string]time.Time

	startNodeFn func(n *Node)
	stopNodeFn  func(n *Node)
	isRunningFn func(n *Node) bool
	ensureFWFn  func(n *Node)
	removeFWFn  func(n *Node)
	trafficFn   func(n *Node) uint64
	portBusyFn  func(port int) bool
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

var (
	flagListen = flag.String("listen", "0.0.0.0:7444", "panel listen address")
	flagData   = flag.String("data", "/etc/tsubasa-panel", "data directory")
	flagTunBin = flag.String("tsubasa-bin", envOr("TSUBASA_BIN", "/usr/local/bin/tsubasa-tun-slugger"), "slugger 313.05 tsubasa-tun binary path (env TSUBASA_BIN)")
	flagHost   = flag.String("host", "", "public host used in node links")
	flagCert   = flag.String("cert", "", "TLS cert file (optional)")
	flagKey    = flag.String("key", "", "TLS key file (optional)")
)

func newPanel(dataDir, tunBin, host string) *Panel {
	p := &Panel{
		dataDir:     dataDir,
		tunBin:      tunBin,
		host:        strings.TrimSpace(host),
		sessions:    map[string]session{},
		fails:       map[string]*failState{},
		procs:       map[string]*exec.Cmd{},
		procStarted: map[string]time.Time{},
	}
	p.startNodeFn = p.defaultStartNodeLocked
	p.stopNodeFn = p.defaultStopNodeLocked
	p.isRunningFn = p.defaultIsRunningLocked
	p.ensureFWFn = ensureNodeFirewall
	p.removeFWFn = removeNodeFirewall
	p.trafficFn = nodeTraffic
	p.portBusyFn = systemPortBusy
	return p
}

func main() {
	flag.Parse()
	p := newPanel(*flagData, *flagTunBin, *flagHost)
	if err := os.MkdirAll(filepath.Join(p.dataDir, "nodes"), 0o750); err != nil {
		log.Fatal(err)
	}
	if err := p.loadState(); err != nil {
		log.Fatal(err)
	}
	p.mu.Lock()
	changed := false
	now := time.Now()
	for _, n := range p.state.Nodes {
		if p.enforceNodeLocked(n, now) {
			changed = true
		}
	}
	if changed {
		_ = p.saveStateLocked()
	}
	p.mu.Unlock()
	go p.watchdog()

	srv := &http.Server{
		Addr:              *flagListen,
		Handler:           p.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	scheme := "http"
	if *flagCert != "" && *flagKey != "" {
		scheme = "https"
	}
	log.Printf("tsubasa panel %s (313 mimic nodes, bin=%s) listening on %s://%s (host=%s)", panelVersion, p.tunBin, scheme, *flagListen, p.host)
	var err error
	if scheme == "https" {
		err = srv.ListenAndServeTLS(*flagCert, *flagKey)
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatal(err)
}

func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/nodes", p.handleAPIListNodes)
	mux.HandleFunc("POST /api/nodes", p.handleAPICreateNode)
	mux.HandleFunc("DELETE /api/nodes/expired", p.handleAPIPurgeExpired)
	mux.HandleFunc("GET /api/nodes/{id}/link", p.handleAPINodeLink)
	mux.HandleFunc("GET /api/nodes/{id}", p.handleAPIGetNode)
	mux.HandleFunc("PUT /api/nodes/{id}", p.handleAPIUpdateNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", p.handleAPIDeleteNode)
	mux.HandleFunc("/login", p.handleLogin)
	mux.HandleFunc("/logout", p.handleLogout)
	mux.HandleFunc("/nodes/add", p.handleAdd)
	mux.HandleFunc("/nodes/toggle", p.handleToggle)
	mux.HandleFunc("/nodes/delete", p.handleDelete)
	mux.HandleFunc("/nodes/limits", p.handleLimits)
	mux.HandleFunc("/nodes/batch", p.handleBatch)
	mux.HandleFunc("/", p.handleIndex)
	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Robots-Tag", "noindex")
		next.ServeHTTP(w, r)
	})
}

// ---------- state ----------

func (p *Panel) statePath() string { return filepath.Join(p.dataDir, "state.json") }
func (p *Panel) adminPath() string { return filepath.Join(p.dataDir, "panel-admin.txt") }

func (p *Panel) loadState() error {
	data, err := os.ReadFile(p.statePath())
	if err == nil {
		p.state = &State{}
		if err := json.Unmarshal(data, p.state); err != nil {
			return err
		}
		dirty := false
		now := time.Now()
		maxSeq := 0
		for _, n := range p.state.Nodes {
			if n.SubnetSeq > maxSeq {
				maxSeq = n.SubnetSeq
			}
			if !n.Enabled && !n.ManualDisabled && !n.QuotaDisabled {
				if n.isOverQuota() {
					n.QuotaDisabled = true
					dirty = true
				} else if !n.isExpired(now) {
					n.ManualDisabled = true
					dirty = true
				}
			}
		}
		if p.migratePortBlocksLocked() {
			dirty = true
		}
		if p.state.NextSubnet <= maxSeq {
			p.state.NextSubnet = maxSeq + 1
			dirty = true
		}
		if p.state.APIToken == "" {
			p.state.APIToken = randomHex(32)
			dirty = true
			if werr := ensureAdminTokenFile(p.adminPath(), p.state.APIToken); werr != nil {
				log.Printf("write api_token to %s: %v", p.adminPath(), werr)
			}
		}
		if envUser := strings.TrimSpace(os.Getenv("ADMIN_USER")); envUser != "" && envUser != p.state.AdminUser {
			p.state.AdminUser = envUser
			dirty = true
		}
		if envPass := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD")); envPass != "" && !checkPassword(envPass, p.state.AdminHash) {
			p.state.AdminHash = hashPassword(envPass)
			dirty = true
		}
		if dirty {
			return p.saveStateLocked()
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	adminUser := envOr("ADMIN_USER", "admin")
	password := strings.TrimSpace(os.Getenv("ADMIN_PASSWORD"))
	if password == "" {
		password = randomToken(12)
	}
	apiToken := randomHex(32)
	p.state = &State{
		AdminUser:  adminUser,
		AdminHash:  hashPassword(password),
		APIToken:   apiToken,
		NextSubnet: 1,
	}
	if err := p.saveStateLocked(); err != nil {
		return err
	}
	content := fmt.Sprintf("username: %s\npassword: %s\napi_token: %s\n", adminUser, password, apiToken)
	if err := writeAtomic(p.adminPath(), []byte(content), 0o600); err != nil {
		return err
	}
	log.Printf("first run: admin credentials and api_token written to %s", p.adminPath())
	return nil
}

func ensureAdminTokenFile(path, token string) error {
	if path == "" || token == "" {
		return nil
	}
	existing, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if bytes.Contains(existing, []byte("api_token")) {
		return nil
	}
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		existing = append(existing, '\n')
	}
	existing = append(existing, []byte("api_token: "+token+"\n")...)
	return writeAtomic(path, existing, 0o600)
}

func (p *Panel) saveStateLocked() error {
	data, err := json.MarshalIndent(p.state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomic(p.statePath(), data, 0o600)
}

func hashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key, _ := pbkdf2.Key(sha256.New, password, salt, 100_000, 32)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(key)
}

func checkPassword(password, stored string) bool {
	parts := strings.SplitN(stored, ":", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[0])
	want, err2 := hex.DecodeString(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	key, _ := pbkdf2.Key(sha256.New, password, salt, 100_000, 32)
	return subtle.ConstantTimeCompare(key, want) == 1
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------- node lifecycle ----------

func (n *Node) isOverQuota() bool { return n.QuotaBytes > 0 && n.Traffic >= n.QuotaBytes }

func (n *Node) isExpired(now time.Time) bool {
	s := strings.TrimSpace(n.ExpireAt)
	if s == "" {
		return false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return !t.After(now)
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		endOfDay := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.Local)
		return !endOfDay.After(now)
	}
	return false
}

func (n *Node) isDisabled(now time.Time) bool {
	return n.ManualDisabled || n.QuotaDisabled || !n.Enabled || n.isOverQuota() || n.isExpired(now)
}

func (p *Panel) nodeConfigPath(n *Node) string {
	return filepath.Join(p.dataDir, "nodes", n.ID+".toml")
}
func (p *Panel) nodeLogPath(n *Node) string {
	return filepath.Join(p.dataDir, "nodes", n.ID+".log")
}

func (p *Panel) defaultIsRunningLocked(n *Node) bool {
	_, ok := p.procs[n.ID]
	return ok
}

// nodeConfig renders the slugger 313.05 server config (TOML, keys = flag
// names; verified with `tsubasa-tun-slugger -config <file> -check` on joy).
// The password is NOT in the file; it is passed via TSUBASA_PASSWORD so it
// never shows in ps or logs.
//
// firewall = false: 313's built-in nftables rules (flood guard/OpenNAT/
// flowtable) would duplicate the panel's own iptables INPUT counting and
// FORWARD rules per node; the panel keeps sole ownership of host firewall
// rules, gateway NAT stays with -gateway as before.
func nodeConfig(n *Node) string {
	return fmt.Sprintf(`mode = "server"
listen = ":%d-%d"
tcp-listen = ":%d"
faketcp-listen = ":%d"
tun = "tsub%d"
tun-addr = "%s"
gateway = true
multi = true
streams = true
fec = true
look = "quic"
look-site = "%s"
firewall = false
v = true
`, n.hopStart(), n.hopEnd(), n.Port, n.fakeTCPPort(), n.SubnetSeq, n.tunAddr(), lookSite)
}

func (p *Panel) defaultStartNodeLocked(n *Node) {
	if _, ok := p.procs[n.ID]; ok {
		return
	}
	path := p.nodeConfigPath(n)
	if err := writeAtomic(path, []byte(nodeConfig(n)), 0o600); err != nil {
		n.LastError = "写配置失败: " + err.Error()
		log.Printf("node %s write config: %v", n.Name, err)
		return
	}
	if p.ensureFWFn != nil {
		p.ensureFWFn(n)
	}
	logFile, err := os.OpenFile(p.nodeLogPath(n), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		n.LastError = "打开日志失败: " + err.Error()
		return
	}
	cmd := exec.Command(p.tunBin, "-config", path)
	cmd.Env = append(os.Environ(), "TSUBASA_PASSWORD="+n.Password)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		logFile.Close()
		n.LastError = "启动 tsubasa-tun 失败: " + err.Error()
		log.Printf("node %s start: %v", n.Name, err)
		return
	}
	n.LastError = ""
	p.procs[n.ID] = cmd
	log.Printf("node %s started on port %d hop %s faketcp %d subnet %s (pid %d)", n.Name, n.Port, n.hopRange(), n.fakeTCPPort(), n.subnet(), cmd.Process.Pid)
	go func(id string, c *exec.Cmd, lf *os.File) {
		err := c.Wait()
		lf.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.procs[id] == c {
			delete(p.procs, id)
			if node := p.findNodeLocked(id); node != nil && node.Enabled && !node.ManualDisabled {
				node.LastError = "进程已退出"
				if err != nil {
					node.LastError += ": " + err.Error()
				}
				if tail := logTail(p.nodeLogPath(node), 300); tail != "" {
					node.LastError += " | " + tail
				}
				_ = p.saveStateLocked()
			}
		}
	}(n.ID, cmd, logFile)
}

func logTail(path string, max int) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if len(last) > max {
		last = last[len(last)-max:]
	}
	return last
}

func (p *Panel) defaultStopNodeLocked(n *Node) {
	if cmd, ok := p.procs[n.ID]; ok {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		delete(p.procs, n.ID)
		log.Printf("node %s stopped", n.Name)
	}
}

func (p *Panel) startNodeLocked(n *Node) {
	if p.startNodeFn != nil {
		p.startNodeFn(n)
	}
	if p.isRunningLocked(n) {
		if p.procStarted == nil {
			p.procStarted = map[string]time.Time{}
		}
		if _, ok := p.procStarted[n.ID]; !ok {
			p.procStarted[n.ID] = time.Now()
		}
	}
}
func (p *Panel) stopNodeLocked(n *Node) {
	if p.stopNodeFn != nil {
		p.stopNodeFn(n)
	}
	delete(p.procStarted, n.ID)
}

// maybeRestartAgedNodeLocked 对跑太久的节点进程做预防式滚动重启，
// 避开"跑约 2 天后卡死、握手不回包"的问题。满 nodeRestartAge 且
// nodeRestartIdle 无流量才重启，不打断正在用的连接；满
// nodeRestartHardAge 无条件重启。重启走 stop+start，配置/端口/密码不变。
func (p *Panel) maybeRestartAgedNodeLocked(n *Node, now time.Time) {
	if n.ManualDisabled || n.isOverQuota() || n.isExpired(now) {
		return
	}
	if !p.isRunningLocked(n) {
		return
	}
	started, ok := p.procStarted[n.ID]
	if !ok {
		// 年龄未知（不应发生）：从现在开始计，不误杀。
		if p.procStarted == nil {
			p.procStarted = map[string]time.Time{}
		}
		p.procStarted[n.ID] = now
		return
	}
	age := now.Sub(started)
	idle := n.LastSeen == 0 || now.Unix()-n.LastSeen >= int64(nodeRestartIdle/time.Second)
	if age >= nodeRestartHardAge || (age >= nodeRestartAge && idle) {
		log.Printf("node %s rolling restart: age %s idle=%v", n.Name, age.Round(time.Minute), idle)
		p.stopNodeLocked(n)
		p.startNodeLocked(n)
		// startNodeLocked 用真实时钟记启动时刻；统一改记 now，
		// 保证年龄判断只依赖传入的时间。
		if p.isRunningLocked(n) {
			p.procStarted[n.ID] = now
		}
	}
}
func (p *Panel) isRunningLocked(n *Node) bool {
	if p.isRunningFn != nil {
		return p.isRunningFn(n)
	}
	return false
}

func (p *Panel) enforceNodeLocked(n *Node, now time.Time) bool {
	changed := false
	overQuota := n.isOverQuota()
	expired := n.isExpired(now)
	if n.ManualDisabled {
		if n.Enabled {
			n.Enabled = false
			changed = true
		}
		if p.isRunningLocked(n) {
			p.stopNodeLocked(n)
		}
		return changed
	}
	if n.QuotaDisabled != overQuota {
		n.QuotaDisabled = overQuota
		changed = true
	}
	shouldRun := !overQuota && !expired
	if n.Enabled != shouldRun {
		n.Enabled = shouldRun
		changed = true
	}
	if shouldRun {
		if !p.isRunningLocked(n) {
			p.startNodeLocked(n)
		}
	} else if p.isRunningLocked(n) {
		p.stopNodeLocked(n)
	}
	return changed
}

func (p *Panel) watchdog() {
	for {
		time.Sleep(30 * time.Second)
		p.pollAndEnforce()
	}
}

func (p *Panel) pollAndEnforce() {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := false
	now := time.Now()
	for _, n := range p.state.Nodes {
		if count := p.readTrafficLocked(n); count > 0 {
			var delta uint64
			if count >= n.lastCount {
				delta = count - n.lastCount
			} else {
				delta = count
			}
			if delta > 0 {
				n.Traffic += delta
				n.LastSeen = now.Unix()
				changed = true
			}
			n.lastCount = count
		}
		p.maybeRestartAgedNodeLocked(n, now)
		if p.enforceNodeLocked(n, now) {
			changed = true
		}
	}
	if changed {
		_ = p.saveStateLocked()
	}
}

func (p *Panel) readTrafficLocked(n *Node) uint64 {
	if p.trafficFn != nil {
		return p.trafficFn(n)
	}
	return 0
}

// ---------- firewall & traffic (iptables) ----------
//
// INPUT/OUTPUT counting rules are plain protocol+port ACCEPT rules with no
// comment match, only ever added for this panel's own node ports (allocation
// checks TCP+UDP occupancy first, so they never overlap a foreign node's
// port). Plain rules matter for coexistence with VpsCT's agent: its ingress
// check can prove a plain dport rule disjoint from its node ports, while a
// comment match is an unknown expression it must fail closed on
// (ingress_policy_unsupported, seen 2026-12-30 on a host running both).
// Traffic is therefore matched by protocol+port field, not by comment.
// FORWARD rules keep the tsubasa-panel comment; VpsCT only checks input.
// FORWARD rules for the tunnel subnet are inserted at the head of the chain:
// on OCI Ubuntu the first FORWARD rule is a default REJECT and appended
// ACCEPT rules never match (verified in production).

func iptablesRun(args ...string) error {
	return exec.Command("iptables", args...).Run()
}

// nodePortSpecs lists the (proto, port-spec) pairs a 313 node listens on:
// UDP hop range (includes the main port), TCP main port, TCP Fake-TCP port.
// iptables accepts "P:P+31" as a --dport/--sport range.
func nodePortSpecs(n *Node) [][2]string {
	return [][2]string{
		{"udp", fmt.Sprintf("%d:%d", n.hopStart(), n.hopEnd())},
		{"tcp", strconv.Itoa(n.Port)},
		{"tcp", strconv.Itoa(n.fakeTCPPort())},
	}
}

// legacyPortSpecs are the pre-313 single-port rules; they are removed on
// ensure/remove so migrated nodes are not double-counted (the UDP range
// rule already covers the main port).
func legacyPortSpecs(n *Node) [][2]string {
	port := strconv.Itoa(n.Port)
	return [][2]string{{"tcp", port}, {"udp", port}}
}

func fwRule(chain, proto, portSpec string) []string {
	portFlag := "--dport"
	if chain == "OUTPUT" {
		portFlag = "--sport"
	}
	return []string{chain, "-p", proto, portFlag, portSpec, "-j", "ACCEPT"}
}

// legacyFWRule is the pre-panel.3 counting rule shape, tagged with the
// tsubasa-panel comment. It is only ever deleted now, never added, so an
// upgraded panel migrates its INPUT chain to plain rules on node start.
func legacyFWRule(chain, proto, portSpec string) []string {
	portFlag := "--dport"
	if chain == "OUTPUT" {
		portFlag = "--sport"
	}
	return []string{chain, "-p", proto, portFlag, portSpec, "-m", "comment", "--comment", fwComment, "-j", "ACCEPT"}
}

func deleteFWRule(rule []string) {
	for iptablesRun(append([]string{"-D"}, rule...)...) == nil {
	}
}

func ensureNodeFirewall(n *Node) {
	// Migrate away every comment-tagged counting rule (pre-313 single-port
	// and panel.1/.2 shapes alike); plain replacements are ensured below.
	// The legacy UDP single-port rule would also double-count against the
	// hop-range rule.
	for _, spec := range append(nodePortSpecs(n), legacyPortSpecs(n)...) {
		deleteFWRule(legacyFWRule("INPUT", spec[0], spec[1]))
		deleteFWRule(legacyFWRule("OUTPUT", spec[0], spec[1]))
	}
	for _, spec := range nodePortSpecs(n) {
		for _, chain := range []string{"INPUT", "OUTPUT"} {
			rule := fwRule(chain, spec[0], spec[1])
			if iptablesRun(append([]string{"-C"}, rule...)...) != nil {
				_ = iptablesRun(append([]string{"-I"}, rule...)...)
			}
		}
	}
	// Gateway forwarding for the tunnel subnet, head of FORWARD chain.
	fwdOut := []string{"FORWARD", "-s", n.subnet(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT"}
	if iptablesRun(append([]string{"-C"}, fwdOut...)...) != nil {
		_ = iptablesRun(append([]string{"-I", "FORWARD", "1"}, fwdOut[1:]...)...)
	}
	fwdIn := []string{"FORWARD", "-d", n.subnet(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT"}
	if iptablesRun(append([]string{"-C"}, fwdIn...)...) != nil {
		_ = iptablesRun(append([]string{"-I", "FORWARD", "2"}, fwdIn[1:]...)...)
	}
	_ = exec.Command("netfilter-persistent", "save").Run()
}

func removeNodeFirewall(n *Node) {
	for _, spec := range append(nodePortSpecs(n), legacyPortSpecs(n)...) {
		deleteFWRule(fwRule("INPUT", spec[0], spec[1]))
		deleteFWRule(fwRule("OUTPUT", spec[0], spec[1]))
		deleteFWRule(legacyFWRule("INPUT", spec[0], spec[1]))
		deleteFWRule(legacyFWRule("OUTPUT", spec[0], spec[1]))
	}
	for iptablesRun("-D", "FORWARD", "-s", n.subnet(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT") == nil {
	}
	for iptablesRun("-D", "FORWARD", "-d", n.subnet(), "-m", "comment", "--comment", fwComment, "-j", "ACCEPT") == nil {
	}
	_ = exec.Command("netfilter-persistent", "save").Run()
}

// parseIptablesTraffic sums byte counters of this node's counting rules in
// one chain listing (`iptables -L <chain> -v -n -x`). Counting rules are
// plain protocol+port ACCEPT rules (see fwRule), so matching is by protocol
// plus whole port field: range rules appear as dpts:P:P+31 / spts:P:P+31,
// single ports as dpt:P / spt:P, and dpt:3100 never matches dpt:31000.
// Lines carrying any comment are skipped: they are either pre-panel.3
// counting rules awaiting migration in ensureNodeFirewall (counting both
// shapes would double-count) or foreign rules that happen to share a port.
func parseIptablesTraffic(listing, chain string, n *Node) uint64 {
	prefix := "dpt"
	if chain == "OUTPUT" {
		prefix = "spt"
	}
	tags := map[string]bool{
		"udp " + fmt.Sprintf("%ss:%d:%d", prefix, n.hopStart(), n.hopEnd()): true,
		"tcp " + fmt.Sprintf("%s:%d", prefix, n.Port):                       true,
		"tcp " + fmt.Sprintf("%s:%d", prefix, n.fakeTCPPort()):              true,
	}
	var total uint64
	for _, line := range strings.Split(listing, "\n") {
		if strings.Contains(line, "/*") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "ACCEPT" {
			continue
		}
		matched := false
		for _, f := range fields {
			if tags[fields[3]+" "+f] {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if b, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			total += b
		}
	}
	return total
}

func nodeTraffic(n *Node) uint64 {
	var total uint64
	for _, chain := range []string{"INPUT", "OUTPUT"} {
		out, err := exec.Command("iptables", "-L", chain, "-v", "-n", "-x").Output()
		if err != nil {
			return 0
		}
		total += parseIptablesTraffic(string(out), chain, n)
	}
	return total
}

// ---------- validation & formatting ----------

func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > 128 {
		return "", errBadName
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", errBadName
		}
	}
	return s, nil
}

func parsePortInput(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, errBadPort
	}
	return n, nil
}

func parseQuota(amount, unit string) (uint64, error) {
	amount = strings.TrimSpace(strings.ReplaceAll(amount, ",", ""))
	if amount == "" {
		return 0, nil
	}
	value, err := strconv.ParseFloat(amount, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
		return 0, errBadQuota
	}
	var mult float64
	switch strings.ToUpper(strings.TrimSpace(unit)) {
	case "", "GB":
		mult = 1024 * 1024 * 1024
	case "MB":
		mult = 1024 * 1024
	default:
		return 0, errBadQuota
	}
	b := value * mult
	if b >= float64(math.MaxUint64) {
		return 0, errBadQuota
	}
	return uint64(math.Round(b)), nil
}

func parseExpire(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC().Format(time.RFC3339), nil
	}
	for _, layout := range []string{"2006-01-02T15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, value, time.Local); err == nil {
			return t.UTC().Format(time.RFC3339), nil
		}
	}
	if t, err := time.ParseInLocation("2006-01-02", value, time.Local); err == nil {
		endOfDay := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.Local)
		return endOfDay.UTC().Format(time.RFC3339), nil
	}
	return "", errBadExpire
}

func quotaForm(n uint64) (string, string) {
	if n == 0 {
		return "", "GB"
	}
	const mb = 1024 * 1024
	const gb = mb * 1024
	if n%gb == 0 {
		return strconv.FormatUint(n/gb, 10), "GB"
	}
	if n%mb == 0 {
		return strconv.FormatUint(n/mb, 10), "MB"
	}
	return strconv.FormatFloat(float64(n)/mb, 'f', 2, 64), "MB"
}

func expireForm(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "不限期", ""
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		local := t.In(time.Local)
		return local.Format("2006-01-02 15:04"), local.Format("2006-01-02T15:04")
	}
	return value, ""
}

func lastSeenInfo(ts int64, used uint64) (string, string) {
	if ts <= 0 {
		if used == 0 {
			return "从未", "muted"
		}
		return "历史有流量", "amber"
	}
	diff := time.Now().Unix() - ts
	if diff < 0 {
		diff = 0
	}
	switch {
	case diff < 3600:
		mins := diff / 60
		if mins < 1 {
			mins = 1
		}
		return fmt.Sprintf("%d分钟前", mins), "text-online"
	case diff < 86400:
		return fmt.Sprintf("%d小时前", diff/3600), "text-online"
	case diff < 86400*2:
		return "昨天", "amber"
	case diff < 86400*30:
		return fmt.Sprintf("%d天前", diff/86400), "amber"
	default:
		return time.Unix(ts, 0).Format("2006-01-02"), "muted"
	}
}

func (p *Panel) findNodeLocked(id string) *Node {
	for _, n := range p.state.Nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

// systemPortBusy checks BOTH TCP and UDP. mio-panel only checked TCP and
// auto-allocated a port whose UDP side was already taken by another node.
func systemPortBusy(port int) bool {
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return true
	}
	_ = ln.Close()
	pc, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err != nil {
		return true
	}
	_ = pc.Close()
	return false
}

// reservedPortsLocked returns every port reserved by other nodes' blocks.
func (p *Panel) reservedPortsLocked(excludeID string) map[int]bool {
	reserved := map[int]bool{}
	for _, n := range p.state.Nodes {
		if n.ID == excludeID {
			continue
		}
		for port := n.Port; port < n.Port+portBlockSize; port++ {
			reserved[port] = true
		}
	}
	return reserved
}

// portBlockFreeLocked reports whether the whole 33-port block starting at
// base is usable: in range, no overlap with other nodes' blocks, and no
// system TCP/UDP listener on any port in the block. ignoreBaseBusy skips
// the system check for base itself (migration: the node's own pre-upgrade
// process may still hold the main port while the panel restarts).
func (p *Panel) portBlockFreeLocked(base int, excludeID string, ignoreBaseBusy bool) bool {
	if base < 1 || base+portBlockSize-1 > 65535 {
		return false
	}
	reserved := p.reservedPortsLocked(excludeID)
	for port := base; port < base+portBlockSize; port++ {
		if reserved[port] {
			return false
		}
		if port == base && ignoreBaseBusy {
			continue
		}
		if p.portBusyFn != nil && p.portBusyFn(port) {
			return false
		}
	}
	return true
}

func (p *Panel) pickPortBlockLocked(excludeID string) (int, error) {
	span := autoPortMax - portBlockSize + 1 - autoPortMin + 1
	var buf [2]byte
	_, _ = rand.Read(buf[:])
	start := int(binary.BigEndian.Uint16(buf[:])) % span
	for i := 0; i < span; i++ {
		base := autoPortMin + (start+i)%span
		if p.portBlockFreeLocked(base, excludeID, false) {
			return base, nil
		}
	}
	return 0, errNoPort
}

// blockFreeAgainst reports whether the block at base avoids the reserved
// set and system listeners (optionally ignoring a listener on base itself).
func (p *Panel) blockFreeAgainst(base int, reserved map[int]bool, ignoreBaseBusy bool) bool {
	if base < 1 || base+portBlockSize-1 > 65535 {
		return false
	}
	for port := base; port < base+portBlockSize; port++ {
		if reserved[port] {
			return false
		}
		if port == base && ignoreBaseBusy {
			continue
		}
		if p.portBusyFn != nil && p.portBusyFn(port) {
			return false
		}
	}
	return true
}

func (p *Panel) pickBlockAgainst(reserved map[int]bool) (int, error) {
	span := autoPortMax - portBlockSize + 1 - autoPortMin + 1
	var buf [2]byte
	_, _ = rand.Read(buf[:])
	start := int(binary.BigEndian.Uint16(buf[:])) % span
	for i := 0; i < span; i++ {
		base := autoPortMin + (start+i)%span
		if p.blockFreeAgainst(base, reserved, false) {
			return base, nil
		}
	}
	return 0, errNoPort
}

// migratePortBlocksLocked upgrades pre-313 nodes in place: each node keeps
// its main port/password/subnet when the 33-port block around it is free;
// on conflict the node gets a fresh block and the change is logged. Nodes
// not yet migrated only reserve their main port, so of two neighbouring
// old nodes the first keeps its port and only the second moves. Old links
// stop working either way (Wire v1 -> v2). Returns true if any node was
// reassigned.
func (p *Panel) migratePortBlocksLocked() bool {
	changed := false
	migrated := map[int]bool{}
	for i, n := range p.state.Nodes {
		// Keeping the current port only has to avoid already-migrated
		// blocks: a not-yet-migrated neighbour inside this block will
		// itself be reassigned when its turn comes.
		if !p.blockFreeAgainst(n.Port, migrated, true) {
			// A fresh block must additionally avoid stealing the main
			// port of a node that has not migrated yet.
			reserved := map[int]bool{}
			for port := range migrated {
				reserved[port] = true
			}
			for _, other := range p.state.Nodes[i+1:] {
				reserved[other.Port] = true
			}
			base, err := p.pickBlockAgainst(reserved)
			if err != nil {
				log.Printf("node %s: port block %d-%d conflicts and no free block available; keeping port %d, node may fail to start", n.Name, n.Port, n.Port+portBlockSize-1, n.Port)
				n.LastError = "端口块冲突且无可用端口块"
				changed = true
			} else {
				log.Printf("node %s: migrating to 313, port block %d-%d conflicts, reassigned main port %d -> %d (hop %d-%d, faketcp %d)", n.Name, n.Port, n.Port+portBlockSize-1, n.Port, base, base, base+hopSpan-1, base+hopSpan)
				n.Port = base
				changed = true
			}
		}
		for port := n.Port; port < n.Port+portBlockSize; port++ {
			migrated[port] = true
		}
	}
	return changed
}

// allocSubnetLocked returns the next tunnel subnet sequence. The counter is
// persisted and only moves forward, so a deleted node's subnet is not reused
// while stale routes/rules might still reference it.
func (p *Panel) allocSubnetLocked() (int, error) {
	used := map[int]bool{}
	for _, n := range p.state.Nodes {
		used[n.SubnetSeq] = true
	}
	for i := 0; i < subnetSeqMax; i++ {
		seq := p.state.NextSubnet + i
		if seq > subnetSeqMax {
			seq -= subnetSeqMax
		}
		if seq >= 1 && !used[seq] {
			p.state.NextSubnet = seq + 1
			if p.state.NextSubnet > subnetSeqMax {
				p.state.NextSubnet = 1
			}
			return seq, nil
		}
	}
	return 0, errNoSubnet
}

func (n *Node) Link(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	// Same shape as the slugger install script's share link, plus the ip
	// parameter from 313's own -link output so the client picks its tunnel
	// address inside this node's subnet.
	return fmt.Sprintf("tsubasa://%s@%s:%d?look=quic&sni=%s&hello=browser&hop=%s&faketcp=%d&ip=10.10.%d.0%%2F24#%s",
		n.Password, host, n.Port, lookSNI, n.hopRange(), n.fakeTCPPort(), n.SubnetSeq, url.PathEscape(n.Name))
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatGB(b uint64) string {
	return fmt.Sprintf("%.2fGB", float64(b)/(1024*1024*1024))
}

// ---------- core node mutations ----------

type nodeDraft struct {
	Name       string
	Port       int
	QuotaBytes uint64
	ExpireAt   string
}

func (p *Panel) createNode(d nodeDraft) (*Node, error) {
	name, err := cleanName(d.Name)
	if err != nil {
		return nil, err
	}
	if d.Port < 0 || d.Port+portBlockSize-1 > 65535 {
		return nil, errBadPort
	}
	expireAt, err := parseExpire(d.ExpireAt)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	port := d.Port
	if port == 0 {
		port, err = p.pickPortBlockLocked("")
		if err != nil {
			return nil, err
		}
	} else if !p.portBlockFreeLocked(port, "", false) {
		return nil, errPortUsed
	}
	seq, err := p.allocSubnetLocked()
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = fmt.Sprintf("Tsubasa-%d", seq)
	}
	n := &Node{
		ID:         randomToken(8),
		Name:       name,
		Port:       port,
		Password:   randomToken(24),
		SubnetSeq:  seq,
		Enabled:    true,
		QuotaBytes: d.QuotaBytes,
		ExpireAt:   expireAt,
		CreatedAt:  time.Now().Format("2006-01-02"),
	}
	p.state.Nodes = append(p.state.Nodes, n)
	p.enforceNodeLocked(n, time.Now())
	if err := p.saveStateLocked(); err != nil {
		return nil, err
	}
	return n, nil
}

func (p *Panel) deleteNodeLocked(id string) bool {
	for i, n := range p.state.Nodes {
		if n.ID == id {
			p.stopNodeLocked(n)
			if p.removeFWFn != nil {
				p.removeFWFn(n)
			}
			_ = os.Remove(p.nodeConfigPath(n))
			_ = os.Remove(p.nodeLogPath(n))
			p.state.Nodes = append(p.state.Nodes[:i], p.state.Nodes[i+1:]...)
			return true
		}
	}
	return false
}

// ---------- auth & CSRF ----------

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (p *Panel) blocked(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.fails[ip]
	return f != nil && time.Now().Before(f.block)
}

func (p *Panel) markFail(ip string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.fails[ip]
	if f == nil || time.Since(f.start) > 10*time.Minute {
		f = &failState{start: time.Now()}
		p.fails[ip] = f
	}
	f.n++
	if f.n >= 8 {
		f.block = time.Now().Add(10 * time.Minute)
	}
}

func (p *Panel) markOK(ip string) {
	p.mu.Lock()
	delete(p.fails, ip)
	p.mu.Unlock()
}

func (p *Panel) sessionCookie(val string, ttl time.Duration, secure bool) *http.Cookie {
	c := &http.Cookie{
		Name:     "tsubasa_panel_session",
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	}
	if ttl < 0 {
		c.MaxAge = -1
	} else {
		c.MaxAge = int(ttl.Seconds())
	}
	return c
}

func (p *Panel) currentSession(r *http.Request) (string, session, bool) {
	c, err := r.Cookie("tsubasa_panel_session")
	if err != nil || c.Value == "" {
		return "", session{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[c.Value]
	if !ok || time.Now().After(s.Exp) {
		delete(p.sessions, c.Value)
		return "", session{}, false
	}
	s.Exp = time.Now().Add(12 * time.Hour)
	p.sessions[c.Value] = s
	return c.Value, s, true
}

func (p *Panel) csrfOK(r *http.Request, s session) bool {
	got := r.FormValue("csrf")
	if got == "" {
		got = r.Header.Get("X-CSRF-Token")
	}
	if len(got) != len(s.CSRF) || s.CSRF == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) == 1
}

func isJSONRequest(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") ||
		r.Header.Get("X-Requested-With") == "XMLHttpRequest"
}

func parseFormBody(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var err error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		err = r.ParseMultipartForm(1 << 20)
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		if isJSONRequest(r) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "请求无效: " + err.Error()})
			return false
		}
		http.Error(w, "请求无效", http.StatusBadRequest)
		return false
	}
	return true
}

func (p *Panel) requirePostAuth(w http.ResponseWriter, r *http.Request) (string, session, bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return "", session{}, false
	}
	if !parseFormBody(w, r) {
		return "", session{}, false
	}
	sid, s, ok := p.currentSession(r)
	if !ok {
		if isJSONRequest(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "message": "登录会话已过期，请刷新页面重新登录"})
			return "", session{}, false
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return "", session{}, false
	}
	if !p.csrfOK(r, s) {
		if isJSONRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "message": "页面已过期，请刷新后重试"})
			return "", session{}, false
		}
		http.Error(w, "页面已过期，请刷新后重试", http.StatusForbidden)
		return "", session{}, false
	}
	return sid, s, true
}

func (p *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, _, ok := p.currentSession(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		renderLogin(w, "")
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !parseFormBody(w, r) {
		return
	}
	ip := clientIP(r)
	if p.blocked(ip) {
		renderLogin(w, "尝试次数过多，请十分钟后再试")
		return
	}
	p.mu.Lock()
	adminUser, adminHash := p.state.AdminUser, p.state.AdminHash
	p.mu.Unlock()
	userOK := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("username"))), []byte(adminUser)) == 1
	passOK := checkPassword(r.FormValue("password"), adminHash)
	if !userOK || !passOK {
		p.markFail(ip)
		renderLogin(w, "账号或密码错误")
		return
	}
	p.markOK(ip)
	sid, csrf := randomToken(32), randomToken(16)
	p.mu.Lock()
	p.sessions[sid] = session{CSRF: csrf, Exp: time.Now().Add(12 * time.Hour)}
	p.mu.Unlock()
	http.SetCookie(w, p.sessionCookie(sid, 12*time.Hour, r.TLS != nil))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !parseFormBody(w, r) {
		return
	}
	sid, s, ok := p.currentSession(r)
	if ok && !p.csrfOK(r, s) {
		http.Error(w, "页面已过期，请刷新后重试", http.StatusForbidden)
		return
	}
	if ok {
		p.mu.Lock()
		delete(p.sessions, sid)
		p.mu.Unlock()
	}
	http.SetCookie(w, p.sessionCookie("", -time.Second, r.TLS != nil))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---------- web handlers ----------

type nodeView struct {
	ID             string
	Name           string
	Filter         string
	Port           int
	HopRange       string
	FakeTCPPort    int
	Subnet         string
	Link           string
	Enabled        bool
	Running        bool
	Disabled       bool
	ManualDisabled bool
	OverQuota      bool
	Expired        bool
	TrafficStr     string
	ExactTraffic   uint64
	QuotaStr       string
	QuotaValue     string
	QuotaUnit      string
	QuotaBytes     uint64
	RemainText     string
	ExpireText     string
	ExpireInput    string
	CreatedAt      string
	LastSeenText   string
	LastSeenClass  string
	Online         bool
	LastError      string
}

type indexData struct {
	CSRF         string
	Host         string
	OK           string
	Err          string
	FocusID      string
	Nodes        []nodeView
	NodeCount    int
	RunningCount int
	OnlineCount  int
	TotalTraffic string
	AllLinks     string
}

func (p *Panel) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid, s, ok := p.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.SetCookie(w, p.sessionCookie(sid, 12*time.Hour, r.TLS != nil))
	now := time.Now()
	p.mu.Lock()
	views := make([]nodeView, 0, len(p.state.Nodes))
	var totalTraffic uint64
	runningCnt, onlineCnt := 0, 0
	var links []string
	for _, n := range p.state.Nodes {
		running := p.isRunningLocked(n)
		if running {
			runningCnt++
		}
		qVal, qUnit := quotaForm(n.QuotaBytes)
		expText, expInput := expireForm(n.ExpireAt)
		quotaStr, remainText := "不限制", "不限制"
		if n.QuotaBytes > 0 {
			quotaStr = formatBytes(n.QuotaBytes)
			if n.Traffic >= n.QuotaBytes {
				remainText = formatGB(0)
			} else {
				remainText = formatGB(n.QuotaBytes - n.Traffic)
			}
		}
		lsText, lsClass := lastSeenInfo(n.LastSeen, n.Traffic)
		online := running && n.LastSeen > 0 && now.Unix()-n.LastSeen < 180
		if online {
			onlineCnt++
		}
		totalTraffic += n.Traffic
		link := n.Link(p.host)
		if link != "" {
			links = append(links, link)
		}
		views = append(views, nodeView{
			ID: n.ID, Name: n.Name,
			Filter:         strings.ToLower(fmt.Sprintf("%s %s %d %s %d %s", n.Name, n.ID, n.Port, n.hopRange(), n.fakeTCPPort(), n.subnet())),
			Port:           n.Port,
			HopRange:       n.hopRange(),
			FakeTCPPort:    n.fakeTCPPort(),
			Subnet:         n.subnet(),
			Link:           link,
			Enabled:        n.Enabled,
			Running:        running,
			Disabled:       n.isDisabled(now),
			ManualDisabled: n.ManualDisabled,
			OverQuota:      n.isOverQuota(),
			Expired:        n.isExpired(now),
			TrafficStr:     formatBytes(n.Traffic),
			ExactTraffic:   n.Traffic,
			QuotaStr:       quotaStr,
			QuotaValue:     qVal,
			QuotaUnit:      qUnit,
			QuotaBytes:     n.QuotaBytes,
			RemainText:     remainText,
			ExpireText:     expText,
			ExpireInput:    expInput,
			CreatedAt:      n.CreatedAt,
			LastSeenText:   lsText,
			LastSeenClass:  lsClass,
			Online:         online,
			LastError:      n.LastError,
		})
	}
	host := p.host
	p.mu.Unlock()
	sort.Slice(views, func(i, j int) bool { return views[i].Port < views[j].Port })
	data := indexData{
		CSRF: s.CSRF, Host: host,
		OK:           okMessages[r.URL.Query().Get("ok")],
		Err:          errMessages[r.URL.Query().Get("err")],
		NodeCount:    len(views),
		RunningCount: runningCnt,
		OnlineCount:  onlineCnt,
		TotalTraffic: formatBytes(totalTraffic),
		Nodes:        views,
		AllLinks:     strings.Join(links, "\n"),
	}
	if focusID := strings.TrimSpace(r.URL.Query().Get("node")); focusID != "" {
		data.FocusID = focusID
	}
	renderIndex(w, data)
}

func (p *Panel) handleAdd(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := p.requirePostAuth(w, r); !ok {
		return
	}
	port, err := parsePortInput(r.FormValue("port"))
	if err != nil {
		http.Redirect(w, r, "/?err=port", http.StatusSeeOther)
		return
	}
	quotaBytes, err := parseQuota(r.FormValue("quota"), r.FormValue("unit"))
	if err != nil {
		http.Redirect(w, r, "/?err=quota", http.StatusSeeOther)
		return
	}
	n, err := p.createNode(nodeDraft{
		Name: r.FormValue("name"), Port: port,
		QuotaBytes: quotaBytes, ExpireAt: r.FormValue("expire"),
	})
	switch {
	case err == nil:
		q := url.Values{}
		q.Set("ok", "created")
		q.Set("node", n.ID)
		http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
	case errors.Is(err, errBadName):
		http.Redirect(w, r, "/?err=name", http.StatusSeeOther)
	case errors.Is(err, errBadPort):
		http.Redirect(w, r, "/?err=port", http.StatusSeeOther)
	case errors.Is(err, errPortUsed):
		http.Redirect(w, r, "/?err=portused", http.StatusSeeOther)
	case errors.Is(err, errNoPort):
		http.Redirect(w, r, "/?err=noport", http.StatusSeeOther)
	case errors.Is(err, errNoSubnet):
		http.Redirect(w, r, "/?err=nosubnet", http.StatusSeeOther)
	case errors.Is(err, errBadQuota):
		http.Redirect(w, r, "/?err=quota", http.StatusSeeOther)
	case errors.Is(err, errBadExpire):
		http.Redirect(w, r, "/?err=expire", http.StatusSeeOther)
	default:
		log.Printf("create node: %v", err)
		http.Redirect(w, r, "/?err=save", http.StatusSeeOther)
	}
}

func (p *Panel) handleToggle(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := p.requirePostAuth(w, r); !ok {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := p.findNodeLocked(r.FormValue("id")); n != nil {
		now := time.Now()
		if n.isDisabled(now) {
			n.ManualDisabled = false
			n.QuotaDisabled = false
			p.enforceNodeLocked(n, now)
		} else {
			n.ManualDisabled = true
			n.Enabled = false
			p.stopNodeLocked(n)
		}
		_ = p.saveStateLocked()
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (p *Panel) handleDelete(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := p.requirePostAuth(w, r); !ok {
		return
	}
	p.mu.Lock()
	deleted := p.deleteNodeLocked(r.FormValue("id"))
	if deleted {
		_ = p.saveStateLocked()
	}
	p.mu.Unlock()
	if !deleted {
		http.Redirect(w, r, "/?err=missing", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?ok=deleted", http.StatusSeeOther)
}

func (p *Panel) handleLimits(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := p.requirePostAuth(w, r); !ok {
		return
	}
	quotaBytes, err := parseQuota(r.FormValue("quota"), r.FormValue("unit"))
	if err != nil {
		http.Redirect(w, r, "/?err=quota", http.StatusSeeOther)
		return
	}
	expireAt, err := parseExpire(r.FormValue("expire"))
	if err != nil {
		http.Redirect(w, r, "/?err=expire", http.StatusSeeOther)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.findNodeLocked(r.FormValue("id"))
	if n == nil {
		http.Redirect(w, r, "/?err=missing", http.StatusSeeOther)
		return
	}
	n.QuotaBytes = quotaBytes
	n.ExpireAt = expireAt
	if r.FormValue("reset_traffic") == "1" {
		n.Traffic = 0
		n.lastCount = p.readTrafficLocked(n)
	}
	p.enforceNodeLocked(n, time.Now())
	if err := p.saveStateLocked(); err != nil {
		http.Redirect(w, r, "/?err=save", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?ok=limits", http.StatusSeeOther)
}

func (p *Panel) handleBatch(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := p.requirePostAuth(w, r); !ok {
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	ids := collectBatchIDs(r)
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	affected := 0
	for _, id := range ids {
		n := p.findNodeLocked(id)
		if n == nil {
			continue
		}
		switch action {
		case "enable":
			n.ManualDisabled = false
			n.QuotaDisabled = false
			p.enforceNodeLocked(n, now)
			affected++
		case "disable":
			n.ManualDisabled = true
			n.Enabled = false
			p.stopNodeLocked(n)
			affected++
		case "reset_traffic":
			n.Traffic = 0
			n.lastCount = p.readTrafficLocked(n)
			if n.QuotaDisabled && !n.ManualDisabled {
				n.QuotaDisabled = false
			}
			p.enforceNodeLocked(n, now)
			affected++
		case "delete":
			if p.deleteNodeLocked(id) {
				affected++
			}
		}
	}
	if affected == 0 && action != "delete" {
		http.Redirect(w, r, "/?err=missing", http.StatusSeeOther)
		return
	}
	if err := p.saveStateLocked(); err != nil {
		http.Redirect(w, r, "/?err=save", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?ok=batch", http.StatusSeeOther)
}

func collectBatchIDs(r *http.Request) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range r.Form["ids"] {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part != "" && !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

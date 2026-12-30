package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func testPanel(t *testing.T) *Panel {
	t.Helper()
	dir := t.TempDir()
	p := newPanel(dir, "/nonexistent/tsubasa-tun-slugger", "example.com")
	if err := os.MkdirAll(filepath.Join(dir, "nodes"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := p.loadState(); err != nil {
		t.Fatal(err)
	}
	// Stub process/firewall/traffic; port allocation uses the real checker
	// unless a test overrides it.
	running := map[string]bool{}
	p.startNodeFn = func(n *Node) { running[n.ID] = true }
	p.stopNodeFn = func(n *Node) { delete(running, n.ID) }
	p.isRunningFn = func(n *Node) bool { return running[n.ID] }
	p.ensureFWFn = func(n *Node) {}
	p.removeFWFn = func(n *Node) {}
	p.trafficFn = func(n *Node) uint64 { return 0 }
	return p
}

func TestPortBusyChecksUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if !systemPortBusy(port) {
		t.Fatalf("port %d with UDP listener must be busy", port)
	}
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !systemPortBusy(ln.Addr().(*net.TCPAddr).Port) {
		t.Fatal("port with TCP listener must be busy")
	}
}

func TestCreateNodeLinkAndSubnet(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	n1, err := p.createNode(nodeDraft{Name: "HK 1"})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := p.createNode(nodeDraft{Name: "HK 2"})
	if err != nil {
		t.Fatal(err)
	}
	if n1.SubnetSeq == n2.SubnetSeq {
		t.Fatal("subnets must differ")
	}
	if n1.Password == "" || n1.Password == n2.Password {
		t.Fatal("passwords must be random and distinct")
	}
	link := n1.Link("example.com")
	wantLink := "tsubasa://" + n1.Password + "@example.com:" + strconv.Itoa(n1.Port) +
		"?look=quic&sni=www.cloudflare.com&hello=browser&hop=" + n1.hopRange() +
		"&faketcp=" + strconv.Itoa(n1.fakeTCPPort()) + "&ip=10.10.1.0%2F24#HK%201"
	if link != wantLink {
		t.Fatalf("bad link:\n got %s\nwant %s", link, wantLink)
	}
	if n1.hopEnd()-n1.hopStart() != 31 || n1.fakeTCPPort() != n1.Port+32 {
		t.Fatalf("bad port block: hop %s faketcp %d", n1.hopRange(), n1.fakeTCPPort())
	}
	if n2.Port >= n1.Port && n2.Port < n1.Port+portBlockSize ||
		n1.Port >= n2.Port && n1.Port < n2.Port+portBlockSize {
		t.Fatalf("port blocks overlap: %d and %d", n1.Port, n2.Port)
	}
	cfg := nodeConfig(n1)
	for _, want := range []string{
		`mode = "server"`,
		`listen = ":` + n1.hopRange() + `"`,
		`tcp-listen = ":` + strconv.Itoa(n1.Port) + `"`,
		`faketcp-listen = ":` + strconv.Itoa(n1.fakeTCPPort()) + `"`,
		`tun = "tsub1"`, "gateway = true", "multi = true", "streams = true",
		"fec = true", `look = "quic"`, `look-site = "www.cloudflare.com:443"`,
		"firewall = false", "v = true", n1.tunAddr(),
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("config missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, n1.Password) {
		t.Fatal("password must not be in config file")
	}
}

func TestSubnetNotReusedAfterDelete(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	n1, _ := p.createNode(nodeDraft{Name: "a"})
	p.mu.Lock()
	p.deleteNodeLocked(n1.ID)
	_ = p.saveStateLocked()
	p.mu.Unlock()
	n2, err := p.createNode(nodeDraft{Name: "b"})
	if err != nil {
		t.Fatal(err)
	}
	if n2.SubnetSeq == n1.SubnetSeq {
		t.Fatal("subnet seq must not be reused immediately after delete")
	}
}

func TestQuotaAndExpiryDisable(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	n, err := p.createNode(nodeDraft{Name: "q", QuotaBytes: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !p.isRunningLocked(n) {
		t.Fatal("node should be running")
	}
	p.mu.Lock()
	n.Traffic = 100
	p.enforceNodeLocked(n, time.Now())
	p.mu.Unlock()
	if p.isRunningLocked(n) || !n.QuotaDisabled {
		t.Fatal("over-quota node must stop")
	}
	// Reset traffic revives it.
	p.mu.Lock()
	n.Traffic = 0
	n.QuotaDisabled = false
	p.enforceNodeLocked(n, time.Now())
	p.mu.Unlock()
	if !p.isRunningLocked(n) {
		t.Fatal("node should restart after traffic reset")
	}
	// Expiry stops it.
	p.mu.Lock()
	n.ExpireAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	p.enforceNodeLocked(n, time.Now())
	p.mu.Unlock()
	if p.isRunningLocked(n) {
		t.Fatal("expired node must stop")
	}
}

func TestStateRestore(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	n, err := p.createNode(nodeDraft{Name: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	p2 := newPanel(p.dataDir, "/nonexistent/tsubasa-tun-slugger", "example.com")
	if err := p2.loadState(); err != nil {
		t.Fatal(err)
	}
	if len(p2.state.Nodes) != 1 || p2.state.Nodes[0].ID != n.ID {
		t.Fatal("node not restored")
	}
	if p2.state.Nodes[0].Password != n.Password || p2.state.Nodes[0].SubnetSeq != n.SubnetSeq {
		t.Fatal("password/subnet not restored")
	}
	if p2.state.NextSubnet <= n.SubnetSeq {
		t.Fatal("next subnet counter not restored")
	}
	info, err := os.Stat(filepath.Join(p.dataDir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode = %o, want 600", info.Mode().Perm())
	}
}

func TestLoginAndAPI(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	// API without token -> 401
	resp, err := http.Get(srv.URL + "/api/nodes")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth api = %d", resp.StatusCode)
	}

	// Create via API with token
	req, _ := http.NewRequest("POST", srv.URL+"/api/nodes", strings.NewReader(`{"name":"api-node"}`))
	req.Header.Set("Authorization", "Bearer "+p.state.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d", resp.StatusCode)
	}
	var created apiNode
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Link, "tsubasa://") || created.Subnet == "" {
		t.Fatalf("bad created node: %+v", created)
	}
	if created.HopStart != created.Port || created.HopEnd != created.Port+31 ||
		created.FakeTCPPort != created.Port+32 || created.Look != "quic" ||
		created.LookSite != "www.cloudflare.com:443" || created.HopRange == "" {
		t.Fatalf("bad 313 fields: %+v", created)
	}

	// Login page renders; wrong password rejected.
	resp2, err := http.PostForm(srv.URL+"/login", url.Values{
		"username": {"admin"}, "password": {"wrong"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("bad login = %d", resp2.StatusCode)
	}
}

func TestAgedNodeRollingRestart(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	starts, stops := 0, 0
	running := map[string]bool{}
	p.startNodeFn = func(n *Node) { starts++; running[n.ID] = true }
	p.stopNodeFn = func(n *Node) { stops++; delete(running, n.ID) }
	p.isRunningFn = func(n *Node) bool { return running[n.ID] }
	n, err := p.createNode(nodeDraft{Name: "aged"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// Young process, idle: no restart.
	p.mu.Lock()
	p.procStarted[n.ID] = now.Add(-time.Hour)
	n.LastSeen = now.Add(-time.Hour).Unix()
	p.maybeRestartAgedNodeLocked(n, now)
	p.mu.Unlock()
	if starts != 1 || stops != 0 {
		t.Fatalf("young idle node restarted: starts=%d stops=%d", starts, stops)
	}

	// Aged past nodeRestartAge but recently active: no restart,
	// an in-use connection must not be dropped.
	p.mu.Lock()
	p.procStarted[n.ID] = now.Add(-nodeRestartAge - time.Hour)
	n.LastSeen = now.Add(-time.Minute).Unix()
	p.maybeRestartAgedNodeLocked(n, now)
	p.mu.Unlock()
	if starts != 1 || stops != 0 {
		t.Fatalf("aged active node restarted: starts=%d stops=%d", starts, stops)
	}

	// Aged and idle: rolling restart, age clock resets.
	p.mu.Lock()
	n.LastSeen = now.Add(-nodeRestartIdle - time.Minute).Unix()
	p.maybeRestartAgedNodeLocked(n, now)
	startedAt := p.procStarted[n.ID]
	p.mu.Unlock()
	if starts != 2 || stops != 1 || !running[n.ID] {
		t.Fatalf("aged idle node not restarted: starts=%d stops=%d running=%v", starts, stops, running[n.ID])
	}
	if !startedAt.Equal(now) {
		t.Fatalf("age clock not reset: %v want %v", startedAt, now)
	}

	// Past the hard cap: restart even if traffic looks recent
	// (a wedged node receiving handshake retries looks active).
	p.mu.Lock()
	p.procStarted[n.ID] = now.Add(-nodeRestartHardAge - time.Hour)
	n.LastSeen = now.Unix()
	p.maybeRestartAgedNodeLocked(n, now)
	p.mu.Unlock()
	if starts != 3 || stops != 2 || !running[n.ID] {
		t.Fatalf("hard-cap node not restarted: starts=%d stops=%d running=%v", starts, stops, running[n.ID])
	}
}

func TestManualPortUsedByUDP(t *testing.T) {
	p := testPanel(t)
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if _, err := p.createNode(nodeDraft{Name: "x", Port: port}); err != errPortUsed {
		t.Fatalf("want errPortUsed, got %v", err)
	}
}

func TestManualPortBlockConflicts(t *testing.T) {
	p := testPanel(t)
	p.portBusyFn = func(port int) bool { return false }
	n1, err := p.createNode(nodeDraft{Name: "a", Port: 31000})
	if err != nil {
		t.Fatal(err)
	}
	if n1.hopRange() != "31000-31031" || n1.fakeTCPPort() != 31032 {
		t.Fatalf("bad block: hop %s faketcp %d", n1.hopRange(), n1.fakeTCPPort())
	}
	// Inside n1's block, and overlapping its tail: both rejected.
	for _, port := range []int{31000, 31010, 31032, 30990} {
		if _, err := p.createNode(nodeDraft{Name: "x", Port: port}); err != errPortUsed {
			t.Fatalf("port %d: want errPortUsed, got %v", port, err)
		}
	}
	// First free base after the block works.
	if _, err := p.createNode(nodeDraft{Name: "b", Port: 31033}); err != nil {
		t.Fatalf("port 31033 should be free: %v", err)
	}
	// Block must fit in 65535.
	if _, err := p.createNode(nodeDraft{Name: "c", Port: 65504}); err != errBadPort {
		t.Fatalf("port 65504: want errBadPort, got %v", err)
	}
	if _, err := p.createNode(nodeDraft{Name: "c", Port: 65503}); err != nil {
		t.Fatalf("port 65503 should fit exactly: %v", err)
	}
}

func TestAutoPortBlockAvoidsBusyPorts(t *testing.T) {
	p := testPanel(t)
	// Everything busy except one exact 33-port window.
	p.portBusyFn = func(port int) bool { return port < 32000 || port > 32032 }
	n, err := p.createNode(nodeDraft{Name: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if n.Port != 32000 {
		t.Fatalf("auto block = %d, want 32000", n.Port)
	}
	// No second window left.
	if _, err := p.createNode(nodeDraft{Name: "auto2"}); err != errNoPort {
		t.Fatalf("want errNoPort, got %v", err)
	}
}

func TestMigrationKeepsFreePortAndReassignsConflicts(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "nodes"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Pre-313 state: two neighbouring nodes (31000, 31010) and one whose
	// block tail is taken by a system listener (32005 busy).
	state := `{"admin_user":"admin","admin_hash":"x","api_token":"tok","next_subnet":4,"nodes":[
		{"id":"n1","name":"keep","port":31000,"password":"pw1","subnet_seq":1,"enabled":true,"quota_bytes":0,"expire_at":"","created_at":"2026-12-21","traffic_bytes":0},
		{"id":"n2","name":"move","port":31010,"password":"pw2","subnet_seq":2,"enabled":true,"quota_bytes":0,"expire_at":"","created_at":"2026-12-21","traffic_bytes":0},
		{"id":"n3","name":"busy","port":32000,"password":"pw3","subnet_seq":3,"enabled":true,"quota_bytes":0,"expire_at":"","created_at":"2026-12-21","traffic_bytes":0}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	p := newPanel(dir, "/nonexistent/tsubasa-tun-slugger", "example.com")
	p.portBusyFn = func(port int) bool { return port == 32005 }
	if err := p.loadState(); err != nil {
		t.Fatal(err)
	}
	byName := map[string]*Node{}
	for _, n := range p.state.Nodes {
		byName[n.Name] = n
	}
	if byName["keep"].Port != 31000 {
		t.Fatalf("keep node moved to %d", byName["keep"].Port)
	}
	if byName["move"].Port == 31010 {
		t.Fatal("conflicting node kept its port")
	}
	if byName["busy"].Port == 32000 {
		t.Fatal("node with busy block tail kept its port")
	}
	// Passwords/subnets preserved, blocks pairwise disjoint, state saved.
	for name, want := range map[string]struct {
		pw  string
		seq int
	}{"keep": {"pw1", 1}, "move": {"pw2", 2}, "busy": {"pw3", 3}} {
		if byName[name].Password != want.pw || byName[name].SubnetSeq != want.seq {
			t.Fatalf("%s password/subnet changed: %+v", name, byName[name])
		}
	}
	for i, a := range p.state.Nodes {
		for _, b := range p.state.Nodes[i+1:] {
			if a.Port < b.Port+portBlockSize && b.Port < a.Port+portBlockSize {
				t.Fatalf("blocks overlap after migration: %s %d, %s %d", a.Name, a.Port, b.Name, b.Port)
			}
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"port": `+strconv.Itoa(byName["move"].Port)) {
		t.Fatal("migrated port not persisted")
	}
}

func TestParseIptablesTraffic(t *testing.T) {
	n := &Node{Port: 31000}
	listing := `Chain INPUT (policy ACCEPT 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
   10  1000 ACCEPT     udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpts:31000:31031
    5   500 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:31000
    2   200 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:31032
    9  9000 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:310000
    9  9000 ACCEPT     udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:31000 /* tsubasa-panel */
    9  9000 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:31000 /* other-comment */
    9  9000 ACCEPT     udp  --  *      *       0.0.0.0/0            0.0.0.0/0            udp dpt:31032
    9  9000 ACCEPT     tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpts:31000:31031
`
	if got := parseIptablesTraffic(listing, "INPUT", n); got != 1700 {
		t.Fatalf("INPUT traffic = %d, want 1700", got)
	}
	out := strings.ReplaceAll(listing, "dpts:", "spts:")
	out = strings.ReplaceAll(out, "dpt:", "spt:")
	if got := parseIptablesTraffic(out, "OUTPUT", n); got != 1700 {
		t.Fatalf("OUTPUT traffic = %d, want 1700", got)
	}
	specs := nodePortSpecs(n)
	want := [][2]string{{"udp", "31000:31031"}, {"tcp", "31000"}, {"tcp", "31032"}}
	if len(specs) != len(want) {
		t.Fatalf("specs = %v", specs)
	}
	for i := range want {
		if specs[i] != want[i] {
			t.Fatalf("spec[%d] = %v, want %v", i, specs[i], want[i])
		}
	}
	// Counting rules must stay plain protocol+port ACCEPT: a comment match
	// makes VpsCT's ingress check fail closed (ingress_policy_unsupported)
	// on hosts running both panels.
	if got := strings.Join(fwRule("INPUT", "udp", "31000:31031"), " "); got != "INPUT -p udp --dport 31000:31031 -j ACCEPT" {
		t.Fatalf("fwRule INPUT = %q", got)
	}
	if got := strings.Join(fwRule("OUTPUT", "tcp", "31000"), " "); got != "OUTPUT -p tcp --sport 31000 -j ACCEPT" {
		t.Fatalf("fwRule OUTPUT = %q", got)
	}
	if got := strings.Join(legacyFWRule("INPUT", "tcp", "31000"), " "); !strings.Contains(got, "--comment "+fwComment) {
		t.Fatalf("legacyFWRule = %q", got)
	}
}

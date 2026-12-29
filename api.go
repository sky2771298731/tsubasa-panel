package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

type apiNode struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Port         int    `json:"port"`
	HopStart     int    `json:"hop_start"`
	HopEnd       int    `json:"hop_end"`
	HopRange     string `json:"hop_range"`
	FakeTCPPort  int    `json:"faketcp_port"`
	Look         string `json:"look"`
	LookSite     string `json:"look_site"`
	Subnet       string `json:"subnet"`
	Enabled      bool   `json:"enabled"`
	Running      bool   `json:"running"`
	Disabled     bool   `json:"disabled"`
	OverQuota    bool   `json:"over_quota"`
	Expired      bool   `json:"expired"`
	QuotaBytes   uint64 `json:"quota_bytes"`
	TrafficBytes uint64 `json:"traffic_bytes"`
	ExpireAt     string `json:"expire_at"`
	CreatedAt    string `json:"created_at"`
	LastSeen     int64  `json:"last_seen,omitempty"`
	LastError    string `json:"last_error,omitempty"`
	Link         string `json:"link,omitempty"`
}

func (p *Panel) describeNodeLocked(n *Node, now time.Time) apiNode {
	return apiNode{
		ID: n.ID, Name: n.Name, Port: n.Port,
		HopStart: n.hopStart(), HopEnd: n.hopEnd(), HopRange: n.hopRange(),
		FakeTCPPort: n.fakeTCPPort(), Look: "quic", LookSite: lookSite,
		Subnet:  n.subnet(),
		Enabled: n.Enabled, Running: p.isRunningLocked(n),
		Disabled: n.isDisabled(now), OverQuota: n.isOverQuota(),
		Expired: n.isExpired(now), QuotaBytes: n.QuotaBytes,
		TrafficBytes: n.Traffic, ExpireAt: n.ExpireAt,
		CreatedAt: n.CreatedAt, LastSeen: n.LastSeen,
		LastError: n.LastError, Link: n.Link(p.host),
	}
}

func (p *Panel) hasValidBearerToken(r *http.Request) (present, valid bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return false, false
	}
	got := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	p.mu.Lock()
	want := p.state.APIToken
	p.mu.Unlock()
	if want == "" || len(got) != len(want) {
		return true, false
	}
	return true, subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (p *Panel) apiAuth(w http.ResponseWriter, r *http.Request) bool {
	if _, valid := p.hasValidBearerToken(r); valid {
		return true
	}
	apiError(w, http.StatusUnauthorized, "unauthorized")
	return false
}

func (p *Panel) apiOrSessionAuth(w http.ResponseWriter, r *http.Request) bool {
	if present, valid := p.hasValidBearerToken(r); present {
		if valid {
			return true
		}
		apiError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	if _, _, ok := p.currentSession(r); ok {
		return true
	}
	apiError(w, http.StatusUnauthorized, "unauthorized")
	return false
}

func (p *Panel) handleAPIListNodes(w http.ResponseWriter, r *http.Request) {
	if !p.apiOrSessionAuth(w, r) {
		return
	}
	now := time.Now()
	p.mu.Lock()
	nodes := make([]apiNode, 0, len(p.state.Nodes))
	for _, n := range p.state.Nodes {
		nodes = append(nodes, p.describeNodeLocked(n, now))
	}
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

type apiCreateRequest struct {
	Name     string `json:"name"`
	Port     int    `json:"port"`
	Quota    uint64 `json:"quota"`
	ExpireAt string `json:"expire_at"`
}

func (p *Panel) handleAPICreateNode(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	var req apiCreateRequest
	if !readJSON(w, r, &req) {
		return
	}
	n, err := p.createNode(nodeDraft{
		Name: req.Name, Port: req.Port,
		QuotaBytes: req.Quota, ExpireAt: req.ExpireAt,
	})
	if err != nil {
		p.apiStoreError(w, err)
		return
	}
	p.mu.Lock()
	desc := p.describeNodeLocked(n, time.Now())
	p.mu.Unlock()
	writeJSON(w, http.StatusCreated, desc)
}

func (p *Panel) handleAPIGetNode(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	p.mu.Lock()
	n := p.findNodeLocked(r.PathValue("id"))
	if n == nil {
		p.mu.Unlock()
		apiError(w, http.StatusNotFound, "node not found")
		return
	}
	desc := p.describeNodeLocked(n, time.Now())
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, desc)
}

func (p *Panel) handleAPINodeLink(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	p.mu.Lock()
	n := p.findNodeLocked(r.PathValue("id"))
	if n == nil {
		p.mu.Unlock()
		apiError(w, http.StatusNotFound, "node not found")
		return
	}
	link := n.Link(p.host)
	p.mu.Unlock()
	if link == "" {
		apiError(w, http.StatusBadRequest, "panel host not configured (-host)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"link": link})
}

type apiUpdateRequest struct {
	Name         *string `json:"name"`
	Quota        *uint64 `json:"quota"`
	ExpireAt     *string `json:"expire_at"`
	Enabled      *bool   `json:"enabled"`
	ResetTraffic bool    `json:"reset_traffic"`
}

func (p *Panel) handleAPIUpdateNode(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	var req apiUpdateRequest
	if !readJSON(w, r, &req) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.findNodeLocked(r.PathValue("id"))
	if n == nil {
		apiError(w, http.StatusNotFound, "node not found")
		return
	}
	if req.Name != nil {
		name, err := cleanName(*req.Name)
		if err != nil || name == "" {
			apiError(w, http.StatusBadRequest, "bad name")
			return
		}
		n.Name = name
	}
	if req.Quota != nil {
		n.QuotaBytes = *req.Quota
	}
	if req.ExpireAt != nil {
		exp, err := parseExpire(*req.ExpireAt)
		if err != nil {
			apiError(w, http.StatusBadRequest, "bad expire_at")
			return
		}
		n.ExpireAt = exp
	}
	if req.ResetTraffic {
		n.Traffic = 0
		n.lastCount = p.readTrafficLocked(n)
		if n.QuotaDisabled && !n.ManualDisabled {
			n.QuotaDisabled = false
		}
	}
	now := time.Now()
	if req.Enabled != nil {
		if *req.Enabled {
			n.ManualDisabled = false
			n.QuotaDisabled = false
		} else {
			n.ManualDisabled = true
			n.Enabled = false
			p.stopNodeLocked(n)
		}
	}
	p.enforceNodeLocked(n, now)
	if err := p.saveStateLocked(); err != nil {
		apiError(w, http.StatusInternalServerError, "save failed")
		return
	}
	writeJSON(w, http.StatusOK, p.describeNodeLocked(n, now))
}

func (p *Panel) handleAPIPurgeExpired(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	now := time.Now()
	p.mu.Lock()
	var ids []string
	for _, n := range p.state.Nodes {
		if n.isExpired(now) {
			ids = append(ids, n.ID)
		}
	}
	for _, id := range ids {
		p.deleteNodeLocked(id)
	}
	_ = p.saveStateLocked()
	p.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": len(ids)})
}

func (p *Panel) handleAPIDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !p.apiAuth(w, r) {
		return
	}
	p.mu.Lock()
	deleted := p.deleteNodeLocked(r.PathValue("id"))
	if deleted {
		_ = p.saveStateLocked()
	}
	p.mu.Unlock()
	if !deleted {
		apiError(w, http.StatusNotFound, "node not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (p *Panel) apiStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBadName):
		apiError(w, http.StatusBadRequest, "bad name")
	case errors.Is(err, errBadPort):
		apiError(w, http.StatusBadRequest, "bad port (main port + 32 must be <= 65535)")
	case errors.Is(err, errPortUsed):
		apiError(w, http.StatusConflict, "port block used (main port..main port+32, tcp or udp)")
	case errors.Is(err, errNoPort):
		apiError(w, http.StatusConflict, "no free 33-port block in 30000-40000")
	case errors.Is(err, errNoSubnet):
		apiError(w, http.StatusConflict, "no free subnet")
	case errors.Is(err, errBadExpire):
		apiError(w, http.StatusBadRequest, "bad expire_at")
	default:
		apiError(w, http.StatusInternalServerError, "save failed")
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dest any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dest); err != nil {
		apiError(w, http.StatusBadRequest, "invalid json")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func apiError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}

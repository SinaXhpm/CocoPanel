package panelapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// Zone transfers to secondary name servers (admins): PowerDNS notifies
// them of every change and lets them copy the zones, optionally through a
// catalog zone (RFC 9432) so they add and drop zones by themselves, and
// optionally signed with a TSIG key. Settings are kept in panel_meta
// "dns_transfers"; the TSIG key only in PowerDNS.

type dnsTransfers struct {
	Secondaries []string `json:"secondaries"`
	Catalog     string   `json:"catalog"`
	TSIG        bool     `json:"tsig"`
}

// agentDNSTransfers is the agent's form (DnsTransfers).
type agentDNSTransfers struct {
	Secondaries []string `json:"Secondaries"`
	Catalog     string   `json:"Catalog"`
	Tsig        bool     `json:"Tsig"`
}

type configureDNSTransfersRequest struct {
	Action     string            `json:"Action"` // configure-dns-transfers
	Owner      string            `json:"Owner"`
	Spec       agentDNSTransfers `json:"Spec"`
	Generation int64             `json:"Generation"`
}

// hostGen numbers a change of a server-wide setting, kept ahead of the
// agent's journal even if the panel's database is restored.
func (s *Server) hostGen(ctx context.Context, key string) (int64, error) {
	raw, err := s.cfg.Auth.GetMeta(ctx, key)
	if err != nil {
		return 0, err
	}
	prev, _ := strconv.ParseInt(raw, 10, 64)
	gen := max(prev+1, time.Now().Unix())
	return gen, s.cfg.Auth.SetMeta(ctx, key, strconv.FormatInt(gen, 10))
}

func (s *Server) readDNSTransfers(ctx context.Context) (dnsTransfers, error) {
	t := dnsTransfers{Secondaries: []string{}}
	raw, err := s.cfg.Auth.GetMeta(ctx, "dns_transfers")
	if err != nil || raw == "" {
		return t, err
	}
	err = json.Unmarshal([]byte(raw), &t)
	if t.Secondaries == nil {
		t.Secondaries = []string{}
	}
	return t, err
}

// GET /api/v1/dns/transfers (admin)
func (s *Server) handleGetDNSTransfers(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	t, err := s.readDNSTransfers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the settings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "transfers": t})
}

// POST /api/v1/dns/transfers {secondaries, catalog, tsig} (admin). The
// answer carries the TSIG key when it is on; send the same settings again
// to see it again.
func (s *Server) handleSetDNSTransfers(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	if !requireAdmin(w, sess) {
		return
	}
	var body dnsTransfers
	if err := decodeJSON(r, 8<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(body.Secondaries) > 10 {
		writeErr(w, http.StatusBadRequest, "at most 10 secondary name servers")
		return
	}
	spec := agentDNSTransfers{Secondaries: []string{}, Catalog: strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Catalog), ".")), Tsig: body.TSIG}
	for _, raw := range body.Secondaries {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || ip.Zone() != "" {
			writeErr(w, http.StatusBadRequest, strconv.Quote(raw)+" is not an IP address")
			return
		}
		spec.Secondaries = append(spec.Secondaries, ip.Unmap().String())
	}
	if err := s.agentReady(); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	ctx := r.Context()
	gen, err := s.hostGen(ctx, "dns_transfers_gen")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not number the change")
		return
	}
	ip := peerIP(r).String()
	resp, err := s.cfg.ApplyAgent(ctx, s.cfg.AgentSocket, configureDNSTransfersRequest{Action: "configure-dns-transfers", Owner: "root", Spec: spec, Generation: gen})
	if err != nil {
		_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "dns-transfers", "host", ip, "failed")
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved := dnsTransfers{Secondaries: spec.Secondaries, Catalog: spec.Catalog, TSIG: spec.Tsig}
	raw, _ := json.Marshal(saved)
	if err := s.cfg.Auth.SetMeta(ctx, "dns_transfers", string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "applied, but the settings could not be saved")
		return
	}
	_ = s.cfg.Auth.AppendAudit(ctx, sess.Username, sess.Role, "dns-transfers", "host", ip, "ok")
	var d map[string]any
	_ = json.Unmarshal(resp.Details, &d)
	out := map[string]any{"ok": true, "transfers": saved, "applying": d["applying"]}
	if key, ok := d["tsig_key"].(map[string]any); ok {
		out["tsig_key"] = key
	}
	if len(spec.Secondaries) > 0 {
		out["help"] = "On each secondary: make every zone (or, with a catalog, the catalog zone as a consumer) a secondary of this server's address." +
			" With TSIG on, give each secondary the key: changes are announced signed with it, and a secondary without it ignores them."
	}
	writeJSON(w, http.StatusOK, out)
}

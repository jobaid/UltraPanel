package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jobaid/UltraPanel/internal/dnszone"
	"github.com/jobaid/UltraPanel/internal/paneldb"
)

type dnsData struct {
	Zones       []paneldb.DNSZone
	Free        []paneldb.Site // sites without a zone
	Nameservers []string
}

type zoneData struct {
	Zone        paneldb.DNSZone
	Records     []paneldb.DNSRecord
	Types       []string
	Nameservers []string
	Form        map[string]string
}

func (s *Server) dnsPage(w http.ResponseWriter, r *http.Request) {
	s.renderDNS(w, r, http.StatusOK, page{})
}

func (s *Server) renderDNS(w http.ResponseWriter, r *http.Request, status int, p page) {
	v := viewerFrom(r.Context())
	zones, err := s.db.ListDNSZones(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	sites, err := s.db.ListSites(r.Context(), v.scope())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hasZone := map[string]bool{}
	for _, z := range zones {
		hasZone[z.DomainID] = true
	}
	var free []paneldb.Site
	for _, site := range sites {
		if !hasZone[site.ID] {
			free = append(free, site)
		}
	}
	p.Title, p.Active = "DNS", v.nav("dns")
	if p.URL == "" {
		p.URL = v.Base + "/dns"
	}
	p.Data = dnsData{Zones: zones, Free: free, Nameservers: s.opt.Nameservers}
	s.render(w, r, status, "dns", p)
}

func (s *Server) renderZone(w http.ResponseWriter, r *http.Request, status int, id string, p page, form map[string]string) {
	v := viewerFrom(r.Context())
	z, recs, err := s.db.DNSZoneByID(r.Context(), v.scope(), id)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if form == nil {
		form = map[string]string{"type": "A", "ttl": "3600"}
	}
	p.Title, p.Active, p.URL = "DNS · "+z.Name, v.nav("dns"), v.Base+"/dns/"+z.ID
	p.Data = zoneData{Zone: z, Records: recs, Types: dnszone.Types, Nameservers: s.opt.Nameservers, Form: form}
	s.render(w, r, status, "dnszone", p)
}

// dnsError maps a DNS store error to a status and message (ok false: server error).
func dnsError(r *http.Request, err error) (int, string, bool) {
	var de dnszone.Error
	provider := viewerFrom(r.Context()).IsAdmin()
	switch {
	case errors.As(err, &de):
		return http.StatusUnprocessableEntity, string(de), true
	case errors.Is(err, paneldb.ErrConflict):
		return http.StatusConflict, "That domain already has a DNS zone.", true
	case errors.Is(err, paneldb.ErrNoDNSNode) && provider:
		return http.StatusUnprocessableEntity, "No DNS server is ready. Add a node with the dns role on Nodes.", true
	case errors.Is(err, paneldb.ErrNoNameservers) && provider:
		return http.StatusUnprocessableEntity, "Set the name servers first: ULTRAPANEL_NAMESERVERS on the panel server.", true
	case errors.Is(err, paneldb.ErrNoDNSNode), errors.Is(err, paneldb.ErrNoNameservers):
		return http.StatusUnprocessableEntity, "DNS hosting isn't available yet. Contact your hosting provider.", true
	case frozen(err):
		return http.StatusConflict, frozenText(err), true
	}
	return 0, "", false
}

func (s *Server) dnsCreate(w http.ResponseWriter, r *http.Request) {
	id, name, err := s.db.CreateDNSZone(r.Context(), viewerFrom(r.Context()).scope(), r.PostFormValue("domain"), s.opt.Nameservers)
	if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusUnprocessableEntity, page{Error: "Choose one of the sites."})
		return
	}
	if code, msg, ok := dnsError(r, err); ok {
		s.renderDNS(w, r, code, page{Error: msg})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_zone.created", "dns_zone", id, map[string]any{"zone": name})
	s.renderZone(w, r, http.StatusOK, id, page{Notice: "Zone " + name + " added. Point the domain to the name servers below at its registrar."}, nil)
}

func (s *Server) dnsZonePage(w http.ResponseWriter, r *http.Request) {
	s.renderZone(w, r, http.StatusOK, r.PathValue("id"), page{}, nil)
}

func (s *Server) dnsRecordCreate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	form := map[string]string{}
	for _, k := range []string{"name", "type", "ttl", "priority", "content"} {
		form[k] = strings.TrimSpace(r.PostFormValue(k))
	}
	number := func(k string) (uint32, bool) {
		if form[k] == "" {
			return 0, true
		}
		n, err := strconv.ParseUint(form[k], 10, 32)
		return uint32(n), err == nil
	}
	ttl, ok1 := number("ttl")
	prio, ok2 := number("priority")
	if !ok1 || !ok2 {
		s.renderZone(w, r, http.StatusUnprocessableEntity, id, page{Error: "TTL and priority are whole numbers."}, form)
		return
	}
	rec, err := s.db.AddDNSRecord(r.Context(), viewerFrom(r.Context()).scope(), id,
		dnszone.Record{Name: form["name"], Type: form["type"], TTL: ttl, Priority: prio, Content: form["content"]})
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, form)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_record.created", "dns_zone", id, map[string]any{"name": rec.Name, "type": rec.Type, "content": rec.Content})
	s.renderZone(w, r, http.StatusOK, id, page{Notice: rec.Name + " " + rec.Type + " added. The DNS servers have it within seconds."},
		map[string]string{"type": rec.Type, "ttl": strconv.Itoa(int(rec.TTL))})
}

func (s *Server) dnsRecordDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.db.DeleteDNSRecord(r.Context(), viewerFrom(r.Context()).scope(), id, r.PathValue("rid"))
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, nil)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderZone(w, r, http.StatusNotFound, id, page{Error: "That record no longer exists."}, nil)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_record.deleted", "dns_zone", id, map[string]any{"name": rec.Name, "type": rec.Type, "content": rec.Content})
	s.renderZone(w, r, http.StatusOK, id, page{Notice: rec.Name + " " + rec.Type + " " + rec.Content + " removed."}, nil)
}

func (s *Server) dnsZoneDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name, err := s.db.DeleteDNSZone(r.Context(), viewerFrom(r.Context()).scope(), id)
	if code, msg, ok := dnsError(r, err); ok {
		s.renderZone(w, r, code, id, page{Error: msg}, nil)
		return
	} else if errors.Is(err, paneldb.ErrNotFound) {
		s.renderDNS(w, r, http.StatusNotFound, page{Error: "That zone no longer exists."})
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "dns_zone.deleted", "dns_zone", id, map[string]any{"zone": name})
	s.renderDNS(w, r, http.StatusOK, page{Notice: "Zone " + name + " removed. The DNS servers stop answering for it."})
}

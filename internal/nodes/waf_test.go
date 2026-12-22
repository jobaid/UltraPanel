package nodes

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/ourpanel/ourpanel/internal/paneldb"
)

// The panel's domain payload must decode into the agent's spec, firewall included.
func TestBuildApplyFirewall(t *testing.T) {
	for _, except := range [][]int32{nil, {911100, 942100}} {
		b, _ := json.Marshal(paneldb.DomainPayload{Name: "example.com", TLS: "TLS_MODE_ACME_HTTP01", WAF: "on", WAFExceptions: except})
		req, err := BuildApply(paneldb.OutboxItem{Kind: paneldb.KindDomain, ResourceID: "x", Generation: 1, Payload: b}, nil)
		if err != nil {
			t.Fatal(err)
		}
		d := req.GetDomain()
		var got []int32
		for _, id := range d.GetWafExceptions() {
			got = append(got, int32(id))
		}
		if d.GetWaf() != "on" || !slices.Equal(got, except) {
			t.Fatalf("got %v %v", d.GetWaf(), got)
		}
	}
}

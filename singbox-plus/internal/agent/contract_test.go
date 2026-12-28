package agent

import (
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/inventory"
	"github.com/showcode1024/singbox-auto/singbox-plus/internal/store"
	"testing"
)

func TestContract(t *testing.T) {
	f, err := ReadJSONMap("../../../tests/fixtures/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{"registration_id": "original", "node_id": "node"}
	for _, code := range f["revoked"].([]any) {
		e := &TransportError{Status: 410, Code: code.(string), RegistrationID: "original", NodeID: "node"}
		if !revoked(e, cfg) {
			t.Fatal(e.Code)
		}
		e.RegistrationID = "late"
		if revoked(e, cfg) {
			t.Fatal("late revocation")
		}
	}
	for _, status := range []int{403, 404, 410} {
		if revoked(&TransportError{Status: status}, cfg) {
			t.Fatal(status)
		}
	}
	for i, item := range f["inbounds"].([]any) {
		if !inventory.Managed(item.(map[string]any)["type"].(string)) {
			t.Fatal(i)
		}
	}
	ack, err := parseAcks([]any{f["ack"]})
	if err != nil || ack[0] != (store.Ack{Epoch: "contract1", Seq: 1}) {
		t.Fatal(ack, err)
	}
}

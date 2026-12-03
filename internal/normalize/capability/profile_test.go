package capability

import (
	"reflect"
	"testing"
)

func TestLookup_FallsBackToGeneric(t *testing.T) {
	t.Parallel()
	if Lookup("nope").Vendor != "generic" || Lookup("fortigate").Vendor != "fortigate" {
		t.Fatal("Lookup fallback")
	}
	if !reflect.DeepEqual(Vendors(), []string{"fortigate", "generic", "meraki", "opnsense", "pfsense", "unifi"}) {
		t.Errorf("Vendors() = %v", Vendors())
	}
	p := Lookup("meraki")
	if p.Spec(NatSrcIP).Source != SourceNone {
		t.Error("meraki cannot supply NAT (not in syslog or NetFlow); an unlisted field must be SourceNone")
	}
	if p.Spec(AdminUser).Source != SourceAPI {
		t.Error("meraki admin audit is API-only")
	}
}

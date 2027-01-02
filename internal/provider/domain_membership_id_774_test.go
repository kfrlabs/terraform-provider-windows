// Package provider — unit tests for issue #774 (ADR-0017 amendment):
// the windows_domain_membership twin identity decision. The resource ID
// is the lower-cased domain DNS name (it manages membership in one
// specific domain); the data source ID is the host MachineGuid (it
// observes this machine's membership state). Both are kept, documented.
// These tests pin the documented rationale in both `id` descriptions so
// a future schema edit must revisit ADR-0017 deliberately. The actual
// ID values are pinned by the existing handler tests
// (TestDomainMembershipImportState*, TestDomainMembershipDSRead_*);
// this issue changes no ID, import or behaviour.
package provider

import (
	"strings"
	"testing"

	dsschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	rsschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
)

// TestDomainMembershipID774_DocumentedDivergence pins the #774 decision
// in both schema descriptions: respective ID value, rationale,
// twin/ADR cross-reference, and the distinction from #760.
func TestDomainMembershipID774_DocumentedDivergence(t *testing.T) {
	resAttrs, resMD := twinResourceAttrs(t, NewWindowsDomainMembershipResource())
	raw, ok := resAttrs["id"]
	if !ok {
		t.Fatal("windows_domain_membership resource: schema missing id attribute (#774)")
	}
	idAttr, ok := raw.(rsschema.StringAttribute)
	if !ok {
		t.Fatalf("windows_domain_membership resource: id is not a StringAttribute (%T)", raw)
	}
	for _, want := range []string{"lower-cased domain DNS name", "forces replacement", "MachineGuid", "ADR-0017", "#774", "#760"} {
		if !strings.Contains(idAttr.Description, want) {
			t.Errorf("resource id Description must contain %q (#774), got %q", want, idAttr.Description)
		}
		if !strings.Contains(idAttr.MarkdownDescription, want) {
			t.Errorf("resource id MarkdownDescription must contain %q (#774), got %q", want, idAttr.MarkdownDescription)
		}
	}
	if !strings.Contains(resMD, "ADR-0017") || !strings.Contains(resMD, "#774") {
		t.Errorf("resource schema description must cross-reference the twin ID divergence (ADR-0017, #774), got %q", resMD)
	}

	dsAttrs, dsMD := twinDataSourceAttrs(t, NewWindowsDomainMembershipDataSource())
	raw, ok = dsAttrs["id"]
	if !ok {
		t.Fatal("windows_domain_membership data source: schema missing id attribute (#774)")
	}
	dsIDAttr, ok := raw.(dsschema.StringAttribute)
	if !ok {
		t.Fatalf("windows_domain_membership data source: id is not a StringAttribute (%T)", raw)
	}
	for _, want := range []string{"MachineGuid", "preferred singleton identity (ADR-0017)", "lower-cased domain DNS name", "workgroup", "machine_id", "#774", "#760"} {
		if !strings.Contains(dsIDAttr.Description, want) {
			t.Errorf("data source id Description must contain %q (#774), got %q", want, dsIDAttr.Description)
		}
	}
	if !strings.Contains(dsMD, "ADR-0017") || !strings.Contains(dsMD, "#774") {
		t.Errorf("data source schema description must cross-reference the twin ID divergence (ADR-0017, #774), got %q", dsMD)
	}
}

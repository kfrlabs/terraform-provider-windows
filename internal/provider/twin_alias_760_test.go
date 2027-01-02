// Package provider — unit tests for issue #760 (ADR-0018): Computed alias
// attributes under the twin's name for the divergent pairs found by the
// 2027-01-02 coherence audit, plus the documented intentional divergences
// (windows_power_plan nested plans[] keys, create_parents vs
// create_parent_directories).
//
// Every alias must carry exactly the same value as its primary attribute
// on the same side. The handlers exercised here reuse the per-resource
// fakes from the sibling *_test.go files in this package.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// windows_iis_binding: certificate_thumbprint <-> certificate_hash
// ---------------------------------------------------------------------------

func TestTwinAlias760_IISBindingResourceStateToModelHashMirrorsThumbprint(t *testing.T) {
	thumbA := strings.Repeat("A", 40)
	thumbB := strings.Repeat("B", 40)
	cases := []struct {
		name      string
		planThumb types.String
		observed  string
		sslFlags  int64
		wantThumb types.String
	}{
		{
			name:      "bound certificate keeps configured spelling",
			planThumb: types.StringValue(strings.ToLower(thumbA)),
			observed:  thumbA,
			sslFlags:  1,
			wantThumb: types.StringValue(strings.ToLower(thumbA)),
		},
		{
			name:      "no certificate projects null",
			planThumb: types.StringNull(),
			observed:  "",
			sslFlags:  0,
			wantThumb: types.StringNull(),
		},
		{
			name:      "out-of-band drift surfaces observed canonical thumbprint",
			planThumb: types.StringValue(thumbA),
			observed:  thumbB,
			sslFlags:  1,
			wantThumb: types.StringValue(thumbB),
		},
		{
			name:      "explicit empty detach spelling is preserved",
			planThumb: types.StringValue(""),
			observed:  "",
			sslFlags:  0,
			wantThumb: types.StringValue(""),
		},
		{
			name:      "unknown plan thumbprint surfaces observed canonical thumbprint",
			planThumb: types.StringUnknown(),
			observed:  thumbA,
			sslFlags:  1,
			wantThumb: types.StringValue(thumbA),
		},
		{
			// F632-4 CCS arm: SslFlags bit 1 set, host carries no per-binding
			// hash, so the configured thumbprint is echoed by design.
			name:      "central certificate store arm echoes plan thumbprint",
			planThumb: types.StringValue(thumbA),
			observed:  "",
			sslFlags:  2,
			wantThumb: types.StringValue(thumbA),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := windowsIISBindingModel{CertificateThumbprint: tc.planThumb}
			observed := &winclient.IISBindingState{
				SiteName:              "web",
				Protocol:              "https",
				IPAddress:             "*",
				Port:                  443,
				HostHeader:            "example.com",
				BindingInformation:    "*:443:example.com",
				CertificateThumbprint: tc.observed,
				SslFlags:              tc.sslFlags,
			}
			m := iisBindingStateToModel(plan, observed)
			if !m.CertificateThumbprint.Equal(tc.wantThumb) {
				t.Errorf("certificate_thumbprint = %v, want %v", m.CertificateThumbprint, tc.wantThumb)
			}
			if !m.CertificateHash.Equal(m.CertificateThumbprint) {
				t.Errorf("certificate_hash = %v, must exactly equal certificate_thumbprint %v (#760)", m.CertificateHash, m.CertificateThumbprint)
			}
		})
	}
}

func TestTwinAlias760_IISBindingDataSourceThumbprintMirrorsHash(t *testing.T) {
	thumb := "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	st := &winclient.IISBindingState{
		SiteName:              "Default Web Site",
		Protocol:              winclient.IISBindingProtocolHTTPS,
		IPAddress:             "*",
		Port:                  443,
		HostHeader:            "example.com",
		BindingInformation:    "*:443:example.com",
		CertificateThumbprint: thumb,
		CertificateStoreName:  "My",
		SslFlags:              1,
	}
	d := &windowsIISBindingDataSource{client: &fakeIISBindingClientDS{readOut: st}}
	proto := "https"
	cfg := iisBindDSConfig("Default Web Site", "*:443:example.com", &proto)
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	var state windowsIISBindingDataSourceModel
	if diags := resp.State.Get(context.Background(), &state); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if state.CertificateHash.ValueString() != thumb {
		t.Errorf("certificate_hash = %q, want %q", state.CertificateHash.ValueString(), thumb)
	}
	if !state.CertificateThumbprint.Equal(state.CertificateHash) {
		t.Errorf("certificate_thumbprint = %v, must exactly equal certificate_hash %v (#760)", state.CertificateThumbprint, state.CertificateHash)
	}
}

// ---------------------------------------------------------------------------
// windows_local_group_member: group <-> group_name, member <-> member_name
// ---------------------------------------------------------------------------

// The resource Read handler needs no ResolveGroup call (member fake only),
// so the group_name sync is proven here by poisoning the prior alias value
// and requiring Read to restore it from group.
func TestTwinAlias760_LocalGroupMemberResourceReadSyncsGroupName(t *testing.T) {
	fake := &fakeLocalGroupMemberClient{
		getOut: &winclient.LocalGroupMemberState{
			GroupSID:        "S-1-5-32-544",
			MemberSID:       "S-1-5-21-100-200-300-500",
			MemberName:      "DOMAIN\\alice",
			PrincipalSource: "ActiveDirectory",
		},
	}
	r := &windowsLocalGroupMemberResource{member: fake}
	schemaDef := windowsLocalGroupMemberSchemaDefinition(context.Background())
	prior := tfsdk.State{Schema: schemaDef, Raw: lgmObj(map[string]tftypes.Value{
		"id":          tftypes.NewValue(tftypes.String, "S-1-5-32-544/S-1-5-21-100-200-300-500"),
		"group":       tftypes.NewValue(tftypes.String, "Administrators"),
		"group_name":  tftypes.NewValue(tftypes.String, "STALE-WRONG-VALUE"),
		"group_sid":   tftypes.NewValue(tftypes.String, "S-1-5-32-544"),
		"member":      tftypes.NewValue(tftypes.String, "DOMAIN\\alice"),
		"member_sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-100-200-300-500"),
		"member_name": tftypes.NewValue(tftypes.String, "DOMAIN\\alice"),
	})}
	resp := &resource.ReadResponse{State: prior}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", lgmDiagDetails(resp.Diagnostics))
	}
	var m windowsLocalGroupMemberModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if !m.GroupName.Equal(m.Group) {
		t.Errorf("group_name = %v, must exactly equal group %v after Read (#760)", m.GroupName, m.Group)
	}
}

func TestTwinAlias760_LocalGroupMemberResourceUpdateSyncsGroupName(t *testing.T) {
	r := &windowsLocalGroupMemberResource{member: &fakeLocalGroupMemberClient{}}
	schemaDef := windowsLocalGroupMemberSchemaDefinition(context.Background())
	planRaw := lgmObj(map[string]tftypes.Value{
		"id":    tftypes.NewValue(tftypes.String, "S-1-5-32-544/S-1-5-21-100-200-300-500"),
		"group": tftypes.NewValue(tftypes.String, "Administrators"),
		// group_name is Computed-only: unknown at plan, as the framework
		// would hand it to Update for a value never carried by state.
		"group_name":  tftypes.NewValue(tftypes.String, tftypes.UnknownValue),
		"group_sid":   tftypes.NewValue(tftypes.String, "S-1-5-32-544"),
		"member":      tftypes.NewValue(tftypes.String, "DOMAIN\\alice"),
		"member_sid":  tftypes.NewValue(tftypes.String, "S-1-5-21-100-200-300-500"),
		"member_name": tftypes.NewValue(tftypes.String, "DOMAIN\\alice"),
	})
	plan := tfsdk.Plan{Schema: schemaDef, Raw: planRaw}
	prior := tfsdk.State{Schema: schemaDef, Raw: planRaw.Copy()}
	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: schemaDef, Raw: planRaw.Copy()}}
	r.Update(context.Background(), resource.UpdateRequest{Plan: plan, State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", lgmDiagDetails(resp.Diagnostics))
	}
	var m windowsLocalGroupMemberModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if !m.GroupName.Equal(m.Group) {
		t.Errorf("group_name = %v, must exactly equal group %v after Update (#760)", m.GroupName, m.Group)
	}
}

// Note on the local_group_member Create/Import arms: both assign
// GroupName from the same as-supplied group string proven on Read/Update
// above, but both handlers first call winclient.ResolveGroup against a
// live host, so they cannot run against a provider-package fake (the
// pre-existing limitation documented in
// resource_windows_local_group_member_test.go). They are covered by the
// acceptance suite on the CI Windows runner.

// ---------------------------------------------------------------------------
// windows_domain_membership: computer_distinguished_name <-> distinguished_name
// ---------------------------------------------------------------------------

func TestTwinAlias760_DomainMembershipResourceReadMirrorsDN(t *testing.T) {
	const ou = "OU=Servers,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ou)}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	prior := tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(map[string]tftypes.Value{
		"id":     tftypes.NewValue(tftypes.String, "corp.example.com"),
		"domain": tftypes.NewValue(tftypes.String, "corp.example.com"),
	})}
	resp := &resource.ReadResponse{State: prior}
	r.Read(context.Background(), resource.ReadRequest{State: prior}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	wantDN := "CN=WIN01," + ou
	if m.ComputerDN.ValueString() != wantDN {
		t.Fatalf("computer_distinguished_name = %q, want %q", m.ComputerDN.ValueString(), wantDN)
	}
	if !m.DistinguishedName.Equal(m.ComputerDN) {
		t.Errorf("distinguished_name = %v, must exactly equal computer_distinguished_name %v (#760)", m.DistinguishedName, m.ComputerDN)
	}
}

func TestTwinAlias760_DomainMembershipResourceUpdateMirrorsDN(t *testing.T) {
	const ou = "OU=Servers,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ou)}
	resp, m := runDMUpdate(t, fake, ou, ou)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	if m.ComputerDN.ValueString() != "CN=WIN01,"+ou {
		t.Fatalf("computer_distinguished_name = %q, want observed DN", m.ComputerDN.ValueString())
	}
	if !m.DistinguishedName.Equal(m.ComputerDN) {
		t.Errorf("distinguished_name = %v, must exactly equal computer_distinguished_name %v after Update (#760)", m.DistinguishedName, m.ComputerDN)
	}
}

func TestTwinAlias760_DomainMembershipResourceImportMirrorsDN(t *testing.T) {
	const ou = "OU=Imported,DC=corp,DC=example,DC=com"
	fake := &fakeDomainMembershipClient{readOut: dmObservedState(ou)}
	r := &windowsDomainMembershipResource{dm: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, schemaResp)
	resp := &resource.ImportStateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: dmObj(nil)}}
	r.ImportState(context.Background(), resource.ImportStateRequest{ID: "corp.example.com"}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected diags: %v", resp.Diagnostics)
	}
	var m windowsDomainMembershipModel
	if diags := resp.State.Get(context.Background(), &m); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if !m.DistinguishedName.Equal(m.ComputerDN) {
		t.Errorf("distinguished_name = %v, must exactly equal computer_distinguished_name %v after Import (#760)", m.DistinguishedName, m.ComputerDN)
	}
}

func TestTwinAlias760_DomainMembershipDataSourceMirrorsDN(t *testing.T) {
	// Joined host: both names carry the observed DN.
	d := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{readOut: joinedDMState()}}
	cfg := domainMembershipDSNullConfig()
	resp := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("unexpected errors: %v", resp.Diagnostics)
	}
	var state windowsDomainMembershipDataSourceModel
	if diags := resp.State.Get(context.Background(), &state); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if !state.ComputerDistinguishedName.Equal(state.DistinguishedName) {
		t.Errorf("computer_distinguished_name = %v, must exactly equal distinguished_name %v (#760)", state.ComputerDistinguishedName, state.DistinguishedName)
	}
	if state.ComputerDistinguishedName.ValueString() != joinedDMState().ComputerDistinguishedName {
		t.Errorf("computer_distinguished_name = %q, want observed DN %q", state.ComputerDistinguishedName.ValueString(), joinedDMState().ComputerDistinguishedName)
	}

	// Workgroup host: both names carry the same empty string.
	wg := joinedDMState()
	wg.PartOfDomain = false
	wg.Domain = ""
	wg.ComputerDistinguishedName = ""
	wg.OUPath = ""
	wg.OUPathKnown = false
	d2 := &windowsDomainMembershipDataSource{dm: &fakeDomainMembershipClientDS{readOut: wg}}
	resp2 := &datasource.ReadResponse{State: tfsdk.State{Schema: cfg.Schema}}
	d2.Read(context.Background(), datasource.ReadRequest{Config: cfg}, resp2)
	if resp2.Diagnostics.HasError() {
		t.Fatalf("workgroup read errors: %v", resp2.Diagnostics)
	}
	var state2 windowsDomainMembershipDataSourceModel
	if diags := resp2.State.Get(context.Background(), &state2); diags.HasError() {
		t.Fatalf("Get state: %v", diags)
	}
	if !state2.ComputerDistinguishedName.Equal(state2.DistinguishedName) || state2.ComputerDistinguishedName.ValueString() != "" {
		t.Errorf("workgroup aliases must both be empty and equal, got distinguished_name=%v computer_distinguished_name=%v (#760)", state2.DistinguishedName, state2.ComputerDistinguishedName)
	}
}

// ---------------------------------------------------------------------------
// Schema-level twin mapping (#760, ADR-0018)
// ---------------------------------------------------------------------------

type twinAttrChecker interface {
	IsComputed() bool
	IsOptional() bool
	IsRequired() bool
}

func twinAssertComputedOnly(t *testing.T, where string, attrs map[string]any, names ...string) {
	t.Helper()
	for _, name := range names {
		raw, ok := attrs[name]
		if !ok {
			t.Errorf("%s: schema missing attribute %q (#760)", where, name)
			continue
		}
		c, ok := raw.(twinAttrChecker)
		if !ok {
			t.Fatalf("%s: attribute %q does not expose computed/optional/required", where, name)
		}
		if !c.IsComputed() || c.IsOptional() || c.IsRequired() {
			t.Errorf("%s: attribute %q must be Computed-only, got Computed=%v Optional=%v Required=%v (#760)", where, name, c.IsComputed(), c.IsOptional(), c.IsRequired())
		}
	}
}

func twinResourceAttrs(t *testing.T, r resource.Resource) (map[string]any, string) {
	t.Helper()
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("resource schema diags: %v", resp.Diagnostics)
	}
	out := make(map[string]any, len(resp.Schema.Attributes))
	for k, v := range resp.Schema.Attributes {
		out[k] = v
	}
	return out, resp.Schema.MarkdownDescription
}

func twinDataSourceAttrs(t *testing.T, d datasource.DataSource) (map[string]any, string) {
	t.Helper()
	resp := &datasource.SchemaResponse{}
	d.Schema(context.Background(), datasource.SchemaRequest{}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("data source schema diags: %v", resp.Diagnostics)
	}
	out := make(map[string]any, len(resp.Schema.Attributes))
	for k, v := range resp.Schema.Attributes {
		out[k] = v
	}
	return out, resp.Schema.MarkdownDescription
}

func TestTwinAlias760_SchemasExposeComputedAliases(t *testing.T) {
	// iis_binding
	resAttrs, _ := twinResourceAttrs(t, NewWindowsIISBindingResource())
	twinAssertComputedOnly(t, "windows_iis_binding resource", resAttrs, "certificate_hash")
	dsAttrs, _ := twinDataSourceAttrs(t, NewWindowsIISBindingDataSource())
	twinAssertComputedOnly(t, "windows_iis_binding data source", dsAttrs, "certificate_thumbprint")

	// local_group_member (resource member_name pre-existed as Computed;
	// data source member_name remains the Required lookup key).
	resAttrs, _ = twinResourceAttrs(t, NewWindowsLocalGroupMemberResource())
	twinAssertComputedOnly(t, "windows_local_group_member resource", resAttrs, "group_name", "member_name")
	dsAttrs, _ = twinDataSourceAttrs(t, NewWindowsLocalGroupMemberDataSource())
	twinAssertComputedOnly(t, "windows_local_group_member data source", dsAttrs, "group", "member")

	// domain_membership
	resAttrs, _ = twinResourceAttrs(t, NewWindowsDomainMembershipResource())
	twinAssertComputedOnly(t, "windows_domain_membership resource", resAttrs, "distinguished_name")
	dsAttrs, _ = twinDataSourceAttrs(t, NewWindowsDomainMembershipDataSource())
	twinAssertComputedOnly(t, "windows_domain_membership data source", dsAttrs, "computer_distinguished_name")
}

// windows_power_plan: the top-level names already match on both twins
// (no alias needed); the data source's nested plans[] keys (guid/name)
// are element-scoped by design (ADR-0018). Pin both facts so a future
// schema change must revisit the documented rationale deliberately.
func TestTwinAlias760_PowerPlanTwinsAlreadyAligned(t *testing.T) {
	for _, side := range []string{"resource", "data source"} {
		var attrs map[string]any
		var md string
		if side == "resource" {
			attrs, md = twinResourceAttrs(t, NewWindowsPowerPlanResource())
		} else {
			attrs, md = twinDataSourceAttrs(t, NewWindowsPowerPlanDataSource())
		}
		for _, name := range []string{"plan_name", "plan_guid"} {
			if _, ok := attrs[name]; !ok {
				t.Errorf("windows_power_plan %s: schema missing %q (twins must stay aligned, #760)", side, name)
			}
		}
		if !strings.Contains(md, "Twin naming (#760)") {
			t.Errorf("windows_power_plan %s: schema description must document the twin naming (#760)", side)
		}
	}
	resAttrs, _ := twinResourceAttrs(t, NewWindowsPowerPlanResource())
	for _, name := range []string{"name", "guid"} {
		if _, ok := resAttrs[name]; ok {
			t.Errorf("windows_power_plan resource must not gain top-level %q (would duplicate plan_name/plan_guid, ADR-0018)", name)
		}
	}
}

// create_parents vs create_parent_directories: kept divergent with a
// recorded rationale (ADR-0018) — Optional+Computed inputs on sibling
// (non-twin) resources, not Computed twin outputs. Pin the current
// names and the corrected windows_file data source prose.
func TestTwinAlias760_CreateParentsNamesKeptWithRationale(t *testing.T) {
	fileAttrs, _ := twinResourceAttrs(t, NewWindowsFileResource())
	if _, ok := fileAttrs["create_parents"]; !ok {
		t.Error("windows_file resource must keep create_parents (#760)")
	}
	pspAttrs, _ := twinResourceAttrs(t, NewWindowsPowershellProfileResource())
	if _, ok := pspAttrs["create_parents"]; !ok {
		t.Error("windows_powershell_profile resource must keep create_parents (#760)")
	}
	dirAttrs, _ := twinResourceAttrs(t, NewWindowsDirectoryResource())
	if _, ok := dirAttrs["create_parent_directories"]; !ok {
		t.Error("windows_directory resource must keep create_parent_directories (#760)")
	}
	_, fileDSMd := twinDataSourceAttrs(t, NewWindowsFileDataSource())
	if !strings.Contains(fileDSMd, "`create_parents`") {
		t.Errorf("windows_file data source description must name the resource attribute `create_parents` (#760), got %q", fileDSMd)
	}
	if strings.Contains(fileDSMd, "create_parent_directories") {
		t.Errorf("windows_file data source description must not name the directory resource's attribute (#760), got %q", fileDSMd)
	}
}

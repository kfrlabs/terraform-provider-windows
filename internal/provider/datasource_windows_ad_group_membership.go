// Package provider: windows_ad_group_membership data source implementation.
//
// Reads the current direct members of an existing Active Directory group
// without managing them. Reuses the twin resource's
// winclient.ADGroupMembershipClient as-is (reuses_resource_client: true);
// no new winclient file is added for this data source.
//
// Spec alignment: windows_ad_group_membership data source spec
// (issue #535, foundation #531, ADR-0009, ADR-0015), twin of
// windows_ad_group_membership.
package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsADGroupMembershipDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsADGroupMembershipDataSource)(nil)
)

// NewWindowsADGroupMembershipDataSource is the constructor registered in provider.go.
func NewWindowsADGroupMembershipDataSource() datasource.DataSource {
	return &windowsADGroupMembershipDataSource{}
}

// windowsADGroupMembershipDataSource is the TPF data source type for
// windows_ad_group_membership.
type windowsADGroupMembershipDataSource struct {
	client winclient.ADGroupMembershipClient
}

// adGroupMembershipDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block, matching the sibling resource
// default so a stalled session surfaces a timeout diagnostic instead of
// blocking plan forever (windows_ad_group twin precedent).
const adGroupMembershipDSDefaultTimeout = 10 * time.Minute

// windowsADGroupMembershipDataSourceModel is the Terraform state/config
// model for the windows_ad_group_membership data source.
type windowsADGroupMembershipDataSourceModel struct {
	ID       types.String     `tfsdk:"id"`
	Group    types.String     `tfsdk:"group"`
	Members  types.Set        `tfsdk:"members"`
	Timeouts dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_ad_group_membership").
func (d *windowsADGroupMembershipDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_ad_group_membership"
}

// Schema returns the TPF schema for the windows_ad_group_membership data source.
func (d *windowsADGroupMembershipDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the current direct members of an existing Active Directory group " +
			"without managing them. The `group` lookup key accepts a distinguished name, " +
			"objectGUID (braced or unbraced), SID or sAMAccountName, and `members` are the " +
			"observed direct members in canonical DN form. A missing group fails with a " +
			"`not_found` error; the shared Active Directory errors `module_missing`, " +
			"`permission_denied`, `server_unreachable` and `authentication_failed` propagate " +
			"as typed diagnostics. Members are read from the group member attribute directly " +
			"(never enumerated), so groups larger than the ADWS enumeration limit stay " +
			"readable and foreign or deleted-object member DNs appear verbatim.",

		Attributes: map[string]datasourceschema.Attribute{
			// ---- Lookup key ----
			"group": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				Description: "Identity of the group to read (-Identity): distinguished name, objectGUID (braced or unbraced), SID or sAMAccountName, e.g. windows_ad_group.app_admins.id or .distinguished_name. A single required lookup key mirroring the resource attribute, so every form the resource accepts works here too (the windows_ad_group data source trio has no SID form; this twin does).",
			},
			// ---- Computed ----
			"members": datasourceschema.SetAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "Direct members of the group as observed in AD, in canonical DN form exactly as stored in the group member attribute (unordered set). Always DNs here: unlike the resource, which preserves each configured identity form, the data source has no configured forms to preserve, so textual equality with resource members configured as GUID/SID/sAMAccountName will differ for the same objects - compare by containment after resolving forms, or configure the resource with DNs. An empty set for a group with no direct members (valid, not an error). A user's primary-group membership never appears here.",
			},
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source ID: the group's objectGUID as an unbraced lowercase GUID string, synthesized from the lookup result. Stable across group rename/move; equals the twin resource id for the same group.",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever.
			// Absent configuration falls back to adGroupMembershipDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the twin resource's ADGroupMembershipClient.
func (d *windowsADGroupMembershipDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewWindowsADGroupMembershipClient(c)
}

// Read fetches the current direct members of the group identified by
// the `group` lookup key from the remote Windows host.
//
// The lookup goes through the twin client's Import — not Read: Import
// performs a single Get-ADGroup @__AdCommon -Identity <group>
// -Properties member,ObjectGUID lookup that resolves every accepted
// identity form (DN, objectGUID braced or unbraced, SID,
// sAMAccountName) and surfaces a missing group as a typed not_found
// error, whereas the resource Read expects the objectGUID state id
// and returns (nil, nil) for a missing group (resource refresh
// semantics: remove from state). A data source must never silently
// succeed or empty itself for a missing group, so a typed not_found
// (or a nil state) becomes an error diagnostic naming the `group`
// lookup key and its value; every other typed AD error
// (module_missing, permission_denied, server_unreachable,
// authentication_failed, ...) propagates through the same diagnostic
// mapping the twin resource uses. Reading changes nothing in AD.
//
// The Terraform id is synthesized from the lookup result as the
// group's objectGUID (unbraced lowercase, the winclient state ID
// normalised defensively here) — stable across rename/move and
// equal to the twin resource id for the same group. `members` are
// the observed DNs exactly as stored in the member attribute (Import
// returns them verbatim, with no configured forms to preserve); an
// existing group with no direct members yields a known empty set,
// never null. The required `group` attribute echoes the configured
// lookup key verbatim (framework plan consistency for a
// required-only attribute), and the configured timeouts are
// preserved (AD cannot return them).
func (d *windowsADGroupMembershipDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsADGroupMembershipDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, adGroupMembershipDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	identity := strings.TrimSpace(config.Group.ValueString())
	if identity == "" {
		resp.Diagnostics.AddError(
			"No lookup key configured",
			"The group lookup key must be set (a distinguished name, objectGUID, SID or sAMAccountName) to read a windows_ad_group_membership data source.",
		)
		return
	}

	tflog.Debug(ctx, "windows_ad_group_membership data source Read start", map[string]interface{}{
		"group": identity,
	})

	st, err := d.client.Import(ctx, identity)
	if err != nil && !winclient.IsADGroupMembershipError(err, winclient.ADGroupMembershipErrorNotFound) {
		addADGroupMembershipDiag(&resp.Diagnostics, operationFailedTitle("Read", "windows_ad_group_membership"), err)
		return
	}
	if err != nil || st == nil {
		// Typed not_found from Import (or a nil state) means "no
		// such group" here — an error diagnostic naming the lookup
		// key, never a silent removal or an empty success.
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_ad_group_membership group %q", identity),
			fmt.Sprintf("No Active Directory group found with group %q.", identity),
		)
		return
	}

	members := st.Members
	if members == nil {
		members = []string{}
	}
	membersSet, sdiags := types.SetValueFrom(ctx, types.StringType, members)
	resp.Diagnostics.Append(sdiags...)
	if sdiags.HasError() {
		membersSet, _ = types.SetValue(types.StringType, []attr.Value{})
	}

	state := windowsADGroupMembershipDataSourceModel{
		ID:       types.StringValue(adGroupMembershipNormalizeGUID(st.ID)),
		Group:    config.Group,
		Members:  membersSet,
		Timeouts: config.Timeouts,
	}

	tflog.Debug(ctx, "windows_ad_group_membership data source Read end", map[string]interface{}{
		"id":           state.ID.ValueString(),
		"member_count": len(members),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

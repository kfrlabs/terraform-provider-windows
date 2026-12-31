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
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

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
			"observed direct members in canonical DN form. A missing group is an error.",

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
				Description: "Direct members of the group as observed in AD, in canonical DN form exactly as stored in the group member attribute (unordered set). Always DNs here: unlike the resource, which preserves each configured identity form, the data source has no configured forms to preserve, so textual equality with resource members configured as GUID/SID/sAMAccountName will differ for the same objects - compare by containment after resolving forms, or configure the resource with DNs. Empty list for a group with no direct members (valid, not an error). A user's primary-group membership never appears here.",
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

// Read fetches the current direct members of the group identified by the
// `group` lookup key from the remote Windows host.
//
// STUB (schema-architect skeleton): the implementation lands in the next
// generation step. It will perform a single Get-ADGroup @__AdCommon
// -Identity <group> -Properties member,ObjectGUID lookup via the twin
// client, set id to the group objectGUID (unbraced lowercase) and members
// to the observed DNs (empty for a group with no direct members), and
// surface a missing group as an error diagnostic naming the lookup key.
func (d *windowsADGroupMembershipDataSource) Read(_ context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_ad_group_membership data source Read is not implemented yet.")
}

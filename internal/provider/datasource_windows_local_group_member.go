// Package provider: windows_local_group_member data source implementation.
//
// Reads the observed state of a specific (group, member) pair by name.
// Both group_name and member_name are Required lookup keys. The resolved
// SIDs and principal source are returned as Computed attributes.
package provider

import (
	"context"
	"fmt"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsLocalGroupMemberDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsLocalGroupMemberDataSource)(nil)
)

// NewWindowsLocalGroupMemberDataSource is the constructor registered in provider.go.
func NewWindowsLocalGroupMemberDataSource() datasource.DataSource {
	return &windowsLocalGroupMemberDataSource{}
}

// windowsLocalGroupMemberDataSource is the TPF data source type for
// windows_local_group_member.
type windowsLocalGroupMemberDataSource struct {
	client *winclient.Client
	member winclient.ClientLocalGroupMember
}

// localGroupMemberDSDefaultTimeout bounds the data source Read when the
// configuration omits the `timeouts` block, matching the sibling resource
// default so a stalled session surfaces a timeout diagnostic instead of
// blocking plan forever (issue #197).
const localGroupMemberDSDefaultTimeout = 10 * time.Minute

// windowsLocalGroupMemberDataSourceModel is the Terraform state model for the
// windows_local_group_member data source.
type windowsLocalGroupMemberDataSourceModel struct {
	ID        types.String `tfsdk:"id"`
	GroupName types.String `tfsdk:"group_name"`
	// Group is the Computed alias of GroupName under the twin resource's
	// name (#760); always the exact same value.
	Group      types.String `tfsdk:"group"`
	MemberName types.String `tfsdk:"member_name"`
	// Member is the Computed alias of MemberName under the twin
	// resource's name (#760); always the exact same value (the lookup
	// key echoed as written, like member_name here).
	Member                types.String     `tfsdk:"member"`
	GroupSID              types.String     `tfsdk:"group_sid"`
	MemberSID             types.String     `tfsdk:"member_sid"`
	MemberPrincipalSource types.String     `tfsdk:"member_principal_source"`
	Timeouts              dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_local_group_member").
func (d *windowsLocalGroupMemberDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_local_group_member"
}

// Schema returns the TPF schema for the windows_local_group_member data source.
func (d *windowsLocalGroupMemberDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the membership state of a specific (group, member) pair by name " +
			"without managing the membership lifecycle.\n\n" +
			"Both `group_name` and `member_name` are required. The resolved SIDs and " +
			"principal source are returned as computed attributes.\n\n" +
			"Returns an error when the group or member is not found.\n\n" +
			"~> **Domain controllers:** Not supported on domain controllers: reads fail with " +
			"`unsupported_on_domain_controller` when `DomainRole >= 4`.\n\n" +
			"~> **Malformed SIDs:** Reads fail with `invalid_input` when the group SID resolved " +
			"from `group_name` is malformed and fails SID syntax validation, before any member " +
			"enumeration. Supply a valid group name or SID as `group_name` and retry.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Composite data source ID: \"<group_sid>/<member_sid>\".",
			},
			"group_name": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				Description: "Name or SID of the target local group (e.g. \"Administrators\" or \"S-1-5-32-544\").",
			},
			"member_name": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
				Description: "Name of the member to look up within the group. Matched " +
					"case-insensitively against the name Windows reports, either bare " +
					"(\"alice\") or host-qualified (\"HOST\\\\alice\"). Echoed back as " +
					"written; see member_sid for the resolved identity.",
			},
			"group": schema.StringAttribute{
				Computed: true,
				Description: "Computed alias of `group_name` under the name used by the twin " +
					"`windows_local_group_member` resource (#760). Always carries exactly " +
					"the same value as `group_name`.",
			},
			"member": schema.StringAttribute{
				Computed: true,
				Description: "Computed alias of `member_name` under the name used by the twin " +
					"`windows_local_group_member` resource (#760). Always carries exactly " +
					"the same value as `member_name` here: the lookup key echoed as " +
					"written, not the canonical Windows-reported name (on the resource, " +
					"`member` is likewise the as-supplied identity and `member_name` " +
					"the canonical reported form).",
			},
			"group_sid": schema.StringAttribute{
				Computed:    true,
				Description: "Security Identifier of the group, resolved from group_name.",
			},
			"member_sid": schema.StringAttribute{
				Computed:    true,
				Description: "Security Identifier of the member account.",
			},
			"member_principal_source": schema.StringAttribute{
				Computed:    true,
				Description: "Account origin: Local, ActiveDirectory, AzureAD, MicrosoftAccount, or Unknown (orphaned SID).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to localGroupMemberDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data.
func (d *windowsLocalGroupMemberDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = c
	d.member = winclient.NewLocalGroupMemberClient(c)
}

// Read fetches the group membership state from the remote Windows host.
//
// Resolution flow:
//  1. ResolveGroup(ctx, c, groupName) → GroupState with SID.
//  2. member.List(ctx, groupSID) → all current members.
//  3. Match by MemberName (case-insensitive, one-way bare fallback, #547).
//     Zero matches → not-found AddError; several → ambiguous AddError.
func (d *windowsLocalGroupMemberDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsLocalGroupMemberDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, localGroupMemberDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	groupName := config.GroupName.ValueString()
	memberName := config.MemberName.ValueString()

	tflog.Debug(ctx, "windows_local_group_member data source Read start", map[string]interface{}{
		"group_name":  groupName,
		"member_name": memberName,
	})

	// Step 1: resolve group to SID.
	gs, err := winclient.ResolveGroup(ctx, d.client, groupName)
	if err != nil {
		if winclient.IsLocalGroupError(err, winclient.LocalGroupErrorNotFound) {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_local_group_member — group %q not found", groupName),
				fmt.Sprintf("No local group with name/SID %q was found on the target host.", groupName),
			)
			return
		}
		addLocalGroupDiag(&resp.Diagnostics, operationFailedTitleWithReason("Read", "windows_local_group_member", "resolve group failed"), err)
		return
	}

	// Step 2: list all members of the group.
	members, err := d.member.List(ctx, gs.SID)
	if err != nil {
		if winclient.IsLocalGroupMemberError(err, winclient.LocalGroupMemberErrorGroupNotFound) {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_local_group_member — group %q not found", groupName),
				fmt.Sprintf("Group %q (SID %s) was not found when listing members.", groupName, gs.SID),
			)
			return
		}
		addLocalGroupMemberDiag(&resp.Diagnostics, operationFailedTitleWithReason("Read", "windows_local_group_member", "list members failed"), err)

		return
	}

	// Step 3: find the member by name (case-insensitive). Collect every
	// match: a bare name that matches members under more than one qualifier
	// is ambiguous and must error rather than silently read the first (#547).
	var found *winclient.LocalGroupMemberState
	if matches := localGroupMemberNameMatches(members, memberName); len(matches) > 1 {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source ambiguous: windows_local_group_member — member %q matches multiple members in group %q", memberName, groupName),
			fmt.Sprintf("Member name %q matches %d members in group %q (SID %s): %s. "+
				"Qualify member_name with its domain or machine exactly as listed (e.g. \"CORP\\alice\") to select one.",
				memberName, len(matches), groupName, gs.SID,
				localGroupMemberCandidateList(matches)),
		)
		return
	} else if len(matches) == 1 {
		found = matches[0]
	}

	if found == nil {
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_local_group_member — member %q not found in group %q", memberName, groupName),
			fmt.Sprintf("No member named %q was found in group %q (SID %s). "+
				"Use Get-LocalGroupMember -Name %q on the target to verify.", memberName, groupName, gs.SID, groupName),
		)
		return
	}

	compositeID := found.GroupSID + "/" + found.MemberSID
	state := windowsLocalGroupMemberDataSourceModel{
		ID:        types.StringValue(compositeID),
		GroupName: types.StringValue(groupName),
		// #760: exact copies under the resource's names.
		Group:  types.StringValue(groupName),
		Member: config.MemberName,
		// member_name is a Required lookup key, so it echoes back what the
		// configuration asked for. Windows returns the host-qualified form
		// ("HOST\name"), and since memberNameMatches accepts either, writing
		// the qualified form here would silently replace a Required argument
		// with a different string. The resolved identity is member_sid; the
		// resource's own member_name is Computed and does hold the canonical
		// form.
		MemberName:            config.MemberName,
		GroupSID:              types.StringValue(found.GroupSID),
		MemberSID:             types.StringValue(found.MemberSID),
		MemberPrincipalSource: types.StringValue(found.PrincipalSource),
		Timeouts:              config.Timeouts,
	}

	tflog.Debug(ctx, "windows_local_group_member data source Read end", map[string]interface{}{
		"group_sid":  state.GroupSID.ValueString(),
		"member_sid": state.MemberSID.ValueString(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Helper addLocalGroupMemberDiag is reused from resource_windows_local_group_member.go
// (same package).

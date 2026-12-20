// Package provider: windows_capability data source implementation.
//
// Reads the observed state of a single Windows Capability (Feature on
// Demand) on a remote host via SSH and PowerShell, without managing its
// lifecycle. Backed by Get-WindowsCapability (DISM module), reusing the
// twin windows_capability resource client (winclient.CapabilityClient).
//
// Spec alignment: windows_capability twin data source spec v1 (issue #500).
// Singular lookup by exact name only; the plural windows_capabilities list
// data source proposed in #500 is out of scope for this generation.
package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsCapabilityDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsCapabilityDataSource)(nil)
)

// NewWindowsCapabilityDataSource is the constructor registered in provider.go.
func NewWindowsCapabilityDataSource() datasource.DataSource {
	return &windowsCapabilityDataSource{}
}

// windowsCapabilityDataSource is the TPF data source type for windows_capability.
type windowsCapabilityDataSource struct {
	client winclient.CapabilityClient
}

// capabilityDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the shared 30m default of the twin
// resource (capabilityDefaultTimeout) so a stalled session surfaces a timeout
// diagnostic instead of blocking plan forever.
const capabilityDSDefaultTimeout = 30 * time.Minute

// windowsCapabilityDataSourceModel is the Terraform state/config model for the
// windows_capability data source.
type windowsCapabilityDataSourceModel struct {
	ID             types.String     `tfsdk:"id"`
	Name           types.String     `tfsdk:"name"`
	DisplayName    types.String     `tfsdk:"display_name"`
	Installed      types.Bool       `tfsdk:"installed"`
	InstallState   types.String     `tfsdk:"install_state"`
	RestartPending types.Bool       `tfsdk:"restart_pending"`
	Timeouts       dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_capability").
func (d *windowsCapabilityDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_capability"
}

// Schema returns the TPF schema for the windows_capability data source.
func (d *windowsCapabilityDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the observed state of a single Windows Capability (Feature on Demand) " +
			"on a remote host via SSH and PowerShell, without managing its lifecycle. " +
			"Backed by `Get-WindowsCapability` (DISM module), reusing the twin " +
			"`windows_capability` resource client. Succeeds for every catalog-known " +
			"capability whatever its state (including NotPresent/Staged/pending, with " +
			"`installed=false` unless Installed); errors only when the host enumerates " +
			"no object for the name.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Data source identifier; equal to the host-returned canonical capability name.",
			},
			"name": datasourceschema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					// capabilityNameRegex is shared with the twin resource
					// (resource_windows_capability.go).
					stringvalidator.RegexMatches(capabilityNameRegex,
						"name must be an exact capability name matching ^[A-Za-z0-9][A-Za-z0-9._~-]{0,511}$ (no wildcards or whitespace)."),
				},
				Description: "Exact capability name to look up, as enumerated by Get-WindowsCapability, usually Name~~~~Version (e.g. OpenSSH.Server~~~~0.0.1.0). Wildcards and empty names are rejected. On Read, name is set from the host-returned Name (canonical casing wins).",
			},
			"display_name": datasourceschema.StringAttribute{
				Computed:    true,
				Description: "Human-readable DisplayName reported by Get-WindowsCapability for the capability.",
			},
			"installed": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True exactly when install_state is Installed.",
			},
			"install_state": datasourceschema.StringAttribute{
				// Pure-Computed: no schema validator (mirror
				// windows_feature); an unexpected host spelling must
				// surface as a Read-time error diagnostic.
				Computed:    true,
				Description: "Observed State from Get-WindowsCapability - one of Installed, NotPresent, Staged, InstallPending or UninstallPending.",
			},
			"restart_pending": datasourceschema.BoolAttribute{
				Computed:    true,
				Description: "True when the OS exposes a pending-reboot flag (Component Based Servicing RebootPending, WindowsUpdate RebootRequired, or PendingFileRenameOperations probe, as in windows_feature).",
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever. Absent
			// configuration falls back to capabilityDSDefaultTimeout.
			// Added per provider convention (shared 30m default of the
			// twin resource); not a spec attribute.
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the CapabilityClient (the twin resource's client, as-is).
func (d *windowsCapabilityDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewCapabilityClient(c)
}

// Read fetches the capability state from the remote Windows host via the
// twin resource's CapabilityClient.Read.
//
// The twin client succeeds for every catalog-known capability whatever its
// State (including NotPresent/Staged/pending, with installed=false unless
// Installed), so callers can gate conditionally on install_state. Only a
// name absent from the host catalog is an error: the client maps that to
// (nil, nil) (or a typed not_found error), which this handler surfaces as a
// hard "Data source not found" diagnostic (mirror windows_feature). A data
// source never clears state for a missing entity. An empty host Name is
// the same catalog-absent signal (see the st == nil branch below): the
// configured-name fallback that used to mask it was removed, because an
// empty host Name must never be echoed back as a fabricated id/name.
func (d *windowsCapabilityDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsCapabilityDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, capabilityDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	if d.client == nil {
		resp.Diagnostics.AddError("windows_capability client is not configured", "The windows_capability client has not been configured; check the provider configuration.")
		return
	}

	name := config.Name.ValueString()
	tflog.Debug(ctx, "windows_capability data source Read", map[string]interface{}{
		"name": name,
	})

	st, err := d.client.Read(ctx, name)
	if err != nil {
		if winclient.IsCapabilityError(err, winclient.CapabilityErrorNotFound) {
			resp.Diagnostics.AddError(
				fmt.Sprintf("Data source not found: windows_capability %q", name),
				fmt.Sprintf("No Windows capability named %q was found on the target host. "+
					"Verify the name with Get-WindowsCapability -Online on the target.", name),
			)
			return
		}
		addCapabilityDiag(&resp.Diagnostics, "Read windows_capability failed", err)
		return
	}
	if st == nil || strings.TrimSpace(st.Name) == "" {
		// Catalog-absent: (nil, nil) from the client, or — defense in
		// depth for any client implementation — a non-nil state whose
		// host Name is empty/whitespace. On Server 2025 Get returns
		// Name=$null/State=NotPresent for a name in no catalog, while a
		// catalog-known NotPresent capability returns its real Name and
		// must succeed below with installed=false. The previous
		// configured-name fallback here fabricated id=<bogus> for the
		// catalog-absent case, so it was removed: empty host Name =
		// catalog-absent, hard-error exactly like the nil branch.
		resp.Diagnostics.AddError(
			fmt.Sprintf("Data source not found: windows_capability %q", name),
			fmt.Sprintf("No Windows capability named %q was found on the target host. "+
				"Verify the name with Get-WindowsCapability -Online on the target.", name),
		)
		return
	}

	// install_state is pure-Computed with no schema validator (mirror
	// windows_feature and the twin resource): an unexpected host spelling
	// must surface as a Read-time error diagnostic, never be persisted.
	switch st.InstallState {
	case winclient.CapabilityInstallStateInstalled,
		winclient.CapabilityInstallStateNotPresent,
		winclient.CapabilityInstallStateStaged,
		winclient.CapabilityInstallStateInstallPending,
		winclient.CapabilityInstallStateUninstallPending:
	default:
		resp.Diagnostics.AddError(
			"Unexpected Windows capability install state",
			fmt.Sprintf("The host reported install state %q for capability %q; expected one of Installed, NotPresent, Staged, InstallPending, UninstallPending.", string(st.InstallState), st.Name),
		)
		return
	}

	// The host-returned canonical Name wins for both id and name (id ==
	// name per spec), verbatim — no configured-name fallback (an empty
	// host Name already hard-errored above as catalog-absent).
	// installed is true exactly when install_state is Installed,
	// derived here as in the twin resource projection.
	canonical := st.Name
	installed := st.Installed
	if st.InstallState != "" {
		installed = st.InstallState == winclient.CapabilityInstallStateInstalled
	}

	state := windowsCapabilityDataSourceModel{
		ID:             types.StringValue(canonical),
		Name:           types.StringValue(canonical),
		DisplayName:    types.StringValue(st.DisplayName),
		Installed:      types.BoolValue(installed),
		InstallState:   types.StringValue(string(st.InstallState)),
		RestartPending: types.BoolValue(st.RestartPending),
		Timeouts:       config.Timeouts,
	}

	tflog.Debug(ctx, "windows_capability data source Read end", map[string]interface{}{
		"id":            state.ID.ValueString(),
		"install_state": state.InstallState.ValueString(),
		"installed":     state.Installed.ValueBool(),
	})

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

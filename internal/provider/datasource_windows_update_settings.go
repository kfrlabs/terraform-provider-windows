// Package provider: windows_update_settings data source implementation.
//
// Singleton data source — no lookup keys. Reads the current client-side
// Windows Update configuration (WSUS intranet service, target groups, scan
// sources, Automatic Updates, restart/active-hours, quality-update
// deferral and compliance deadlines, end-user access locks) plus
// pending-reboot and COM pending-update status of a Windows Server,
// without managing it. The Terraform id synthesizes to the fixed marker
// "windows_update_settings" (same as the resource import id).
//
// Spec alignment: windows_update_settings data source spec (issue #489).
package provider

import (
	"context"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	datasourceschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsUpdateSettingsDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsUpdateSettingsDataSource)(nil)
)

// NewWindowsUpdateSettingsDataSource is the constructor registered in provider.go.
func NewWindowsUpdateSettingsDataSource() datasource.DataSource {
	return &windowsUpdateSettingsDataSource{}
}

// windowsUpdateSettingsDataSource is the TPF data source type for
// windows_update_settings. It reuses the twin resource's
// winclient.UpdateSettingsClient as-is (ADR-0009): GetConfig for the
// registry configuration and GetPendingUpdates for the COM
// pending-update enumeration. No new winclient file or interface.
type windowsUpdateSettingsDataSource struct {
	client winclient.UpdateSettingsClient
}

// windowsUpdateSettingsDataSourceModel is the Terraform state/config model
// for the windows_update_settings data source. This is a singleton: there
// are no lookup keys, and every attribute below is Computed. Absent
// registry values (Not Configured) surface as null; an explicit DWORD 0
// surfaces as false/0.
type windowsUpdateSettingsDataSourceModel struct {
	ID                                           types.String     `tfsdk:"id"`
	UseWSUSServer                                types.Bool       `tfsdk:"use_wsus_server"`
	WSUSServerURL                                types.String     `tfsdk:"wsus_server_url"`
	WSUSStatusServerURL                          types.String     `tfsdk:"wsus_status_server_url"`
	AlternateDownloadServerURL                   types.String     `tfsdk:"alternate_download_server_url"`
	TargetGroupEnabled                           types.Bool       `tfsdk:"target_group_enabled"`
	TargetGroup                                  types.String     `tfsdk:"target_group"`
	AllowSignedUpdatesFromIntranet               types.Bool       `tfsdk:"allow_signed_updates_from_intranet"`
	DoNotConnectToWindowsUpdateInternetLocations types.Bool       `tfsdk:"do_not_connect_to_windows_update_internet_locations"`
	UseUpdateClassPolicySource                   types.Bool       `tfsdk:"use_update_class_policy_source"`
	ScanSourceForFeatureUpdates                  types.String     `tfsdk:"scan_source_for_feature_updates"`
	ScanSourceForQualityUpdates                  types.String     `tfsdk:"scan_source_for_quality_updates"`
	ScanSourceForDriverUpdates                   types.String     `tfsdk:"scan_source_for_driver_updates"`
	ScanSourceForOtherUpdates                    types.String     `tfsdk:"scan_source_for_other_updates"`
	NoAutoUpdate                                 types.Bool       `tfsdk:"no_auto_update"`
	AUOptions                                    types.Int64      `tfsdk:"au_options"`
	ScheduledInstallDay                          types.Int64      `tfsdk:"scheduled_install_day"`
	ScheduledInstallTime                         types.Int64      `tfsdk:"scheduled_install_time"`
	ScheduledInstallEveryWeek                    types.Bool       `tfsdk:"scheduled_install_every_week"`
	DetectionFrequencyEnabled                    types.Bool       `tfsdk:"detection_frequency_enabled"`
	DetectionFrequencyHours                      types.Int64      `tfsdk:"detection_frequency_hours"`
	RescheduleWaitTimeEnabled                    types.Bool       `tfsdk:"reschedule_wait_time_enabled"`
	RescheduleWaitTimeMinutes                    types.Int64      `tfsdk:"reschedule_wait_time_minutes"`
	AutoInstallMinorUpdates                      types.Bool       `tfsdk:"auto_install_minor_updates"`
	NoAutoRebootWithLoggedOnUsers                types.Bool       `tfsdk:"no_auto_reboot_with_logged_on_users"`
	AlwaysAutoRebootAtScheduledTime              types.Bool       `tfsdk:"always_auto_reboot_at_scheduled_time"`
	AlwaysAutoRebootAtScheduledTimeMinutes       types.Int64      `tfsdk:"always_auto_reboot_at_scheduled_time_minutes"`
	RebootRelaunchTimeoutEnabled                 types.Bool       `tfsdk:"reboot_relaunch_timeout_enabled"`
	RebootRelaunchTimeoutMinutes                 types.Int64      `tfsdk:"reboot_relaunch_timeout_minutes"`
	RebootWarningTimeoutEnabled                  types.Bool       `tfsdk:"reboot_warning_timeout_enabled"`
	RebootWarningTimeoutMinutes                  types.Int64      `tfsdk:"reboot_warning_timeout_minutes"`
	SetActiveHours                               types.Bool       `tfsdk:"set_active_hours"`
	ActiveHoursStart                             types.Int64      `tfsdk:"active_hours_start"`
	ActiveHoursEnd                               types.Int64      `tfsdk:"active_hours_end"`
	SetActiveHoursMaxRange                       types.Bool       `tfsdk:"set_active_hours_max_range"`
	ActiveHoursMaxRange                          types.Int64      `tfsdk:"active_hours_max_range"`
	DeferQualityUpdatesEnabled                   types.Bool       `tfsdk:"defer_quality_updates_enabled"`
	DeferQualityUpdatesPeriodInDays              types.Int64      `tfsdk:"defer_quality_updates_period_in_days"`
	PauseQualityUpdatesStartTime                 types.String     `tfsdk:"pause_quality_updates_start_time"`
	ExcludeDriversFromQualityUpdates             types.Bool       `tfsdk:"exclude_drivers_from_quality_updates"`
	AllowOptionalContent                         types.Int64      `tfsdk:"allow_optional_content"`
	AllowMUUpdateService                         types.Bool       `tfsdk:"allow_mu_update_service"`
	DisableDualScan                              types.Bool       `tfsdk:"disable_dual_scan"`
	SetComplianceDeadlineForQualityUpdates       types.Bool       `tfsdk:"set_compliance_deadline_for_quality_updates"`
	DeadlineForQualityUpdatesDays                types.Int64      `tfsdk:"deadline_for_quality_updates_days"`
	DeadlineGracePeriodDays                      types.Int64      `tfsdk:"deadline_grace_period_days"`
	DeadlineNoAutoRebootForQualityUpdates        types.Bool       `tfsdk:"deadline_no_auto_reboot_for_quality_updates"`
	DisableWindowsUpdateAccess                   types.Bool       `tfsdk:"disable_windows_update_access"`
	RebootRequired                               types.Bool       `tfsdk:"reboot_required"`
	PendingUpdateCount                           types.Int64      `tfsdk:"pending_update_count"`
	PendingUpdateTitles                          types.List       `tfsdk:"pending_update_titles"`
	LastScanTime                                 types.String     `tfsdk:"last_scan_time"`
	LastInstallTime                              types.String     `tfsdk:"last_install_time"`
	Timeouts                                     dstimeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the data source type name ("windows_update_settings").
func (d *windowsUpdateSettingsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_update_settings"
}

// Schema returns the TPF schema for the windows_update_settings data
// source. Singleton: no lookup keys, so every spec attribute is Computed.
func (d *windowsUpdateSettingsDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = datasourceschema.Schema{
		MarkdownDescription: "Reads the current client-side Windows Update configuration (WSUS intranet service, " +
			"target groups, scan sources, Automatic Updates, restart/active-hours, quality-update deferral and " +
			"compliance deadlines, end-user access locks) plus pending-reboot and COM pending-update status of a " +
			"Windows Server, without managing it. This is a **singleton** data source — no lookup keys are required.\n\n" +
			"The COM pending-update search (`Microsoft.Update.Session`) can take minutes against a reachable " +
			"WSUS/Microsoft Update endpoint and is bounded by `timeouts.read`; every plan/apply touching this " +
			"data source may pay that cost. The Terraform data source ID is the fixed marker " +
			"`\"windows_update_settings\"`.",

		Attributes: map[string]datasourceschema.Attribute{
			"id": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Data source ID. Fixed singleton marker `\"windows_update_settings\"`.",
			},

			// --- Intranet update service (ROOT key) ---
			"use_wsus_server": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT AU\\UseWUServer (DWORD); null when Not Configured, false when explicitly 0.",
			},
			"wsus_server_url": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT WUServer (REG_SZ), intranet update service URL; null when absent.",
			},
			"wsus_status_server_url": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT WUStatusServer (REG_SZ), intranet status-reporting URL; null when absent.",
			},
			"alternate_download_server_url": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT UpdateServiceUrlAlternate (REG_SZ), download-only alternate server; null when absent.",
			},
			"target_group_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT TargetGroupEnabled (DWORD).",
			},
			"target_group": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT TargetGroup (REG_SZ), WSUS target group name(s) separated by \";\".",
			},
			"allow_signed_updates_from_intranet": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT AcceptTrustedPublisherCerts (DWORD, exact registry value name).",
			},
			"do_not_connect_to_windows_update_internet_locations": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT DoNotConnectToWindowsUpdateInternetLocations (DWORD).",
			},

			// --- Scan source per update class (AU key) ---
			"use_update_class_policy_source": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\UseUpdateClassPolicySource (DWORD), master switch for per-class scan sources.",
			},
			"scan_source_for_feature_updates": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\SetPolicyDrivenUpdateSourceForFeatureUpdates decoded as wsus (DWORD 1/nonzero) or windows_update (DWORD 0); null when absent.",
			},
			"scan_source_for_quality_updates": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\SetPolicyDrivenUpdateSourceForQualityUpdates decoded as wsus or windows_update; null when absent.",
			},
			"scan_source_for_driver_updates": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\SetPolicyDrivenUpdateSourceForDriverUpdates decoded as wsus or windows_update; null when absent.",
			},
			"scan_source_for_other_updates": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\SetPolicyDrivenUpdateSourceForOtherUpdates decoded as wsus or windows_update; null when absent.",
			},

			// --- Automatic Updates (AU key) ---
			"no_auto_update": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\NoAutoUpdate (DWORD).",
			},
			"au_options": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\AUOptions (DWORD) read verbatim (2|3|4|7 in managed configurations); null when absent.",
			},
			"scheduled_install_day": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\ScheduledInstallDay (DWORD), 0=every day, 1=Sunday .. 7=Saturday.",
			},
			"scheduled_install_time": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\ScheduledInstallTime (DWORD), integer hour 0-23.",
			},
			"scheduled_install_every_week": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\ScheduledInstallEveryWeek (DWORD).",
			},
			"detection_frequency_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\DetectionFrequencyEnabled (DWORD).",
			},
			"detection_frequency_hours": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\DetectionFrequency (DWORD), 1-22 in managed configurations.",
			},
			"reschedule_wait_time_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\RescheduleWaitTimeEnabled (DWORD).",
			},
			"reschedule_wait_time_minutes": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\RescheduleWaitTime (DWORD), 1-60 in managed configurations.",
			},
			"auto_install_minor_updates": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\AutoInstallMinorUpdates (DWORD).",
			},

			// --- Restart behavior (AU key) ---
			"no_auto_reboot_with_logged_on_users": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\NoAutoRebootWithLoggedOnUsers (DWORD).",
			},
			"always_auto_reboot_at_scheduled_time": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\AlwaysAutoRebootAtScheduledTime (DWORD, legacy).",
			},
			"always_auto_reboot_at_scheduled_time_minutes": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\AlwaysAutoRebootAtScheduledTimeMinutes (DWORD), 15-180 in managed configurations.",
			},
			"reboot_relaunch_timeout_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\RebootRelaunchTimeoutEnabled (DWORD).",
			},
			"reboot_relaunch_timeout_minutes": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\RebootRelaunchTimeout (DWORD), 1-1440 in managed configurations.",
			},
			"reboot_warning_timeout_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "AU\\RebootWarningTimeoutEnabled (DWORD, legacy).",
			},
			"reboot_warning_timeout_minutes": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "AU\\RebootWarningTimeout (DWORD, legacy), 1-30 in managed configurations.",
			},

			// --- Active hours (ROOT key) ---
			"set_active_hours": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT SetActiveHours (DWORD).",
			},
			"active_hours_start": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT ActiveHoursStart (DWORD), integer hour 0-23.",
			},
			"active_hours_end": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT ActiveHoursEnd (DWORD), integer hour 0-23.",
			},
			"set_active_hours_max_range": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT SetActiveHoursMaxRange (DWORD).",
			},
			"active_hours_max_range": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT ActiveHoursMaxRange (DWORD), 8-18 in managed configurations.",
			},

			// --- Quality updates (ROOT key) ---
			"defer_quality_updates_enabled": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT DeferQualityUpdates (DWORD).",
			},
			"defer_quality_updates_period_in_days": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT DeferQualityUpdatesPeriodInDays (DWORD), 0-30 in managed configurations.",
			},
			"pause_quality_updates_start_time": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT PauseQualityUpdatesStartTime (REG_SZ \"yyyy-mm-dd\"); null when absent (updates not paused by this value).",
			},
			"exclude_drivers_from_quality_updates": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT ExcludeWUDriversInQualityUpdate (DWORD).",
			},
			"allow_optional_content": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT AllowOptionalContent (DWORD) read verbatim (1|2|3 in managed configurations; its SetAllowOptionalContent master is a write-side pair, not exposed); null when absent.",
			},
			"allow_mu_update_service": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT AllowMUUpdateService (DWORD).",
			},
			"disable_dual_scan": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT DisableDualScan (DWORD, legacy).",
			},

			// --- Compliance deadline for quality updates (ROOT key) ---
			"set_compliance_deadline_for_quality_updates": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT SetComplianceDeadlineForQU (DWORD, master switch).",
			},
			"deadline_for_quality_updates_days": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT ConfigureDeadlineForQualityUpdates (DWORD), 0-30 in managed configurations.",
			},
			"deadline_grace_period_days": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "ROOT ConfigureDeadlineGracePeriod (DWORD), 0-7 in managed configurations.",
			},
			"deadline_no_auto_reboot_for_quality_updates": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT ConfigureDeadlineNoAutoRebootForQualityUpdates (DWORD).",
			},

			// --- End-user access (ROOT key) ---
			"disable_windows_update_access": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "ROOT SetDisableUXWUAccess (DWORD).",
			},

			// --- Computed status (shared probe + data-source-only COM) ---
			"reboot_required": datasourceschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Pending reboot probe shared with windows_feature (CBS RebootPending, WindowsUpdate Auto Update RebootRequired, PendingFileRenameOperations). Advisory only.",
			},
			"pending_update_count": datasourceschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Number of applicable pending updates from COM Microsoft.Update.Session search (IsInstalled=0 and IsHidden=0); always equals len(pending_update_titles).",
			},
			"pending_update_titles": datasourceschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Titles of the pending updates found by the COM search, in searcher order (list of string).",
			},
			"last_scan_time": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last update scan time from update-agent history, RFC3339 UTC; null when unavailable (best effort).",
			},
			"last_install_time": datasourceschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Last update install time from update-agent history, RFC3339 UTC; null when unavailable (best effort).",
			},

			// Read timeout (terraform-plugin-framework-timeouts): bounds
			// the COM pending-update search so a stalled session surfaces
			// a timeout diagnostic instead of blocking plan forever.
			// Absent configuration falls back to the shared
			// updateSettingsDefaultTimeout (10m).
			"timeouts": dstimeouts.Attributes(ctx),
		},
	}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the UpdateSettingsClient (reused from the twin resource).
func (d *windowsUpdateSettingsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.client = winclient.NewUpdateSettingsClient(c)
}

// Read is a skeleton stub: the provider-coder step implements it via
// UpdateSettingsClient.GetConfig (registry configuration, always succeeds
// on a reachable host) followed by GetPendingUpdates (COM search, slow
// and fail-closed), synthesizing id = "windows_update_settings".
func (d *windowsUpdateSettingsDataSource) Read(_ context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	resp.Diagnostics.AddError(
		"not implemented",
		"windows_update_settings data source Read is not implemented yet.",
	)
}

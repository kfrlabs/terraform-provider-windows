// Package provider: windows_update_settings resource implementation.
//
// Manages the client-side Windows Update settings (WSUS intranet service,
// target groups, scan sources, Automatic Updates, restart/active-hours,
// quality-update deferral and compliance deadlines, end-user access locks)
// of a Windows Server via the WindowsUpdate.admx policy registry keys, as a
// tri-state singleton: every configurable attribute is Optional and nullable
// (null = Not Configured, the registry value is deleted on apply; explicit
// false/0 = Disabled, DWORD 0 is written). No attribute is ForceNew.
//
// Spec alignment: windows_update_settings spec (issue #489).
package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsUpdateSettingsResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsUpdateSettingsResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsUpdateSettingsResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsUpdateSettingsResource)(nil)
)

// NewWindowsUpdateSettingsResource is the constructor registered in provider.go.
func NewWindowsUpdateSettingsResource() resource.Resource {
	return &windowsUpdateSettingsResource{}
}

// windowsUpdateSettingsResource is the TPF resource type for windows_update_settings.
type windowsUpdateSettingsResource struct {
	client winclient.UpdateSettingsClient
}

// updateSettingsDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block (10m per the issue #489 spec).
const updateSettingsDefaultTimeout = 10 * time.Minute

// updateSettingsID is the fixed singleton import marker / resource ID.
const updateSettingsID = "windows_update_settings"

// ---------------------------------------------------------------------------
// windowsUpdateSettingsModel — Terraform state/plan model
// ---------------------------------------------------------------------------

// windowsUpdateSettingsModel is the Terraform state/plan model for the
// windows_update_settings resource (and its twin data source). Every
// configurable attribute is Optional and nullable (tri-state: null = Not
// Configured); reboot_required is the only Computed attribute besides id.
type windowsUpdateSettingsModel struct {
	ID                                           types.String   `tfsdk:"id"`
	UseWSUSServer                                types.Bool     `tfsdk:"use_wsus_server"`
	WSUSServerURL                                types.String   `tfsdk:"wsus_server_url"`
	WSUSStatusServerURL                          types.String   `tfsdk:"wsus_status_server_url"`
	AlternateDownloadServerURL                   types.String   `tfsdk:"alternate_download_server_url"`
	TargetGroupEnabled                           types.Bool     `tfsdk:"target_group_enabled"`
	TargetGroup                                  types.String   `tfsdk:"target_group"`
	AllowSignedUpdatesFromIntranet               types.Bool     `tfsdk:"allow_signed_updates_from_intranet"`
	DoNotConnectToWindowsUpdateInternetLocations types.Bool     `tfsdk:"do_not_connect_to_windows_update_internet_locations"`
	UseUpdateClassPolicySource                   types.Bool     `tfsdk:"use_update_class_policy_source"`
	ScanSourceForFeatureUpdates                  types.String   `tfsdk:"scan_source_for_feature_updates"`
	ScanSourceForQualityUpdates                  types.String   `tfsdk:"scan_source_for_quality_updates"`
	ScanSourceForDriverUpdates                   types.String   `tfsdk:"scan_source_for_driver_updates"`
	ScanSourceForOtherUpdates                    types.String   `tfsdk:"scan_source_for_other_updates"`
	NoAutoUpdate                                 types.Bool     `tfsdk:"no_auto_update"`
	AUOptions                                    types.Int64    `tfsdk:"au_options"`
	ScheduledInstallDay                          types.Int64    `tfsdk:"scheduled_install_day"`
	ScheduledInstallTime                         types.Int64    `tfsdk:"scheduled_install_time"`
	ScheduledInstallEveryWeek                    types.Bool     `tfsdk:"scheduled_install_every_week"`
	DetectionFrequencyEnabled                    types.Bool     `tfsdk:"detection_frequency_enabled"`
	DetectionFrequencyHours                      types.Int64    `tfsdk:"detection_frequency_hours"`
	RescheduleWaitTimeEnabled                    types.Bool     `tfsdk:"reschedule_wait_time_enabled"`
	RescheduleWaitTimeMinutes                    types.Int64    `tfsdk:"reschedule_wait_time_minutes"`
	AutoInstallMinorUpdates                      types.Bool     `tfsdk:"auto_install_minor_updates"`
	NoAutoRebootWithLoggedOnUsers                types.Bool     `tfsdk:"no_auto_reboot_with_logged_on_users"`
	AlwaysAutoRebootAtScheduledTime              types.Bool     `tfsdk:"always_auto_reboot_at_scheduled_time"`
	AlwaysAutoRebootAtScheduledTimeMinutes       types.Int64    `tfsdk:"always_auto_reboot_at_scheduled_time_minutes"`
	RebootRelaunchTimeoutEnabled                 types.Bool     `tfsdk:"reboot_relaunch_timeout_enabled"`
	RebootRelaunchTimeoutMinutes                 types.Int64    `tfsdk:"reboot_relaunch_timeout_minutes"`
	RebootWarningTimeoutEnabled                  types.Bool     `tfsdk:"reboot_warning_timeout_enabled"`
	RebootWarningTimeoutMinutes                  types.Int64    `tfsdk:"reboot_warning_timeout_minutes"`
	SetActiveHours                               types.Bool     `tfsdk:"set_active_hours"`
	ActiveHoursStart                             types.Int64    `tfsdk:"active_hours_start"`
	ActiveHoursEnd                               types.Int64    `tfsdk:"active_hours_end"`
	SetActiveHoursMaxRange                       types.Bool     `tfsdk:"set_active_hours_max_range"`
	ActiveHoursMaxRange                          types.Int64    `tfsdk:"active_hours_max_range"`
	DeferQualityUpdatesEnabled                   types.Bool     `tfsdk:"defer_quality_updates_enabled"`
	DeferQualityUpdatesPeriodInDays              types.Int64    `tfsdk:"defer_quality_updates_period_in_days"`
	PauseQualityUpdatesStartTime                 types.String   `tfsdk:"pause_quality_updates_start_time"`
	ExcludeDriversFromQualityUpdates             types.Bool     `tfsdk:"exclude_drivers_from_quality_updates"`
	AllowOptionalContent                         types.Int64    `tfsdk:"allow_optional_content"`
	AllowMUUpdateService                         types.Bool     `tfsdk:"allow_mu_update_service"`
	DisableDualScan                              types.Bool     `tfsdk:"disable_dual_scan"`
	SetComplianceDeadlineForQualityUpdates       types.Bool     `tfsdk:"set_compliance_deadline_for_quality_updates"`
	DeadlineForQualityUpdatesDays                types.Int64    `tfsdk:"deadline_for_quality_updates_days"`
	DeadlineGracePeriodDays                      types.Int64    `tfsdk:"deadline_grace_period_days"`
	DeadlineNoAutoRebootForQualityUpdates        types.Bool     `tfsdk:"deadline_no_auto_reboot_for_quality_updates"`
	DisableWindowsUpdateAccess                   types.Bool     `tfsdk:"disable_windows_update_access"`
	RebootRequired                               types.Bool     `tfsdk:"reboot_required"`
	Timeouts                                     timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

var (
	updateSettingsURLRegex     = regexp.MustCompile(`^https?://\S+$`)
	updateSettingsURLRegexDesc = "must be a valid http/https URL"
	updateSettingsDateRegex    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// updateSettingsTargetGroupValidator rejects target_group values whose
// ";"-separated segments are empty (including a leading or trailing ";").
type updateSettingsTargetGroupValidator struct{}

func (v updateSettingsTargetGroupValidator) Description(_ context.Context) string {
	return "target_group must consist of non-empty ';'-separated segments with no leading or trailing ';'"
}

func (v updateSettingsTargetGroupValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v updateSettingsTargetGroupValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	for _, seg := range strings.Split(val, ";") {
		if strings.TrimSpace(seg) == "" {
			resp.Diagnostics.AddAttributeError(
				req.Path,
				"Invalid Target Group",
				fmt.Sprintf("Invalid target_group %q: every ';'-separated segment must be non-empty (no leading, trailing or doubled ';').", val),
			)
			return
		}
	}
}

// updateSettingsPauseDateValidator requires pause_quality_updates_start_time
// to be a valid calendar date in "yyyy-mm-dd" form.
type updateSettingsPauseDateValidator struct{}

func (v updateSettingsPauseDateValidator) Description(_ context.Context) string {
	return "pause_quality_updates_start_time must be a valid calendar date in yyyy-mm-dd form"
}

func (v updateSettingsPauseDateValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v updateSettingsPauseDateValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if !updateSettingsDateRegex.MatchString(val) {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Pause Start Time",
			fmt.Sprintf("pause_quality_updates_start_time %q must be a date in yyyy-mm-dd form.", val),
		)
		return
	}
	if _, err := time.Parse("2006-01-02", val); err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Pause Start Time",
			fmt.Sprintf("pause_quality_updates_start_time %q is not a valid calendar date: %s.", val, err),
		)
	}
}

// ---------------------------------------------------------------------------
// Schema definition
// ---------------------------------------------------------------------------

// updateSettingsTimeoutsOpts declares which per-operation timeouts the
// resource exposes. The schema and updateSettingsNullTimeouts derive from it.
var updateSettingsTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// updateSettingsNullTimeouts returns a null timeouts value carrying the
// schema's attribute types (used on import, where there is no prior state).
func updateSettingsNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if updateSettingsTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if updateSettingsTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if updateSettingsTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if updateSettingsTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// windowsUpdateSettingsSchemaDefinition returns the schema.Schema for the
// windows_update_settings resource.
func windowsUpdateSettingsSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages the client-side Windows Update settings (WSUS intranet service, target groups, " +
			"scan sources, Automatic Updates, restart/active-hours, quality-update deferral and compliance deadlines, " +
			"end-user access locks) of a Windows Server via the `WindowsUpdate.admx` policy registry keys " +
			"(`HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate` and its `AU` subkey), as a tri-state singleton.\n\n" +
			"Every configurable attribute is tri-state: omitted/null means **Not Configured** (the registry value is " +
			"deleted on apply), while explicit `false`/`0` means **Disabled** (DWORD `0` is written). No attribute " +
			"forces replacement. The provider never reboots and never forces a scan; policy is picked up at the " +
			"agent's next detection cycle. A domain Group Policy object overwriting these `Policies` values at " +
			"refresh surfaces as plan drift, never hidden.\n\n" +
			"Import format: the fixed singleton marker `windows_update_settings`.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				MarkdownDescription: "Terraform resource ID. Fixed singleton marker `\"windows_update_settings\"`.",
			},

			// --- Intranet update service (ROOT key) ---
			"use_wsus_server": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`UseWUServer` (DWORD). True points the client at the intranet service below; `WUServer`/`WUStatusServer` are ignored by Windows unless this is 1.",
			},
			"wsus_server_url": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(updateSettingsURLRegex, updateSettingsURLRegexDesc)},
				MarkdownDescription: "`WUServer` (REG_SZ). Intranet update service URL for downloading updates; required (paired with `wsus_status_server_url`) when `use_wsus_server` is true.",
			},
			"wsus_status_server_url": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(updateSettingsURLRegex, updateSettingsURLRegexDesc)},
				MarkdownDescription: "`WUStatusServer` (REG_SZ). Intranet service URL for update-status reporting; required (paired with `wsus_server_url`) when `use_wsus_server` is true.",
			},
			"alternate_download_server_url": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.RegexMatches(updateSettingsURLRegex, updateSettingsURLRegexDesc)},
				MarkdownDescription: "`UpdateServiceUrlAlternate` (REG_SZ). Download-only alternate server URL; not a second scan server.",
			},
			"target_group_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`TargetGroupEnabled` (DWORD). Client-side targeting switch; requires `target_group` when true.",
			},
			"target_group": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{updateSettingsTargetGroupValidator{}},
				MarkdownDescription: "`TargetGroup` (REG_SZ). WSUS target group name(s); multiple groups separated by `\";\"`. Required when `target_group_enabled` is true.",
			},
			"allow_signed_updates_from_intranet": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AcceptTrustedPublisherCerts` (DWORD). Allow signed updates from the intranet service.",
			},
			"do_not_connect_to_windows_update_internet_locations": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`DoNotConnectToWindowsUpdateInternetLocations` (DWORD). Blocks reaching Windows Update internet locations (incl. driver search) when true.",
			},

			// --- Scan source per update class (AU key) ---
			"use_update_class_policy_source": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\UseUpdateClassPolicySource` (DWORD). Master switch for per-class scan sources; when true all four `scan_source_for_*` attributes are required.",
			},
			"scan_source_for_feature_updates": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("wsus", "windows_update")},
				MarkdownDescription: "`AU\\SetPolicyDrivenUpdateSourceForFeatureUpdates` (DWORD 1=wsus, 0=windows_update). Kept because the policy requires every class; Windows Server receives no feature updates.",
			},
			"scan_source_for_quality_updates": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("wsus", "windows_update")},
				MarkdownDescription: "`AU\\SetPolicyDrivenUpdateSourceForQualityUpdates` (DWORD 1=wsus, 0=windows_update).",
			},
			"scan_source_for_driver_updates": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("wsus", "windows_update")},
				MarkdownDescription: "`AU\\SetPolicyDrivenUpdateSourceForDriverUpdates` (DWORD 1=wsus, 0=windows_update).",
			},
			"scan_source_for_other_updates": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{stringvalidator.OneOf("wsus", "windows_update")},
				MarkdownDescription: "`AU\\SetPolicyDrivenUpdateSourceForOtherUpdates` (DWORD 1=wsus, 0=windows_update).",
			},

			// --- Automatic Updates (AU key) ---
			"no_auto_update": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\NoAutoUpdate` (DWORD). True disables Configure Automatic Updates entirely; `au_options`/scheduled settings then become inert (documented no-op, still stored — not a plan error).",
			},
			"au_options": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.OneOf(2, 3, 4, 7)},
				MarkdownDescription: "`AU\\AUOptions` (DWORD). 2=notify download+install, 3=auto-download+notify install, 4=auto-download+scheduled install, 7=notify install+notify restart (Server 2016+).",
			},
			"scheduled_install_day": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 7)},
				MarkdownDescription: "`AU\\ScheduledInstallDay` (DWORD). 0=every day, 1=Sunday .. 7=Saturday. Only meaningful (requires `au_options = 4`).",
			},
			"scheduled_install_time": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 23)},
				MarkdownDescription: "`AU\\ScheduledInstallTime` (DWORD). Integer hour of day — NOT a `\"HH:MM\"` string. Only meaningful (requires `au_options = 4`).",
			},
			"scheduled_install_every_week": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\ScheduledInstallEveryWeek` (DWORD). Only meaningful (requires `au_options = 4`).",
			},
			"detection_frequency_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\DetectionFrequencyEnabled` (DWORD). Requires `detection_frequency_hours` when true; hours only take effect with an intranet service configured.",
			},
			"detection_frequency_hours": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(1, 22)},
				MarkdownDescription: "`AU\\DetectionFrequency` (DWORD). Required when `detection_frequency_enabled` is true.",
			},
			"reschedule_wait_time_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\RescheduleWaitTimeEnabled` (DWORD). Requires `reschedule_wait_time_minutes` when true.",
			},
			"reschedule_wait_time_minutes": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(1, 60)},
				MarkdownDescription: "`AU\\RescheduleWaitTime` (DWORD). Required when `reschedule_wait_time_enabled` is true.",
			},
			"auto_install_minor_updates": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\AutoInstallMinorUpdates` (DWORD). Auto-install minor (non-urgent) updates included with scheduled installs.",
			},

			// --- Restart behavior (AU key) ---
			"no_auto_reboot_with_logged_on_users": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\NoAutoRebootWithLoggedOnUsers` (DWORD). When true no auto-reboot while users are logged on; makes `always_auto_reboot_at_scheduled_time` a documented no-op (pick one restart path).",
			},
			"always_auto_reboot_at_scheduled_time": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\AlwaysAutoRebootAtScheduledTime` (DWORD, legacy scheduled-install path). Requires `always_auto_reboot_at_scheduled_time_minutes` when true.",
			},
			"always_auto_reboot_at_scheduled_time_minutes": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(15, 180)},
				MarkdownDescription: "`AU\\AlwaysAutoRebootAtScheduledTimeMinutes` (DWORD). Required when `always_auto_reboot_at_scheduled_time` is true.",
			},
			"reboot_relaunch_timeout_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\RebootRelaunchTimeoutEnabled` (DWORD). Requires `reboot_relaunch_timeout_minutes` when true.",
			},
			"reboot_relaunch_timeout_minutes": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(1, 1440)},
				MarkdownDescription: "`AU\\RebootRelaunchTimeout` (DWORD). Required when `reboot_relaunch_timeout_enabled` is true.",
			},
			"reboot_warning_timeout_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AU\\RebootWarningTimeoutEnabled` (DWORD, legacy value). Requires `reboot_warning_timeout_minutes` when true.",
			},
			"reboot_warning_timeout_minutes": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(1, 30)},
				MarkdownDescription: "`AU\\RebootWarningTimeout` (DWORD, legacy). Required when `reboot_warning_timeout_enabled` is true.",
			},

			// --- Active hours (ROOT key) ---
			"set_active_hours": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`SetActiveHours` (DWORD). Requires `active_hours_start` and `active_hours_end` when true.",
			},
			"active_hours_start": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 23)},
				MarkdownDescription: "`ActiveHoursStart` (DWORD). Integer hour; required when `set_active_hours` is true.",
			},
			"active_hours_end": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 23)},
				MarkdownDescription: "`ActiveHoursEnd` (DWORD). Integer hour; required when `set_active_hours` is true.",
			},
			"set_active_hours_max_range": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`SetActiveHoursMaxRange` (DWORD). Requires `active_hours_max_range` when true.",
			},
			"active_hours_max_range": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(8, 18)},
				MarkdownDescription: "`ActiveHoursMaxRange` (DWORD). Required when `set_active_hours_max_range` is true.",
			},

			// --- Quality updates (ROOT key) ---
			"defer_quality_updates_enabled": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`DeferQualityUpdates` (DWORD). Requires `defer_quality_updates_period_in_days` when true.",
			},
			"defer_quality_updates_period_in_days": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 30)},
				MarkdownDescription: "`DeferQualityUpdatesPeriodInDays` (DWORD). Required when `defer_quality_updates_enabled` is true.",
			},
			"pause_quality_updates_start_time": schema.StringAttribute{
				Optional:            true,
				Validators:          []validator.String{updateSettingsPauseDateValidator{}},
				MarkdownDescription: "`PauseQualityUpdatesStartTime` (REG_SZ `\"yyyy-mm-dd\"`). Pauses quality updates for 35 days from the start date; clearing the attribute (null, value deleted) resumes updates.",
			},
			"exclude_drivers_from_quality_updates": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`ExcludeWUDriversInQualityUpdate` (DWORD). Exclude drivers from quality updates.",
			},
			"allow_optional_content": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.OneOf(1, 2, 3)},
				MarkdownDescription: "`AllowOptionalContent` (DWORD) written together with its master `SetAllowOptionalContent=1`; both deleted when null. 1=automatic incl. CFRs, 2=automatic, 3=user-selectable.",
			},
			"allow_mu_update_service": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`AllowMUUpdateService` (DWORD). Other Microsoft products follow the quality-update rules when true.",
			},
			"disable_dual_scan": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`DisableDualScan` (DWORD, legacy, mainly Server 2019). No effect on Windows 11-class OSes where per-class scan sources supersede it.",
			},

			// --- Compliance deadline for quality updates (ROOT key) ---
			"set_compliance_deadline_for_quality_updates": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`SetComplianceDeadlineForQU` (DWORD, master switch). Requires `deadline_for_quality_updates_days` and `deadline_grace_period_days` when true; supersedes legacy EngagedRestart/AutoRestartDeadline (out of scope).",
			},
			"deadline_for_quality_updates_days": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 30)},
				MarkdownDescription: "`ConfigureDeadlineForQualityUpdates` (DWORD). Required when `set_compliance_deadline_for_quality_updates` is true.",
			},
			"deadline_grace_period_days": schema.Int64Attribute{
				Optional:            true,
				Validators:          []validator.Int64{int64validator.Between(0, 7)},
				MarkdownDescription: "`ConfigureDeadlineGracePeriod` (DWORD). Required when `set_compliance_deadline_for_quality_updates` is true.",
			},
			"deadline_no_auto_reboot_for_quality_updates": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`ConfigureDeadlineNoAutoRebootForQualityUpdates` (DWORD). No auto-reboot until the grace period has elapsed (as written verbatim, independent DWORD).",
			},

			// --- End-user access (ROOT key) ---
			"disable_windows_update_access": schema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "`SetDisableUXWUAccess` (DWORD). Hides/removes end-user Windows Update access when true.",
			},

			// --- Computed ---
			"reboot_required": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Pending reboot probe (CBS RebootPending key, WindowsUpdate Auto Update RebootRequired key, PendingFileRenameOperations). Advisory only — the provider never reboots.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			"timeouts": timeouts.Attributes(ctx, updateSettingsTimeoutsOpts),
		},
	}
}

// ---------------------------------------------------------------------------
// ConfigValidators — cross-attribute companion requirements
// ---------------------------------------------------------------------------

// windowsUpdateSettingsConfigValidator enforces the enabled-must-have-companion
// pairs from the spec at plan time, plus the scheduled_install_* requires
// au_options=4 rule. Unknown values are skipped (they resolve later).
type windowsUpdateSettingsConfigValidator struct{}

func (v windowsUpdateSettingsConfigValidator) Description(_ context.Context) string {
	return "Enforces the windows_update_settings companion-attribute requirements (enabled switches require their companion values; scheduled_install_* requires au_options = 4)."
}

func (v windowsUpdateSettingsConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v windowsUpdateSettingsConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	boolAttrs := []string{
		"use_wsus_server", "target_group_enabled", "use_update_class_policy_source",
		"detection_frequency_enabled", "reschedule_wait_time_enabled",
		"always_auto_reboot_at_scheduled_time", "reboot_relaunch_timeout_enabled",
		"reboot_warning_timeout_enabled", "set_active_hours", "set_active_hours_max_range",
		"defer_quality_updates_enabled", "set_compliance_deadline_for_quality_updates",
		"scheduled_install_every_week",
	}
	stringAttrs := []string{
		"wsus_server_url", "wsus_status_server_url", "target_group",
		"scan_source_for_feature_updates", "scan_source_for_quality_updates",
		"scan_source_for_driver_updates", "scan_source_for_other_updates",
	}
	intAttrs := []string{
		"au_options", "scheduled_install_day", "scheduled_install_time",
		"detection_frequency_hours", "reschedule_wait_time_minutes",
		"always_auto_reboot_at_scheduled_time_minutes", "reboot_relaunch_timeout_minutes",
		"reboot_warning_timeout_minutes", "active_hours_start", "active_hours_end",
		"active_hours_max_range", "defer_quality_updates_period_in_days",
		"deadline_for_quality_updates_days", "deadline_grace_period_days",
	}

	boolVals := make(map[string]types.Bool, len(boolAttrs))
	for _, name := range boolAttrs {
		var val types.Bool
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &val)...)
		boolVals[name] = val
	}
	stringVals := make(map[string]types.String, len(stringAttrs))
	for _, name := range stringAttrs {
		var val types.String
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &val)...)
		stringVals[name] = val
	}
	intVals := make(map[string]types.Int64, len(intAttrs))
	for _, name := range intAttrs {
		var val types.Int64
		resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root(name), &val)...)
		intVals[name] = val
	}
	if resp.Diagnostics.HasError() {
		return
	}

	isSet := func(name string) bool {
		if v, ok := boolVals[name]; ok {
			return !v.IsNull() && !v.IsUnknown()
		}
		if v, ok := stringVals[name]; ok {
			return !v.IsNull() && !v.IsUnknown()
		}
		if v, ok := intVals[name]; ok {
			return !v.IsNull() && !v.IsUnknown()
		}
		return false
	}
	isTrue := func(name string) bool {
		v, ok := boolVals[name]
		return ok && !v.IsNull() && !v.IsUnknown() && v.ValueBool()
	}

	pairs := []struct {
		trigger    string
		companions []string
	}{
		{"use_wsus_server", []string{"wsus_server_url", "wsus_status_server_url"}},
		{"target_group_enabled", []string{"target_group"}},
		{"use_update_class_policy_source", []string{
			"scan_source_for_feature_updates", "scan_source_for_quality_updates",
			"scan_source_for_driver_updates", "scan_source_for_other_updates",
		}},
		{"detection_frequency_enabled", []string{"detection_frequency_hours"}},
		{"reschedule_wait_time_enabled", []string{"reschedule_wait_time_minutes"}},
		{"always_auto_reboot_at_scheduled_time", []string{"always_auto_reboot_at_scheduled_time_minutes"}},
		{"reboot_relaunch_timeout_enabled", []string{"reboot_relaunch_timeout_minutes"}},
		{"reboot_warning_timeout_enabled", []string{"reboot_warning_timeout_minutes"}},
		{"set_active_hours", []string{"active_hours_start", "active_hours_end"}},
		{"set_active_hours_max_range", []string{"active_hours_max_range"}},
		{"defer_quality_updates_enabled", []string{"defer_quality_updates_period_in_days"}},
		{"set_compliance_deadline_for_quality_updates", []string{"deadline_for_quality_updates_days", "deadline_grace_period_days"}},
	}
	for _, pair := range pairs {
		if !isTrue(pair.trigger) {
			continue
		}
		for _, companion := range pair.companions {
			if !isSet(companion) {
				resp.Diagnostics.AddAttributeError(
					path.Root(companion),
					"Missing required companion attribute",
					fmt.Sprintf("%s must be configured when %s is true.", companion, pair.trigger),
				)
			}
		}
	}

	// scheduled_install_day/time/every_week require au_options = 4.
	scheduledAttrs := []string{"scheduled_install_day", "scheduled_install_time", "scheduled_install_every_week"}
	auOptions := intVals["au_options"]
	if !auOptions.IsUnknown() {
		for _, name := range scheduledAttrs {
			if isSet(name) && (auOptions.IsNull() || auOptions.ValueInt64() != 4) {
				resp.Diagnostics.AddAttributeError(
					path.Root(name),
					"au_options = 4 required",
					fmt.Sprintf("%s is only meaningful with au_options = 4 (scheduled install): set au_options = 4 or remove %s.", name, name),
				)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / ConfigValidators / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name ("windows_update_settings").
func (r *windowsUpdateSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_update_settings"
}

// Schema returns the full TPF schema for windows_update_settings.
func (r *windowsUpdateSettingsResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsUpdateSettingsSchemaDefinition(ctx)
}

// ConfigValidators returns resource-level config validators.
func (r *windowsUpdateSettingsResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{windowsUpdateSettingsConfigValidator{}}
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the UpdateSettingsClient.
func (r *windowsUpdateSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewUpdateSettingsClient(c)
}

// ---------------------------------------------------------------------------
// CRUD handlers (STUBS — implemented by provider-coder)
// ---------------------------------------------------------------------------

// Create is a stub; the real implementation converges the full desired set
// via UpdateSettingsClient.SetConfig.
func (r *windowsUpdateSettingsResource) Create(_ context.Context, _ resource.CreateRequest, resp *resource.CreateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_update_settings Create is not implemented yet.")
}

// Read is a stub; the real implementation reads both policy keys via
// UpdateSettingsClient.GetConfig (absent keys/values map to null, never
// state removal).
func (r *windowsUpdateSettingsResource) Read(_ context.Context, _ resource.ReadRequest, resp *resource.ReadResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_update_settings Read is not implemented yet.")
}

// Update is a stub; the real implementation converges in place via
// UpdateSettingsClient.SetConfig (no ForceNew anywhere).
func (r *windowsUpdateSettingsResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_update_settings Update is not implemented yet.")
}

// Delete is a stub; the real implementation removes every managed value via
// UpdateSettingsClient.SetConfig with an all-null desired set.
func (r *windowsUpdateSettingsResource) Delete(_ context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_update_settings Delete is not implemented yet.")
}

// ImportState is a stub; the real implementation validates the fixed
// singleton marker ID "windows_update_settings" and reads via GetConfig.
func (r *windowsUpdateSettingsResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError("not implemented", "windows_update_settings ImportState is not implemented yet.")
}

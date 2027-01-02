// Package provider: windows_scheduled_task data source implementation.
//
// Reads the current state of a Windows Scheduled Task by name+path.
// Does NOT expose write-only fields (password, password_wo_version).
package provider

import (
	"context"
	"fmt"
	"time"

	dstimeouts "github.com/hashicorp/terraform-plugin-framework-timeouts/datasource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ datasource.DataSource              = (*windowsScheduledTaskDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*windowsScheduledTaskDataSource)(nil)
)

// NewWindowsScheduledTaskDataSource is the constructor registered in provider.go.
func NewWindowsScheduledTaskDataSource() datasource.DataSource {
	return &windowsScheduledTaskDataSource{}
}

// stDSDefaultTimeout bounds the data source Read when the configuration
// omits the `timeouts` block, matching the sibling resource default so a
// stalled session surfaces a timeout diagnostic instead of blocking plan
// forever (issue #197).
const stDSDefaultTimeout = 5 * time.Minute

// windowsScheduledTaskDataSource reads a Windows Scheduled Task.
type windowsScheduledTaskDataSource struct {
	stClient winclient.ScheduledTaskClient
}

// Metadata sets the type name.
func (d *windowsScheduledTaskDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_scheduled_task"
}

// Schema returns the data source schema.
func (d *windowsScheduledTaskDataSource) Schema(ctx context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads the current state of a Windows Scheduled Task.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Composite ID `<TaskPath><TaskName>`.",
			},
			"name": schema.StringAttribute{
				Required: true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
					// Same leaf-name rules as the resource (#640): without
					// them a wildcard name would reach Get-ScheduledTask
					// -TaskName as a pattern instead of naming one task.
					scheduledTaskNameValidator{},
				},
				MarkdownDescription: "Task leaf name (a single segment). Must not contain any of: \\ / : * ? \" < > |.",
			},
			"path": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Validators:          []validator.String{scheduledTaskPathValidator{}},
				MarkdownDescription: `Task folder path. Defaults to "\\". Each folder segment must not contain any of: \ / : * ? " < > |.`,
			},
			"description": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Task description.",
			},
			"enabled": schema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether the task is enabled.",
			},
			"state": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Current operational state.",
			},
			"last_run_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC 3339 timestamp of last execution.",
			},
			"last_task_result": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Win32 exit code of last execution.",
			},
			"next_run_time": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "RFC 3339 timestamp of next scheduled run.",
			},
			"principal": schema.SingleNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Security context under which the task runs.",
				Attributes: map[string]schema.Attribute{
					"user_id":    schema.StringAttribute{Computed: true, MarkdownDescription: "Account identifier."},
					"logon_type": schema.StringAttribute{Computed: true, MarkdownDescription: "Authentication mode."},
					"run_level":  schema.StringAttribute{Computed: true, MarkdownDescription: "Privilege level."},
				},
			},
			"actions": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Executable actions.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"execute":           schema.StringAttribute{Computed: true, MarkdownDescription: "Executable path."},
						"arguments":         schema.StringAttribute{Computed: true, MarkdownDescription: "Command-line arguments."},
						"working_directory": schema.StringAttribute{Computed: true, MarkdownDescription: "Working directory."},
					},
				},
			},
			"triggers": schema.SetNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Task triggers.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type":                 schema.StringAttribute{Computed: true, MarkdownDescription: "Trigger type discriminator."},
						"enabled":              schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether this trigger is enabled. Defaults to `true`."},
						"start_boundary":       schema.StringAttribute{Computed: true, MarkdownDescription: "RFC 3339 activation datetime. Required for Once/Daily/Weekly (EC-7)."},
						"end_boundary":         schema.StringAttribute{Computed: true, MarkdownDescription: "RFC 3339 deactivation datetime."},
						"execution_time_limit": schema.StringAttribute{Computed: true, MarkdownDescription: "ISO 8601 per-trigger time cap. Assigned to Windows as an XSD string and compared verbatim."},
						"delay":                schema.StringAttribute{Computed: true, MarkdownDescription: "ISO 8601 delay before task start (AtStartup/AtLogon/OnEvent). Assigned to Windows as an XSD string and compared verbatim."},
						"days_interval":        schema.Int64Attribute{Computed: true, MarkdownDescription: "Daily recurrence interval. Only valid for `Daily`. Windows default: 1."},
						"days_of_week": schema.SetAttribute{
							Computed:            true,
							ElementType:         types.StringType,
							MarkdownDescription: "Weekday names. Required non-empty for `Weekly`.",
						},
						"weeks_interval": schema.Int64Attribute{Computed: true, MarkdownDescription: "Weekly recurrence interval. Only valid for `Weekly`. Windows default: 1."},
						"user_id":        schema.StringAttribute{Computed: true, MarkdownDescription: "Restrict `AtLogon` trigger to a specific user."},
						"subscription":   schema.StringAttribute{Computed: true, MarkdownDescription: "XPath event query. Required for `OnEvent` (ADR-ST-5)."},
					},
				},
			},
			"settings": schema.SingleNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Task-level execution settings.",
				Attributes: map[string]schema.Attribute{
					"allow_demand_start":             schema.BoolAttribute{Computed: true, MarkdownDescription: "Allow on-demand start."},
					"allow_hard_terminate":           schema.BoolAttribute{Computed: true, MarkdownDescription: "Allow forcible termination."},
					"start_when_available":           schema.BoolAttribute{Computed: true, MarkdownDescription: "Start on next opportunity if missed."},
					"run_only_if_network_available":  schema.BoolAttribute{Computed: true, MarkdownDescription: "Only start with network."},
					"execution_time_limit":           schema.StringAttribute{Computed: true, CustomType: durationType{}, MarkdownDescription: "Max runtime (ISO 8601). `PT0S` runs indefinitely. Converted to a `TimeSpan` on apply because the cmdlet requires one; compared by value, so an equivalent re-read spelling does not drift."},
					"multiple_instances":             schema.StringAttribute{Computed: true, MarkdownDescription: "Concurrent instance policy. `StopExisting` is reported on read for tasks created outside Terraform, but the ScheduledTasks cmdlets (`New-ScheduledTaskSettingsSet -MultipleInstances`) only accept `Parallel`, `Queue` and `IgnoreNew`, so it cannot be set."},
					"disallow_start_if_on_batteries": schema.BoolAttribute{Computed: true, MarkdownDescription: "Do not start on battery."},
					"stop_if_going_on_batteries":     schema.BoolAttribute{Computed: true, MarkdownDescription: "Stop on battery switch."},
					"wake_to_run":                    schema.BoolAttribute{Computed: true, MarkdownDescription: "Wake machine to run."},
					"run_only_if_idle":               schema.BoolAttribute{Computed: true, MarkdownDescription: "Only run when idle."},
				},
			},
			// Read timeout (terraform-plugin-framework-timeouts): bounds the
			// remote lookup so a stalled session surfaces a timeout
			// diagnostic instead of blocking plan forever (issue #197).
			// Absent configuration falls back to stDSDefaultTimeout.
			"timeouts": dsTimeoutsAttribute(ctx),
		},
	}
}

// Configure wires the provider client.
func (d *windowsScheduledTaskDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	d.stClient = winclient.NewScheduledTaskClient(c)
}

// Read fetches the scheduled task state.
func (d *windowsScheduledTaskDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config windowsScheduledTaskDSModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := config.Timeouts.Read(ctx, stDSDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	taskName := config.Name.ValueString()
	taskPath := config.Path.ValueString()
	if taskPath == "" {
		taskPath = "\\"
	}
	id := taskPath + taskName

	state, err := d.stClient.Read(ctx, id)
	if err != nil {
		resp.Diagnostics.Append(scheduledTaskErrDiag("DataSource.Read", err)...)
		return
	}
	if state == nil {
		resp.Diagnostics.AddError("Scheduled task not found",
			fmt.Sprintf("No scheduled task found with name=%q, path=%q.", taskName, taskPath))
		return
	}

	model, diags := dsStateToModel(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	model.Timeouts = config.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, model)...)
}

// dsStateToModel converts a ScheduledTaskState to the DS model.
func dsStateToModel(ctx context.Context, s *winclient.ScheduledTaskState) (*windowsScheduledTaskDSModel, diag.Diagnostics) {
	var allDiags diag.Diagnostics
	m := &windowsScheduledTaskDSModel{
		ID:             types.StringValue(s.Path + s.Name),
		Name:           types.StringValue(s.Name),
		Path:           types.StringValue(s.Path),
		Description:    types.StringValue(s.Description),
		Enabled:        types.BoolValue(s.Enabled),
		State:          types.StringValue(s.State),
		LastRunTime:    types.StringValue(s.LastRunTime),
		LastTaskResult: types.Int64Value(s.LastTaskResult),
		NextRunTime:    types.StringValue(s.NextRunTime),
	}

	// Principal
	if s.Principal != nil {
		obj, d := types.ObjectValueFrom(ctx, scheduledTaskDSPrincipalAttrTypes, windowsScheduledTaskDSPrincipalModel{
			UserID:    types.StringValue(s.Principal.UserID),
			LogonType: types.StringValue(s.Principal.LogonType),
			RunLevel:  types.StringValue(s.Principal.RunLevel),
		})
		allDiags.Append(d...)
		m.Principal = obj
	} else {
		m.Principal = types.ObjectNull(scheduledTaskDSPrincipalAttrTypes)
	}

	// Actions
	actionElems := make([]attr.Value, len(s.Actions))
	for i, a := range s.Actions {
		obj, d := types.ObjectValueFrom(ctx, scheduledTaskActionAttrTypes, windowsScheduledTaskActionModel{
			Execute:          types.StringValue(a.Execute),
			Arguments:        types.StringValue(a.Arguments),
			WorkingDirectory: types.StringValue(a.WorkingDirectory),
		})
		allDiags.Append(d...)
		actionElems[i] = obj
	}
	actList, d := types.ListValue(types.ObjectType{AttrTypes: scheduledTaskActionAttrTypes}, actionElems)
	allDiags.Append(d...)
	m.Actions = actList

	// Triggers
	trigElems := make([]attr.Value, len(s.Triggers))
	for i, t := range s.Triggers {
		var dows attr.Value
		if len(t.DaysOfWeek) > 0 {
			v, d2 := types.SetValueFrom(ctx, types.StringType, t.DaysOfWeek)
			allDiags.Append(d2...)
			dows = v
		} else {
			dows = types.SetValueMust(types.StringType, []attr.Value{})
		}
		daysOfWeek, ok := dows.(types.Set)
		if !ok {
			allDiags.AddError("Unexpected days-of-week value", fmt.Sprintf("Expected days-of-week to be a set of strings, got %T.", dows))
			trigElems[i] = types.ObjectNull(scheduledTaskTriggerAttrTypes)
			continue
		}
		obj, d2 := types.ObjectValueFrom(ctx, scheduledTaskTriggerAttrTypes, windowsScheduledTaskTriggerModel{
			Type:               types.StringValue(t.Type),
			Enabled:            types.BoolValue(t.Enabled),
			StartBoundary:      types.StringValue(t.StartBoundary),
			EndBoundary:        types.StringValue(t.EndBoundary),
			ExecutionTimeLimit: strOrNull(t.ExecutionTimeLimit),
			Delay:              strOrNull(t.Delay),
			DaysInterval:       types.Int64Value(t.DaysInterval),
			DaysOfWeek:         daysOfWeek,
			WeeksInterval:      types.Int64Value(t.WeeksInterval),
			UserID:             types.StringValue(t.UserID),
			Subscription:       subscriptionXMLValueOf(t.Subscription),
		})
		allDiags.Append(d2...)
		trigElems[i] = obj
	}
	trigSet, d2 := types.SetValue(types.ObjectType{AttrTypes: scheduledTaskTriggerAttrTypes}, trigElems)
	allDiags.Append(d2...)
	m.Triggers = trigSet

	// Settings
	if s.Settings != nil {
		obj, d3 := types.ObjectValueFrom(ctx, scheduledTaskSettingsAttrTypes, windowsScheduledTaskSettingsModel{
			AllowDemandStart:           types.BoolValue(s.Settings.AllowDemandStart),
			AllowHardTerminate:         types.BoolValue(s.Settings.AllowHardTerminate),
			StartWhenAvailable:         types.BoolValue(s.Settings.StartWhenAvailable),
			RunOnlyIfNetworkAvailable:  types.BoolValue(s.Settings.RunOnlyIfNetworkAvailable),
			ExecutionTimeLimit:         durationValueOf(s.Settings.ExecutionTimeLimit),
			MultipleInstances:          types.StringValue(s.Settings.MultipleInstances),
			DisallowStartIfOnBatteries: types.BoolValue(s.Settings.DisallowStartIfOnBatteries),
			StopIfGoingOnBatteries:     types.BoolValue(s.Settings.StopIfGoingOnBatteries),
			WakeToRun:                  types.BoolValue(s.Settings.WakeToRun),
			RunOnlyIfIdle:              types.BoolValue(s.Settings.RunOnlyIfIdle),
		})
		allDiags.Append(d3...)
		m.Settings = obj
	} else {
		m.Settings = types.ObjectNull(scheduledTaskSettingsAttrTypes)
	}

	return m, allDiags
}

// windowsScheduledTaskDSPrincipalModel is the data source variant (no password).
type windowsScheduledTaskDSPrincipalModel struct {
	UserID    types.String `tfsdk:"user_id"`
	LogonType types.String `tfsdk:"logon_type"`
	RunLevel  types.String `tfsdk:"run_level"`
}

var scheduledTaskDSPrincipalAttrTypes = map[string]attr.Type{
	"user_id":    types.StringType,
	"logon_type": types.StringType,
	"run_level":  types.StringType,
}

// windowsScheduledTaskDSModel is the data source root model.
type windowsScheduledTaskDSModel struct {
	ID             types.String     `tfsdk:"id"`
	Name           types.String     `tfsdk:"name"`
	Path           types.String     `tfsdk:"path"`
	Description    types.String     `tfsdk:"description"`
	Enabled        types.Bool       `tfsdk:"enabled"`
	State          types.String     `tfsdk:"state"`
	LastRunTime    types.String     `tfsdk:"last_run_time"`
	LastTaskResult types.Int64      `tfsdk:"last_task_result"`
	NextRunTime    types.String     `tfsdk:"next_run_time"`
	Principal      types.Object     `tfsdk:"principal"`
	Actions        types.List       `tfsdk:"actions"`
	Triggers       types.Set        `tfsdk:"triggers"`
	Settings       types.Object     `tfsdk:"settings"`
	Timeouts       dstimeouts.Value `tfsdk:"timeouts"`
}

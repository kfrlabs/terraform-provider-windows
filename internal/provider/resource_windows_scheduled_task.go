// Package provider: windows_scheduled_task resource implementation.
//
// Spec: windows_scheduled_task v1 (2026-04-27).
// Framework: terraform-plugin-framework v1.13.0.
// Client: winclient.ScheduledTaskClientImpl (ScheduledTasks PS module + COM).
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// stDefaultTimeout is the fallback per-operation timeout when the user does
// not provide a `timeouts {}` block. Scheduled-task CRUD over SSH is fast
// (PowerShell module Register-/Set-/Unregister-ScheduledTask), so 5 minutes
// is more than enough for nominal cases while still bounding pathological
// hangs (e.g. SSH degradation, slow DC for principals).
const stDefaultTimeout = 5 * time.Minute

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsScheduledTaskResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsScheduledTaskResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsScheduledTaskResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsScheduledTaskResource)(nil)
	_ resource.ResourceWithUpgradeState     = (*windowsScheduledTaskResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsScheduledTaskResource)(nil)
)

// NewWindowsScheduledTaskResource is the constructor registered in provider.go.
func NewWindowsScheduledTaskResource() resource.Resource { return &windowsScheduledTaskResource{} }

// windowsScheduledTaskResource is the TPF resource for windows_scheduled_task.
type windowsScheduledTaskResource struct {
	stClient winclient.ScheduledTaskClient
}

// Configure wires the winclient.Client and creates the ScheduledTaskClient.
func (r *windowsScheduledTaskResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.stClient = winclient.NewScheduledTaskClient(c)
}

// ---------------------------------------------------------------------------
// CRUD — Create
// ---------------------------------------------------------------------------

// Create creates a new Windows Scheduled Task.
func (r *windowsScheduledTaskResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config windowsScheduledTaskModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, dt := plan.Timeouts.Create(ctx, stDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_scheduled_task Create", map[string]interface{}{
		"name":    plan.Name.ValueString(),
		"path":    plan.Path.ValueString(),
		"enabled": plan.Enabled.ValueBool(),
	})

	input, diags := modelToInput(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// WriteOnly principal.password_wo is null in the plan at apply time;
	// overlay the config value (windows_file content_wo precedent).
	resp.Diagnostics.Append(overlayScheduledTaskPasswordFromConfig(ctx, &input, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(validateScheduledTaskPrincipalCredentials(input, true)...)
	if resp.Diagnostics.HasError() {
		return
	}

	state, err := r.stClient.Create(ctx, input)
	if err != nil {
		// Partial failure (ADR-0012): the task may already be registered
		// on the host. Persist the observed state so the resource is
		// tainted rather than dropped from state. A nil state (for
		// example, the already_exists pre-flight) stays error-only.
		if state != nil {
			partial, diags := stateToModel(ctx, state, &plan)
			resp.Diagnostics.Append(diags...)
			if !resp.Diagnostics.HasError() {
				resp.Diagnostics.Append(resp.State.Set(ctx, partial)...)
			}
		}
		resp.Diagnostics.Append(scheduledTaskErrDiag("Create", err)...)
		return
	}

	// stateToModel preserves password / password_wo_version from plan
	newModel, diags := stateToModel(ctx, state, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, newModel)...)
}

// ---------------------------------------------------------------------------
// CRUD — Read
// ---------------------------------------------------------------------------

// ModifyPlan marks volatile runtime attributes Unknown when a
// schedule-affecting update is planned. next_run_time/state/last_run_time/
// last_task_result legitimately change as a side effect of trigger, settings
// or enabled updates (e.g. changing days_interval re-times the next run), so
// carrying the prior value into the plan via UseStateForUnknown would trip
// "inconsistent result after apply" on every such update. Unknown planned
// values accept whatever the host reports after apply; no-op plans keep the
// stable UseStateForUnknown behaviour and stay diff-free.
//
// It also folds a planned name and/or path that differs from the state
// value only by case back to the state spelling: name and path are
// RequiresReplace, so a case-only config spelling ("mytask" vs state
// "MyTask", or "\folder\" vs "\Folder\") would otherwise force a
// perpetual replacement even though Windows task identity matching is
// case-insensitive (mirrors windows_capability / windows_feature, #549,
// #639). Name and path fold INDEPENDENTLY — each only when its planned
// and state values are both known/non-null and EqualFold — and both may
// fold in the same plan; genuinely different names/paths flow through
// untouched and still replace via RequiresReplace. The fold is a *full*
// fold guarded like windows_capability's: the computed runtime values
// are restored from state only when no other configured attribute
// changes and both identity attributes are known and EqualFold between
// plan and prior state (unknown counts as changing), so the folded plan
// equals the prior state and is empty. With a pending config change the identity
// spelling is left in the plan so Update persists the config spelling;
// the schedule-affecting marking below still runs for such plans.
func (r *windowsScheduledTaskResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return
	}
	var plan, prior windowsScheduledTaskModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	scheduleChanged := !plan.Triggers.Equal(prior.Triggers) ||
		!plan.Settings.Equal(prior.Settings) ||
		!plan.Enabled.Equal(prior.Enabled)

	// Case-only fold eligibility, per identity attribute: both values
	// known/non-null, differing only by case, and no other configured
	// attribute changing (unknown counts as changing — a pending real
	// change must keep the config-spelled identity in the plan so
	// Update persists it into state).
	foldCaseOnlyName := !plan.Name.IsNull() && !plan.Name.IsUnknown() &&
		!prior.Name.IsNull() && !prior.Name.IsUnknown() &&
		plan.Name.ValueString() != prior.Name.ValueString() &&
		strings.EqualFold(plan.Name.ValueString(), prior.Name.ValueString())
	foldCaseOnlyPath := !plan.Path.IsNull() && !plan.Path.IsUnknown() &&
		!prior.Path.IsNull() && !prior.Path.IsUnknown() &&
		plan.Path.ValueString() != prior.Path.ValueString() &&
		strings.EqualFold(plan.Path.ValueString(), prior.Path.ValueString())
	otherConfiguredUnchanged :=
		!plan.Description.IsUnknown() && !prior.Description.IsUnknown() &&
			plan.Description.Equal(prior.Description) &&
			!plan.Enabled.IsUnknown() && !prior.Enabled.IsUnknown() &&
			plan.Enabled.Equal(prior.Enabled) &&
			!plan.Principal.IsUnknown() && !prior.Principal.IsUnknown() &&
			plan.Principal.Equal(prior.Principal) &&
			!plan.Actions.IsUnknown() && !prior.Actions.IsUnknown() &&
			plan.Actions.Equal(prior.Actions) &&
			!plan.Triggers.IsUnknown() && !prior.Triggers.IsUnknown() &&
			plan.Triggers.Equal(prior.Triggers) &&
			!plan.Settings.IsUnknown() && !prior.Settings.IsUnknown() &&
			plan.Settings.Equal(prior.Settings)
	if (foldCaseOnlyName || foldCaseOnlyPath) && otherConfiguredUnchanged {
		// Each identity attribute folds independently of the other.
		if foldCaseOnlyName {
			plan.Name = prior.Name
		}
		if foldCaseOnlyPath {
			plan.Path = prior.Path
		}
		// Full fold: restore the computed runtime values from state
		// (core blanked them on the RequiresReplace trigger) — but only
		// when BOTH identity attributes are known, non-null and
		// EqualFold between plan and prior state. If either identity
		// attribute is null/unknown (unknown counts as changing) or a
		// genuine rename/move, the computed values stay exactly as core
		// planned them (unknown), so a replacement plan never carries
		// the prior task's known computed values; the spelling fold
		// above is still applied via Plan.Set below regardless. Only
		// with both identities known-equal does the folded plan equal
		// the prior state and become empty.
		identityUnchanged :=
			!plan.Name.IsNull() && !plan.Name.IsUnknown() &&
				!prior.Name.IsNull() && !prior.Name.IsUnknown() &&
				strings.EqualFold(plan.Name.ValueString(), prior.Name.ValueString()) &&
				!plan.Path.IsNull() && !plan.Path.IsUnknown() &&
				!prior.Path.IsNull() && !prior.Path.IsUnknown() &&
				strings.EqualFold(plan.Path.ValueString(), prior.Path.ValueString())
		if identityUnchanged {
			plan.ID = prior.ID
			plan.State = prior.State
			plan.LastRunTime = prior.LastRunTime
			plan.LastTaskResult = prior.LastTaskResult
			plan.NextRunTime = prior.NextRunTime
		}
		resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
		if resp.Diagnostics.HasError() {
			return
		}
		// scheduleChanged is false under otherConfiguredUnchanged
		// (triggers/settings/enabled are guarded), so the volatile
		// marking below cannot fire for a folded plan.
	}
	if !scheduleChanged {
		return
	}
	for _, attrPath := range []path.Path{
		path.Root("next_run_time"),
		path.Root("state"),
		path.Root("last_run_time"),
	} {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, attrPath, types.StringUnknown())...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("last_task_result"), types.Int64Unknown())...)
}

// Read refreshes state from the Windows host.
func (r *windowsScheduledTaskResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var current windowsScheduledTaskModel
	resp.Diagnostics.Append(req.State.Get(ctx, &current)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := current.Timeouts.Read(ctx, stDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := current.ID.ValueString()
	tflog.Debug(ctx, "windows_scheduled_task Read", map[string]interface{}{"id": id})
	state, err := r.stClient.Read(ctx, id)
	if err != nil {
		resp.Diagnostics.Append(scheduledTaskErrDiag("Read", err)...)
		return
	}
	if state == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	newModel, diags := stateToModel(ctx, state, &current)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, newModel)...)
}

// ---------------------------------------------------------------------------
// CRUD — Update
// ---------------------------------------------------------------------------

// Update applies in-place changes to the Scheduled Task.
func (r *windowsScheduledTaskResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, currentState, config windowsScheduledTaskModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &currentState)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, dt := plan.Timeouts.Update(ctx, stDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	// Detect password bump (ADR-ST-3 / EC-6)
	planInput, diags := modelToInput(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	// WriteOnly principal.password_wo is null in the plan at apply time;
	// overlay the config value before the bump gate below decides whether
	// to keep or clear it (windows_file content_wo precedent).
	resp.Diagnostics.Append(overlayScheduledTaskPasswordFromConfig(ctx, &planInput, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// WriteOnly values can make the nested principal's computed siblings
	// unknown/null in the update plan. Keep the existing identity fields when
	// the plan omitted them; otherwise Set-ScheduledTask would receive an empty
	// User alongside a valid password and Windows reports a misleading
	// "user name or password is incorrect" error.
	var priorPrincipalUserID, priorPrincipalLogonType string
	if planInput.Principal != nil && !currentState.Principal.IsNull() && !currentState.Principal.IsUnknown() {
		var priorPrincipal windowsScheduledTaskPrincipalModel
		resp.Diagnostics.Append(currentState.Principal.As(ctx, &priorPrincipal, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		if resp.Diagnostics.HasError() {
			return
		}
		priorPrincipalUserID = priorPrincipal.UserID.ValueString()
		priorPrincipalLogonType = priorPrincipal.LogonType.ValueString()
		if planInput.Principal.UserID == "" && !priorPrincipal.UserID.IsNull() && !priorPrincipal.UserID.IsUnknown() {
			planInput.Principal.UserID = priorPrincipal.UserID.ValueString()
		}
		if planInput.Principal.LogonType == "" && !priorPrincipal.LogonType.IsNull() && !priorPrincipal.LogonType.IsUnknown() {
			planInput.Principal.LogonType = priorPrincipal.LogonType.ValueString()
		}
		if planInput.Principal.RunLevel == "" && !priorPrincipal.RunLevel.IsNull() && !priorPrincipal.RunLevel.IsUnknown() {
			planInput.Principal.RunLevel = priorPrincipal.RunLevel.ValueString()
		}
	}
	resp.Diagnostics.Append(validateScheduledTaskPrincipalCredentials(planInput, false)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Only send password if password_wo_version bumped
	planPwVersion := int64(0)
	statePwVersion := int64(0)
	if !plan.Principal.IsNull() && !plan.Principal.IsUnknown() {
		var pp windowsScheduledTaskPrincipalModel
		resp.Diagnostics.Append(plan.Principal.As(ctx, &pp, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		planPwVersion = pp.PasswordWoVersion.ValueInt64()
	}
	if !currentState.Principal.IsNull() && !currentState.Principal.IsUnknown() {
		var sp windowsScheduledTaskPrincipalModel
		resp.Diagnostics.Append(currentState.Principal.As(ctx, &sp, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		statePwVersion = sp.PasswordWoVersion.ValueInt64()
	}
	priorHasPrincipal := !currentState.Principal.IsNull() && !currentState.Principal.IsUnknown()
	pwBumped := deriveScheduledTaskPwBumped(planPwVersion, statePwVersion, priorHasPrincipal, scheduledTaskEffectivePassword(planInput))
	if !pwBumped && planInput.Principal != nil {
		// No bump: clear password so it's not re-sent
		planInput.Principal.Password = nil
	}
	// Fail closed: a rotation — or a first-time Password principal — with
	// no effective password would otherwise silently register a task that
	// cannot log on. Mirrors the local_user "password required for
	// rotation" guard. Steady-state no-bump updates (prior principal, no
	// version change) still pass so unrelated attribute updates succeed.
	if planInput.Principal != nil && scheduledTaskPasswordFailClosed(planInput.Principal.LogonType, scheduledTaskEffectivePassword(planInput), pwBumped, priorHasPrincipal) {
		resp.Diagnostics.AddAttributeError(
			scheduledTaskPasswordDiagPath(ctx, &plan, &config),
			"Password required for rotation",
			"password_wo_version changed but neither `password` nor `password_wo` is set. "+
				"Provide a non-empty value on one of them.",
		)
		return
	}
	// Fail closed on a principal identity change without a version bump
	// (#625): the stored credential is bound host-side to the prior
	// identity, so re-registering `planInput` passwordlessly (the no-bump
	// path above cleared the password) for a different user_id — or for a
	// logon_type becoming Password — would silently drop the credential
	// and the task would fail to log on at its next trigger. Mirrors the
	// windows_service account-change guard (#624). Unchanged identity
	// (including case-only respellings) keeps the steady-state no-bump
	// behaviour above.
	if planInput.Principal != nil && priorHasPrincipal &&
		scheduledTaskPrincipalIdentityChanged(priorPrincipalUserID, priorPrincipalLogonType, planInput.Principal.UserID, planInput.Principal.LogonType) &&
		scheduledTaskIdentityChangeRequiresPassword(planInput.Principal.LogonType, pwBumped) {
		resp.Diagnostics.AddAttributeError(
			scheduledTaskPasswordDiagPath(ctx, &plan, &config),
			"Principal identity changed without password_wo_version bump",
			"`principal.user_id` or `principal.logon_type` changed but `password_wo_version` was not bumped, "+
				"so no password will be sent on this apply. The stored credential is bound to the prior "+
				"principal identity and would be silently dropped for the new identity. "+
				"Bump `principal.password_wo_version` and supply the new principal's password via "+
				"`principal.password_wo` (or the legacy `principal.password`).",
		)
		return
	}

	id := currentState.ID.ValueString()
	tflog.Debug(ctx, "windows_scheduled_task Update", map[string]interface{}{
		"id":               id,
		"name":             plan.Name.ValueString(),
		"plan_pw_version":  planPwVersion,
		"state_pw_version": statePwVersion,
		"password_rotated": pwBumped,
	})
	state, err := r.stClient.Update(ctx, id, planInput)
	if err != nil {
		// Partial failure (ADR-0012): persist the observed state so the
		// resource keeps its partial state rather than staying at prior
		// state. A nil state stays error-only. Credential markers come
		// from prior state: a failed rotation must not advance the stored
		// version marker or a retry would no longer diff.
		if state != nil {
			partial, diags := stateToModel(ctx, state, &plan)
			resp.Diagnostics.Append(diags...)
			if !resp.Diagnostics.HasError() {
				resp.Diagnostics.Append(restoreScheduledTaskPrincipalSecrets(ctx, partial, currentState)...)
			}
			if !resp.Diagnostics.HasError() {
				resp.Diagnostics.Append(resp.State.Set(ctx, partial)...)
			}
		}
		resp.Diagnostics.Append(scheduledTaskErrDiag("Update", err)...)
		return
	}

	// Use plan as prior model to preserve new password value
	newModel, diags2 := stateToModel(ctx, state, &plan)
	resp.Diagnostics.Append(diags2...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, newModel)...)
}

// ---------------------------------------------------------------------------
// CRUD — Delete
// ---------------------------------------------------------------------------

// Delete unregisters the Scheduled Task.
func (r *windowsScheduledTaskResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsScheduledTaskModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, dt := state.Timeouts.Delete(ctx, stDefaultTimeout)
	resp.Diagnostics.Append(dt...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_scheduled_task Delete", map[string]interface{}{
		"id":   state.ID.ValueString(),
		"name": state.Name.ValueString(),
	})

	err := r.stClient.Delete(ctx, state.ID.ValueString())
	if err != nil && !winclient.IsScheduledTaskError(err, winclient.ScheduledTaskErrorNotFound) {
		resp.Diagnostics.Append(scheduledTaskErrDiag("Delete", err)...)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState imports a Scheduled Task by its composite ID.
func (r *windowsScheduledTaskResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID

	// The import ID is an operator-supplied CLI argument, so it never
	// passes the schema validators that guard plan-time `path`/`name`
	// config (#640): without this check a wildcard segment such as
	// "\Custom*\MyTask" would reach Get-ScheduledTask -TaskPath as a
	// pattern and could adopt an unrelated task. Reject it here, before
	// any host call; the winclient guard is the defence-in-depth backstop
	// for callers that bypass the provider layer. The summary/detail
	// wording mirrors the name/path validators.
	if !scheduledTaskImportIDValid(id) {
		resp.Diagnostics.AddError("Invalid scheduled task ID",
			fmt.Sprintf("Import ID %q must be a composite ID <TaskPath><TaskName> (e.g. \\MyTask or \\Custom\\MyTask) whose path segments and task name must not contain any of: \\ / : * ? \" < > |", id))
		return
	}

	if r.stClient == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}
	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with stDefaultTimeout instead.
	ctx, cancel := context.WithTimeout(ctx, stDefaultTimeout)
	defer cancel()
	state, err := r.stClient.ImportByID(ctx, id)
	if err != nil {
		resp.Diagnostics.Append(scheduledTaskErrDiag("Import", err)...)
		return
	}

	newModel, diags := stateToModel(ctx, state, nil)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, newModel)...)
}

// ---------------------------------------------------------------------------
// Helper: modelToInput
// ---------------------------------------------------------------------------

// modelToInput converts the Terraform plan/state model to a ScheduledTaskInput.
func modelToInput(ctx context.Context, m *windowsScheduledTaskModel) (winclient.ScheduledTaskInput, diag.Diagnostics) {
	var diags diag.Diagnostics
	input := winclient.ScheduledTaskInput{
		Name:        m.Name.ValueString(),
		Path:        m.Path.ValueString(),
		Description: m.Description.ValueString(),
		Enabled:     m.Enabled.ValueBool(),
	}

	// Principal
	if !m.Principal.IsNull() && !m.Principal.IsUnknown() {
		var pm windowsScheduledTaskPrincipalModel
		diags.Append(m.Principal.As(ctx, &pm, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		if diags.HasError() {
			return input, diags
		}
		p := &winclient.ScheduledTaskPrincipalInput{
			UserID:            pm.UserID.ValueString(),
			PasswordWoVersion: pm.PasswordWoVersion.ValueInt64(),
			LogonType:         pm.LogonType.ValueString(),
			RunLevel:          pm.RunLevel.ValueString(),
		}
		// Tier 3: pick whichever credential attribute the operator set.
		// The cross-field validator (scheduledTaskPrincipalCrossFieldValidator)
		// guarantees at most one of password / password_wo is non-null at
		// this point, so the order of checks is for routing only. password_wo
		// takes precedence when both happen to be set in tests that bypass
		// the validator.
		if !pm.PasswordWO.IsNull() && !pm.PasswordWO.IsUnknown() {
			pw := pm.PasswordWO.ValueString()
			if pw != "" {
				p.Password = &pw
			}
		} else if !pm.Password.IsNull() && !pm.Password.IsUnknown() {
			pw := pm.Password.ValueString()
			p.Password = &pw
		}
		input.Principal = p
	}

	// Actions
	var actions []windowsScheduledTaskActionModel
	diags.Append(m.Actions.ElementsAs(ctx, &actions, false)...)
	if diags.HasError() {
		return input, diags
	}
	input.Actions = make([]winclient.ScheduledTaskActionInput, len(actions))
	for i, a := range actions {
		input.Actions[i] = winclient.ScheduledTaskActionInput{
			Execute:          a.Execute.ValueString(),
			Arguments:        a.Arguments.ValueString(),
			WorkingDirectory: a.WorkingDirectory.ValueString(),
		}
	}

	// Triggers
	var triggers []windowsScheduledTaskTriggerModel
	diags.Append(m.Triggers.ElementsAs(ctx, &triggers, false)...)
	if diags.HasError() {
		return input, diags
	}
	input.Triggers = make([]winclient.ScheduledTaskTriggerInput, len(triggers))
	for i, t := range triggers {
		var dows []string
		// days_of_week is Optional+Computed: on a first plan with no prior
		// state the value is Unknown. ElementsAs rejects unknowns, and an
		// unset weekday set means "no restriction" to winclient either way,
		// so only extract when known.
		if !t.DaysOfWeek.IsNull() && !t.DaysOfWeek.IsUnknown() {
			diags.Append(t.DaysOfWeek.ElementsAs(ctx, &dows, false)...)
		}
		enabled := true
		if !t.Enabled.IsNull() && !t.Enabled.IsUnknown() {
			enabled = t.Enabled.ValueBool()
		}
		input.Triggers[i] = winclient.ScheduledTaskTriggerInput{
			Type:               t.Type.ValueString(),
			Enabled:            &enabled,
			StartBoundary:      t.StartBoundary.ValueString(),
			EndBoundary:        t.EndBoundary.ValueString(),
			ExecutionTimeLimit: t.ExecutionTimeLimit.ValueString(),
			Delay:              t.Delay.ValueString(),
			DaysInterval:       t.DaysInterval.ValueInt64(),
			DaysOfWeek:         dows,
			WeeksInterval:      t.WeeksInterval.ValueInt64(),
			UserID:             t.UserID.ValueString(),
			Subscription:       t.Subscription.ValueString(),
		}
	}

	// Settings
	if !m.Settings.IsNull() && !m.Settings.IsUnknown() {
		var sm windowsScheduledTaskSettingsModel
		diags.Append(m.Settings.As(ctx, &sm, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		if diags.HasError() {
			return input, diags
		}
		input.Settings = &winclient.ScheduledTaskSettingsInput{
			AllowDemandStart:           sm.AllowDemandStart.ValueBool(),
			AllowHardTerminate:         sm.AllowHardTerminate.ValueBool(),
			StartWhenAvailable:         sm.StartWhenAvailable.ValueBool(),
			RunOnlyIfNetworkAvailable:  sm.RunOnlyIfNetworkAvailable.ValueBool(),
			ExecutionTimeLimit:         sm.ExecutionTimeLimit.ValueString(),
			MultipleInstances:          sm.MultipleInstances.ValueString(),
			DisallowStartIfOnBatteries: sm.DisallowStartIfOnBatteries.ValueBool(),
			StopIfGoingOnBatteries:     sm.StopIfGoingOnBatteries.ValueBool(),
			WakeToRun:                  sm.WakeToRun.ValueBool(),
			RunOnlyIfIdle:              sm.RunOnlyIfIdle.ValueBool(),
		}
	}

	return input, diags
}

// overlayScheduledTaskPasswordFromConfig copies principal.password_wo from
// config into the converted input. WriteOnly values are null in the plan
// handed to ApplyResourceChange, so the plan-derived input carries no
// password at apply time (windows_file content_wo precedent). No-op when
// there is no principal, when config has no principal, or when the config
// WriteOnly value is null/unknown/empty. Never clears an input password:
// callers apply the password_wo_version bump gate afterwards.
func overlayScheduledTaskPasswordFromConfig(ctx context.Context, input *winclient.ScheduledTaskInput, config *windowsScheduledTaskModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if input == nil || input.Principal == nil || config == nil {
		return diags
	}
	if config.Principal.IsNull() || config.Principal.IsUnknown() {
		return diags
	}
	var pm windowsScheduledTaskPrincipalModel
	diags.Append(config.Principal.As(ctx, &pm, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
	if diags.HasError() {
		return diags
	}
	// The principal object may carry unknown optional/computed siblings in the
	// apply plan when a WriteOnly field is present. Restore explicitly
	// configured identity fields from Config before the client builds the
	// Register/Set parameter set.
	if !pm.UserID.IsNull() && !pm.UserID.IsUnknown() {
		input.Principal.UserID = pm.UserID.ValueString()
	}
	if !pm.LogonType.IsNull() && !pm.LogonType.IsUnknown() {
		input.Principal.LogonType = pm.LogonType.ValueString()
	}
	if !pm.RunLevel.IsNull() && !pm.RunLevel.IsUnknown() {
		input.Principal.RunLevel = pm.RunLevel.ValueString()
	}
	if pm.PasswordWO.IsNull() || pm.PasswordWO.IsUnknown() {
		return diags
	}
	if pw := pm.PasswordWO.ValueString(); pw != "" {
		if input.Principal.Password != nil && *input.Principal.Password != "" {
			diags.AddAttributeError(
				path.Root("principal").AtName("password_wo"),
				"Conflicting attributes",
				"`principal.password` and `principal.password_wo` are mutually exclusive.",
			)
			return diags
		}
		input.Principal.Password = &pw
	}
	return diags
}

// validateScheduledTaskPrincipalCredentials validates the effective password
// after WriteOnly values have been overlaid from config. requirePassword is
// true for Create; Update separately enforces the version-bump fail-closed
// rule while allowing unrelated steady-state changes without resending a
// password.
func validateScheduledTaskPrincipalCredentials(input winclient.ScheduledTaskInput, requirePassword bool) diag.Diagnostics {
	var diags diag.Diagnostics
	if input.Principal == nil {
		return diags
	}
	password := scheduledTaskEffectivePassword(input)
	logonType := input.Principal.LogonType
	if logonType == "Password" && requirePassword && password == "" {
		diags.AddAttributeError(
			path.Root("principal").AtName("password_wo"),
			"Missing required attribute",
			`password (or password_wo) is required when logon_type is "Password" (EC-4).`,
		)
	}
	for _, forbidden := range []string{"Interactive", "S4U", "Group", "ServiceAccount"} {
		if logonType == forbidden && password != "" {
			diags.AddAttributeError(
				path.Root("principal").AtName("password_wo"),
				"Conflicting attribute",
				fmt.Sprintf("a password must not be set when principal.logon_type is %q (EC-5).", forbidden),
			)
			break
		}
	}
	return diags
}

// scheduledTaskEffectivePassword returns the effective plaintext held by a
// converted input ("" when nil). Centralises the nil/empty checks for the
// bump gate and the fail-closed guard below.
func scheduledTaskEffectivePassword(input winclient.ScheduledTaskInput) string {
	if input.Principal == nil || input.Principal.Password == nil {
		return ""
	}
	return *input.Principal.Password
}

// deriveScheduledTaskPwBumped reports whether Update must (re-)send the
// principal password: version bump, or first-time principal with a newly
// supplied non-empty effective password (prior state had no principal so
// the version gate compares 0 against 0 and would silently drop it).
func deriveScheduledTaskPwBumped(planPwVersion, statePwVersion int64, priorHasPrincipal bool, effectivePassword string) bool {
	if planPwVersion != statePwVersion {
		return true
	}
	if !priorHasPrincipal && effectivePassword != "" {
		return true
	}
	return false
}

// scheduledTaskPasswordFailClosed reports whether Update must fail closed:
// Password logon with an empty effective password on rotation or on a
// first-time principal. Steady-state no-bump updates (prior principal, no
// version change) return false so unrelated attribute updates still
// succeed; the plan-time cross-field validator remains the primary guard
// there.
func scheduledTaskPasswordFailClosed(logonType, effectivePassword string, pwBumped, priorHasPrincipal bool) bool {
	if logonType != "Password" {
		return false
	}
	if effectivePassword != "" {
		return false
	}
	return pwBumped || !priorHasPrincipal
}

// scheduledTaskPrincipalIdentityChanged reports whether the planned
// principal identity (user_id / logon_type) differs from prior state, for
// the #625 fail-closed guard. Comparison is case-insensitive modulo
// surrounding whitespace: Read preserves the prior user_id spelling in
// state (buildPrincipalModel), and Windows account names and logon-type
// names are case-insensitive, so a case-only respelling such as
// DOMAIN\SVC vs domain\svc is the same identity and must not demand a
// bump. A planned field that is empty never counts as a change (Update
// backfills it from prior state first). A planned non-empty field against
// an empty prior field DOES count as a change (review B1, #625): a null
// prior logon_type is a normal provider-produced state (operator omitted
// it, buildPrincipalModel preserves the null), so adding
// logon_type = "Password" later must fail closed rather than slip past
// an "unprovable, therefore unchanged" comparison. RunLevel is not part
// of the credential identity and is deliberately not compared.
func scheduledTaskPrincipalIdentityChanged(priorUserID, priorLogonType, planUserID, planLogonType string) bool {
	if planUserID != "" &&
		!strings.EqualFold(strings.TrimSpace(priorUserID), strings.TrimSpace(planUserID)) {
		return true
	}
	if planLogonType != "" &&
		!strings.EqualFold(strings.TrimSpace(priorLogonType), strings.TrimSpace(planLogonType)) {
		return true
	}
	return false
}

// scheduledTaskIdentityChangeRequiresPassword reports whether an identity
// change must fail closed: the planned logon type needs a stored
// credential (Password, exactly as scheduledTaskPasswordFailClosed
// defines it) and no password will be sent because password_wo_version
// was not bumped. Changing away from Password needs no credential.
func scheduledTaskIdentityChangeRequiresPassword(planLogonType string, pwBumped bool) bool {
	return !pwBumped && strings.EqualFold(strings.TrimSpace(planLogonType), "Password")
}

// scheduledTaskPasswordDiagPath routes the fail-closed diagnostic at the
// credential attribute the operator intended (effectiveLocalUserPassword
// precedent): legacy `principal.password` when set in plan or config,
// else `principal.password_wo`.
func scheduledTaskPasswordDiagPath(ctx context.Context, plan, config *windowsScheduledTaskModel) path.Path {
	for _, m := range []*windowsScheduledTaskModel{plan, config} {
		if m == nil || m.Principal.IsNull() || m.Principal.IsUnknown() {
			continue
		}
		var pm windowsScheduledTaskPrincipalModel
		if d := m.Principal.As(ctx, &pm, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true}); d.HasError() {
			continue
		}
		if !pm.Password.IsNull() && !pm.Password.IsUnknown() {
			return path.Root("principal").AtName("password")
		}
	}
	return path.Root("principal").AtName("password_wo")
}

// ---------------------------------------------------------------------------
// Helper: stateToModel
// ---------------------------------------------------------------------------

// stateToModel converts a ScheduledTaskState from Windows to a Terraform model.
// priorModel is the previous state/plan (used to preserve write-only fields).
// Pass nil for priorModel on import. The canonical host TaskPath/TaskName
// win for id only (`<TaskPath><TaskName>`): when the prior (config/state)
// spelling of name and/or path matches the host value case-insensitively
// (strings.EqualFold), each preserves its prior spelling independently —
// name and path are RequiresReplace, so overwriting them with canonical
// host casing would force a perpetual replacement on the next plan for
// any config whose casing differs from the host's (mirrors
// windows_capability / windows_feature, #549/#639). A prior value that
// is null/unknown/empty (or denotes a different task) falls back to the
// canonical host spelling; on import priorModel is nil, so the seeded
// state carries the host spelling for every field including id.
func stateToModel(ctx context.Context, s *winclient.ScheduledTaskState, priorModel *windowsScheduledTaskModel) (*windowsScheduledTaskModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	name := s.Name
	pathValue := s.Path
	// Preserve the config/state spelling of name and path independently
	// when each denotes the same task modulo case; canonical host casing
	// lives only in id. A prior value that is null/unknown/empty (or
	// denotes a different task) falls back to the canonical host spelling.
	if priorModel != nil {
		if priorName := priorModel.Name.ValueString(); !priorModel.Name.IsNull() && !priorModel.Name.IsUnknown() &&
			priorName != "" && strings.EqualFold(priorName, s.Name) {
			name = priorName
		}
		if priorPath := priorModel.Path.ValueString(); !priorModel.Path.IsNull() && !priorModel.Path.IsUnknown() &&
			priorPath != "" && strings.EqualFold(priorPath, s.Path) {
			pathValue = priorPath
		}
	}
	m := &windowsScheduledTaskModel{
		ID:             types.StringValue(s.Path + s.Name),
		Name:           types.StringValue(name),
		Path:           types.StringValue(pathValue),
		Enabled:        types.BoolValue(s.Enabled),
		State:          types.StringValue(s.State),
		LastRunTime:    types.StringValue(s.LastRunTime),
		LastTaskResult: types.Int64Value(s.LastTaskResult),
		NextRunTime:    types.StringValue(s.NextRunTime),
	}

	// Preserve user-configured per-operation timeouts across the projection
	// (resp.State.Set overwrites the full state object). On import there is no
	// prior model, and leaving the zero value would put an object with no
	// attribute types into state, which the framework rejects.
	if priorModel != nil {
		m.Timeouts = priorModel.Timeouts
	} else {
		m.Timeouts = stNullTimeouts()
	}

	// description: map empty string to null (Optional-only field)
	if s.Description != "" {
		m.Description = types.StringValue(s.Description)
	} else {
		m.Description = types.StringNull()
	}

	// Principal
	m.Principal = buildPrincipalModel(ctx, s.Principal, priorModel, &diags)

	// Actions
	actionElems := make([]attr.Value, len(s.Actions))
	for i, a := range s.Actions {
		obj, d := types.ObjectValueFrom(ctx, scheduledTaskActionAttrTypes, windowsScheduledTaskActionModel{
			Execute:          types.StringValue(a.Execute),
			Arguments:        strOrNull(a.Arguments),
			WorkingDirectory: strOrNull(a.WorkingDirectory),
		})
		diags.Append(d...)
		actionElems[i] = obj
	}
	actList, d := types.ListValue(types.ObjectType{AttrTypes: scheduledTaskActionAttrTypes}, actionElems)
	diags.Append(d...)
	m.Actions = actList

	// Triggers
	var priorTriggersAlign []windowsScheduledTaskTriggerModel
	var priorUsed []bool
	if priorModel != nil && !priorModel.Triggers.IsNull() && !priorModel.Triggers.IsUnknown() {
		var pts []windowsScheduledTaskTriggerModel
		if d2 := priorModel.Triggers.ElementsAs(ctx, &pts, false); !d2.HasError() {
			priorTriggersAlign = pts
			priorUsed = make([]bool, len(pts))
		}
	}
	trigElems := make([]attr.Value, len(s.Triggers))
	for i, t := range s.Triggers {
		// Sets have no stable index: align each live trigger with the first
		// still-unused prior trigger of the same type, so a reorder of the
		// trigger set cannot attach the wrong prior days/weeks interval to
		// a trigger. Each prior element is consumed at most once: a second
		// duplicate with no unused match left falls back to nil, which
		// resolves a Windows 0 interval to null — the correct create-path outcome.
		var priorTrigger *windowsScheduledTaskTriggerModel
		for j := range priorTriggersAlign {
			if priorUsed[j] {
				continue
			}
			if !priorTriggersAlign[j].Type.IsNull() && !priorTriggersAlign[j].Type.IsUnknown() && priorTriggersAlign[j].Type.ValueString() == t.Type {
				priorTrigger = &priorTriggersAlign[j]
				priorUsed[j] = true
				break
			}
		}
		obj, d2 := buildTriggerObject(ctx, t, priorTrigger)
		diags.Append(d2...)
		trigElems[i] = obj
	}
	trigSet, d2 := types.SetValue(types.ObjectType{AttrTypes: scheduledTaskTriggerAttrTypes}, trigElems)
	diags.Append(d2...)
	m.Triggers = trigSet

	// Settings
	if s.Settings != nil && priorModel != nil && !priorModel.Settings.IsNull() {
		settingsObj, d3 := types.ObjectValueFrom(ctx, scheduledTaskSettingsAttrTypes, windowsScheduledTaskSettingsModel{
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
		diags.Append(d3...)
		m.Settings = settingsObj
	} else if priorModel == nil && s.Settings != nil {
		// Import path: always populate settings
		settingsObj, d3 := types.ObjectValueFrom(ctx, scheduledTaskSettingsAttrTypes, windowsScheduledTaskSettingsModel{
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
		diags.Append(d3...)
		m.Settings = settingsObj
	} else {
		m.Settings = types.ObjectNull(scheduledTaskSettingsAttrTypes)
	}

	return m, diags
}

// buildPrincipalModel builds the principal types.Object for state.
// Write-only fields (password, password_wo_version) are preserved from priorModel.
// logon_type is preserved from priorModel (Optional-only); on the import path
// (priorModel == nil) it is populated from the Windows state instead.
func buildPrincipalModel(ctx context.Context, s *winclient.ScheduledTaskPrincipalState, priorModel *windowsScheduledTaskModel, diags *diag.Diagnostics) types.Object {
	// If priorModel had no principal, keep null (user doesn't manage principal)
	priorHasPrincipal := priorModel != nil && !priorModel.Principal.IsNull() && !priorModel.Principal.IsUnknown()

	if !priorHasPrincipal && priorModel != nil {
		// Not on import path AND no prior principal: keep null
		return types.ObjectNull(scheduledTaskPrincipalAttrTypes)
	}

	pm := windowsScheduledTaskPrincipalModel{}

	// user_id: Computed+Default("SYSTEM") — always from Windows
	if s != nil {
		pm.UserID = types.StringValue(s.UserID)
	} else {
		pm.UserID = types.StringValue("SYSTEM")
	}
	// PowerShell/Task Scheduler can return a local account as its short SAM
	// name even when configuration supplied COMPUTER\user. Preserve the
	// configured representation during Create/Read so Framework does not
	// report an inconsistent nested principal after registration.
	if priorHasPrincipal {
		var prior windowsScheduledTaskPrincipalModel
		if d := priorModel.Principal.As(ctx, &prior, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true}); !d.HasError() &&
			!prior.UserID.IsNull() && !prior.UserID.IsUnknown() {
			pm.UserID = prior.UserID
		}
	}

	// password (legacy): semantic write-only — preserve from prior model so
	// the value does not vanish from state on Read. Windows never returns
	// the plaintext.
	pm.Password = types.StringNull()
	// password_wo (Tier 3 WriteOnly): never preserved by us. The framework
	// strips WriteOnly attributes from state on resp.State.Set; explicitly
	// nulling it here documents the intent and protects against accidental
	// preservation if `priorModel` carries a non-null value (it should not,
	// but defensive zeroing keeps the contract obvious).
	pm.PasswordWO = types.StringNull()
	if priorHasPrincipal {
		var prior windowsScheduledTaskPrincipalModel
		if d := priorModel.Principal.As(ctx, &prior, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true}); !d.HasError() {
			pm.Password = prior.Password
			// pm.PasswordWO stays null on purpose — see comment above.
		}
	}

	// password_wo_version: preserve from prior
	pm.PasswordWoVersion = types.Int64Value(0)
	if priorHasPrincipal {
		var prior windowsScheduledTaskPrincipalModel
		if d := priorModel.Principal.As(ctx, &prior, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true}); !d.HasError() {
			pm.PasswordWoVersion = prior.PasswordWoVersion
		}
	}

	// logon_type: Optional-only — preserve from prior (avoid spurious drift);
	// on the import path (priorModel == nil) populate from the observed
	// Windows value so the post-import state matches config (F01).
	pm.LogonType = types.StringNull()
	if priorHasPrincipal {
		var prior windowsScheduledTaskPrincipalModel
		if d := priorModel.Principal.As(ctx, &prior, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true}); !d.HasError() {
			pm.LogonType = prior.LogonType
		}
	} else if priorModel == nil && s != nil && s.LogonType != "" {
		pm.LogonType = types.StringValue(s.LogonType)
	}

	// run_level: Computed+Default("Limited") — from Windows
	if s != nil {
		pm.RunLevel = types.StringValue(s.RunLevel)
	} else {
		pm.RunLevel = types.StringValue("Limited")
	}

	obj, d := types.ObjectValueFrom(ctx, scheduledTaskPrincipalAttrTypes, pm)
	diags.Append(d...)
	return obj
}

// restoreScheduledTaskPrincipalSecrets overwrites the credential markers
// (legacy password and password_wo_version) on a partial-failure model with
// the prior-state values (ADR-0012). A failed rotation must not advance the
// stored version marker, otherwise the retry would no longer diff and the
// rotation would be silently lost. Non-credential fields stay on the
// plan-based projection. When prior state managed no principal, the observed
// principal object is kept and only its secrets are zeroed (Password and
// PasswordWO null, PasswordWoVersion null).
func restoreScheduledTaskPrincipalSecrets(ctx context.Context, model *windowsScheduledTaskModel, prior windowsScheduledTaskModel) diag.Diagnostics {
	var diags diag.Diagnostics
	if model.Principal.IsNull() || model.Principal.IsUnknown() {
		return diags
	}
	if prior.Principal.IsNull() || prior.Principal.IsUnknown() {
		var cur windowsScheduledTaskPrincipalModel
		diags.Append(model.Principal.As(ctx, &cur, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
		if diags.HasError() {
			return diags
		}
		cur.Password = types.StringNull()
		cur.PasswordWO = types.StringNull()
		cur.PasswordWoVersion = types.Int64Null()
		obj, d := types.ObjectValueFrom(ctx, scheduledTaskPrincipalAttrTypes, cur)
		diags.Append(d...)
		if !diags.HasError() {
			model.Principal = obj
		}
		return diags
	}
	var cur, prev windowsScheduledTaskPrincipalModel
	diags.Append(model.Principal.As(ctx, &cur, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
	diags.Append(prior.Principal.As(ctx, &prev, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true})...)
	if diags.HasError() {
		return diags
	}
	cur.Password = prev.Password
	cur.PasswordWO = types.StringNull()
	cur.PasswordWoVersion = prev.PasswordWoVersion
	// Identity markers restore with the credentials (review N5, #625): a
	// failed identity change must retry against the prior identity, not
	// silently adopt the planned one from the partial projection.
	cur.UserID = prev.UserID
	cur.LogonType = prev.LogonType
	obj, d := types.ObjectValueFrom(ctx, scheduledTaskPrincipalAttrTypes, cur)
	diags.Append(d...)
	if !diags.HasError() {
		model.Principal = obj
	}
	return diags
}

// buildTriggerObject converts a ScheduledTaskTriggerState to a types.Object.
func buildTriggerObject(ctx context.Context, t winclient.ScheduledTaskTriggerState, prior *windowsScheduledTaskTriggerModel) (attr.Value, diag.Diagnostics) {
	var diags diag.Diagnostics

	var dows attr.Value
	if len(t.DaysOfWeek) > 0 {
		v, d := types.SetValueFrom(ctx, types.StringType, t.DaysOfWeek)
		diags.Append(d...)
		dows = v
	} else {
		dows = types.SetNull(types.StringType)
	}

	// days_interval / weeks_interval: Computed — use Windows value; 0 -> null.
	// Only preserve a prior value when it is known: on a create prior == plan,
	// and an unset Optional+Computed interval is Unknown there. A Computed
	// attribute must never stay Unknown after apply, so resolve those to null.
	//
	// Windows-default suppression (plan-clean, issue #324): a Daily trigger
	// created without -DaysInterval reports DaysInterval 1 (likewise
	// WeeksInterval 1 for a Weekly trigger created without -WeeksInterval),
	// because Create omits empty fields and Windows applies its own default.
	// The minimal acc-test Daily shape omits both, so the create plan carries
	// Null; writing the live default into state breaks Set element
	// correlation ("planned set element does not correlate with any element
	// in actual") on first create, where there is no prior state for
	// UseStateForUnknown to copy. When the prior value is Null and live
	// equals the Windows default, keep Null so plan == state. Explicitly
	// configured or drifted non-default values are still surfaced, and the
	// import path (prior == nil) always reports live values.
	var di, wi types.Int64
	diLive, wiLive := t.DaysInterval, t.WeeksInterval
	if t.Type == "Daily" && diLive == 1 && prior != nil && prior.DaysInterval.IsNull() {
		diLive = 0
	}
	if t.Type == "Weekly" && wiLive == 1 && prior != nil && prior.WeeksInterval.IsNull() {
		wiLive = 0
	}
	if diLive > 0 {
		di = types.Int64Value(diLive)
	} else if prior != nil && !prior.DaysInterval.IsUnknown() {
		di = prior.DaysInterval // preserve known null/value from state
	} else {
		di = types.Int64Null()
	}
	if wiLive > 0 {
		wi = types.Int64Value(wiLive)
	} else if prior != nil && !prior.WeeksInterval.IsUnknown() {
		wi = prior.WeeksInterval
	} else {
		wi = types.Int64Null()
	}

	dowsSet, ok := dows.(types.Set)
	if !ok {
		diags.Append(diag.NewErrorDiagnostic("Unexpected days-of-week value", fmt.Sprintf("Expected days-of-week to be a set of strings, got %T.", dows)))
		return types.ObjectNull(scheduledTaskTriggerAttrTypes), diags
	}

	tm := windowsScheduledTaskTriggerModel{
		Type:               types.StringValue(t.Type),
		Enabled:            types.BoolValue(t.Enabled),
		StartBoundary:      strOrNull(t.StartBoundary),
		EndBoundary:        strOrNull(t.EndBoundary),
		ExecutionTimeLimit: strOrNull(t.ExecutionTimeLimit),
		Delay:              strOrNull(t.Delay),
		DaysInterval:       di,
		DaysOfWeek:         dowsSet,
		WeeksInterval:      wi,
		UserID:             strOrNull(t.UserID),
		Subscription:       subscriptionXMLValueOrNull(t.Subscription),
	}
	return types.ObjectValueFrom(ctx, scheduledTaskTriggerAttrTypes, tm)
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

// stTimeoutsOpts declares which per-operation timeouts the resource exposes.
// The schema and stNullTimeouts both derive from it; keep them together, since
// a null timeouts value whose attribute types disagree with the schema is
// rejected by the framework as a provider type error.
var stTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// stNullTimeouts returns a null timeouts value carrying the schema's attribute
// types. The zero timeouts.Value wraps an object with NO attribute types, which
// the framework reports as "Expected timeouts.Type / underlying type
// tftypes.Object[...] / Received tftypes.Object[]" -- the failure mode on
// import, where there is no prior state to copy the value from.
func stNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if stTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if stTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if stTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if stTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// strOrNull returns types.StringNull() for empty strings (Optional-only fields).
func strOrNull(s string) types.String {
	if s == "" {
		return types.StringNull()
	}
	return types.StringValue(s)
}

// scheduledTaskErrDiag converts a ScheduledTaskError to Terraform diagnostics.
func scheduledTaskErrDiag(op string, err error) diag.Diagnostics {
	var diags diag.Diagnostics
	var ste *winclient.ScheduledTaskError
	if errors.As(err, &ste) {
		summary := fmt.Sprintf("%s [%s]", operationFailedTitle(op, "windows_scheduled_task"), ste.Kind)
		detail := ste.Message
		if ste.Cause != nil {
			detail += ": " + ste.Cause.Error()
		}
		if stderr := ste.Context["stderr"]; stderr != "" {
			detail += "\nstderr: " + stderr
		}
		diags.AddError(summary, detail)
		return diags
	}
	diags.AddError(operationFailedTitle(op, "windows_scheduled_task"), err.Error())
	return diags
}

// Ensure unused import for tfsdk is referenced (it's used transitively).
var _ tfsdk.Config
var _ strings.Builder

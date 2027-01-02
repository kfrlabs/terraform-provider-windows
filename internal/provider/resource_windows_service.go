// Package provider: windows_service resource implementation.
//
// This file contains the TPF schema, model, cross-field validator and full
// CRUD + ImportState handlers for the windows_service resource. All SSH
// interaction is delegated to winclient.ServiceClient (internal/winclient).
//
// Spec alignment: windows_service spec v7 (2026-04-24).
// Framework:       terraform-plugin-framework v1.13.0.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsServiceResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsServiceResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsServiceResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsServiceResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsServiceResource)(nil)
)

// NewWindowsServiceResource is the constructor registered in provider.go.
func NewWindowsServiceResource() resource.Resource { return &windowsServiceResource{} }

// windowsServiceResource is the TPF resource type for windows_service.
type windowsServiceResource struct {
	svc winclient.WindowsServiceClient
}

// builtinAccountRe matches Windows built-in service accounts that must not
// receive a service_password (EC-11). Case-insensitive.
var builtinAccountRe = regexp.MustCompile(`(?i)^(LocalSystem$|NT AUTHORITY\\)`)

// serviceDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Service operations (New-Service,
// sc.exe config, Start/Stop-Service with WaitForStatus) are normally fast,
// but a stalled PowerShell/SSH session must never block Terraform forever
// (issue #109): every CRUD handler bounds its work with this default.
const serviceDefaultTimeout = 10 * time.Minute

// windowsServiceModel is the Terraform state/plan model for windows_service.
//
// service_password is included (Sensitive: true) but is never populated from a
// live Windows read: the Read handler copies the value from prior state
// (semantic write-only, ADR SS6).
type windowsServiceModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	DisplayName    types.String `tfsdk:"display_name"`
	Description    types.String `tfsdk:"description"`
	BinaryPath     types.String `tfsdk:"binary_path"`
	StartType      types.String `tfsdk:"start_type"`
	Status         types.String `tfsdk:"status"`
	CurrentStatus  types.String `tfsdk:"current_status"`
	ServiceAccount types.String `tfsdk:"service_account"`
	// ServicePassword is the legacy state-persisted password (Sensitive).
	// DEPRECATED in favour of ServicePasswordWO (Tier 3, TPF v1.14+).
	ServicePassword types.String `tfsdk:"service_password"`
	// ServicePasswordWO is WriteOnly: never persisted in state. Read from
	// req.Config during Create/Update (the plan value is null at apply);
	// the framework drops it on resp.State.Set(). Mutually exclusive
	// with ServicePassword. Rotation is driven exclusively by
	// ServicePasswordWOVersion: changing only the secret value is a no-op.
	ServicePasswordWO types.String `tfsdk:"service_password_wo"`
	// ServicePasswordWOVersion is the rotation counter for
	// ServicePasswordWO (never the secret itself). Changing it between
	// prior state and plan forwards the configured secret to Windows;
	// without a change the stored credential is left untouched.
	ServicePasswordWOVersion types.Int64    `tfsdk:"service_password_wo_version"`
	Dependencies             types.List     `tfsdk:"dependencies"`
	Timeouts                 timeouts.Value `tfsdk:"timeouts"`
}

// Metadata sets the resource type name.
func (r *windowsServiceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_service"
}

// Schema returns the complete TPF schema for the windows_service resource.
func (r *windowsServiceResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsServiceSchemaDefinition(ctx)
}

// windowsServiceSchemaDefinition returns the complete TPF schema for the
// windows_service resource (resource attributes, validators, plan modifiers,
// defaults and the per-operation `timeouts` block).
func windowsServiceSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages the full lifecycle of a Windows service on a remote host " +
			"via SSH and PowerShell. Supports create, update, in-place reconfiguration, " +
			"runtime state control (Running/Stopped/Paused), deletion and import.\n\n" +
			"**Partial failures:** if creation fails after the service was already registered on Windows " +
			"(for example, runtime-state reconciliation fails after `New-Service`), " +
			"the provider persists the observed state before reporting the error, so " +
			"the resource is marked tainted. If update fails after Windows applied " +
			"part of the change, the provider saves the observed partial state " +
			"before reporting the error. Fix the cause and run `terraform apply` " +
			"again to reconcile.\n\n" +
			"A nil state on error does not guarantee nothing was created: " +
			"config-mutation failures after `New-Service` (for example, `sc.exe` " +
			"`obj=` / `delayed-auto` / `depend=` steps) return no state for " +
			"error-only reporting, leaving an orphaned service that must be removed " +
			"with `sc.exe delete` or re-adopted with `terraform import`. Automatic " +
			"rollback is deferred pending issue #344.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier, equal to the Windows short service name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Short name of the Windows service. Immutable after creation (ForceNew). Case-insensitive matching host-side; `id` carries the canonical host casing, while `name` preserves the configured/state spelling when it matches the host name case-insensitively, so a case-only spelling on its own (with no other attribute changing) never forces replacement.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.RegexMatches(
						regexp.MustCompile(`^[A-Za-z0-9_\-\.]{1,256}$`),
						"must contain only alphanumeric characters, underscores, hyphens, or dots and be 1-256 characters",
					),
				},
			},
			"display_name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Human-readable display name shown in services.msc. Defaults to name if omitted.",
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Textual description of the service.",
			},
			"binary_path": schema.StringAttribute{
				Required:    true,
				Description: "Full path to the service executable including any arguments. ForceNew.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 32767),
					// EC-14 (F06): symmetrically outer-quoted spellings are
					// rejected at plan time. normaliseState strips one pair
					// of outer double-quotes from the observed value while
					// the plan keeps the quoted spelling, producing
					// "inconsistent result after apply" plus an SCM entry
					// with literal quotes. Quote arguments inside the value
					// instead of wrapping the whole value.
					binaryPathNoOuterQuotesValidator{},
				},
			},
			"start_type": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Service start mode. One of: Automatic, AutomaticDelayedStart, Manual, Disabled.",
				Default:     stringdefault.StaticString("Automatic"),
				Validators: []validator.String{
					stringvalidator.OneOf("Automatic", "AutomaticDelayedStart", "Manual", "Disabled"),
				},
			},
			"status": schema.StringAttribute{
				Optional: true,
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "Desired runtime state: Running, Stopped, or Paused. Enforced when configured. When omitted, observe-only: populated with the observed state on Read (plan-neutral via UseStateForUnknown).",
				Validators: []validator.String{
					stringvalidator.OneOf("Running", "Stopped", "Paused"),
				},
			},
			"current_status": schema.StringAttribute{
				Computed:    true,
				Description: "Observed runtime state from the last Read (Running, Stopped, Paused).",
			},
			"service_account": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("LocalSystem"),
				Description: "Account under which the service runs. Defaults to LocalSystem.",
				MarkdownDescription: "Account under which the service runs. Defaults to LocalSystem.\n\n" +
					"A non-built-in account (anything other than `LocalSystem` or `NT AUTHORITY\\*`) requires a password: creating the service with a non-built-in account and no password is rejected before the service is created. On update, an unchanged account is not re-applied when no password is sent, so unrelated changes leave the stored credential untouched. Changing `service_account` to a non-built-in account in an apply that sends no password fails closed before any host change \u2014 set `service_password_wo` and bump `service_password_wo_version` (or change the legacy `service_password`). Changing to a built-in account needs no password. Changing `service_account` **to** a built-in account drops the previously stored credential: SCM needs no password for built-ins, so the old non-built-in password is discarded.\n\n" +
					"A dot-local `.\\user` spelling counts as the same account as `<HOST>\\user` \u2014 and, because this comparison does not know the host name, as any `DOMAIN\\user` with the same user name. Changing only that prefix (same user name) therefore counts as unchanged: on a passwordless update the account is not re-applied and keeps its stored spelling and credential, so the prefix change itself is never applied. Change the user-name part as well if the account itself must change.",
			},
			"service_password": schema.StringAttribute{
				Optional:           true,
				Sensitive:          true,
				DeprecationMessage: "Use `service_password_wo` instead. The `service_password` attribute persists the plaintext in `terraform.tfstate` (sensitive but readable by anyone with state access). `service_password_wo` is a WriteOnly attribute (TPF v1.14+) and is never written to state. This attribute will be removed in v2.x.",
				MarkdownDescription: "**Deprecated, use `service_password_wo`.** Password for `service_account`. Sensitive and semantic write-only on the Windows side (not read back), " +
					"but **persisted as a Sensitive value in `terraform.tfstate`** under the legacy attribute. " +
					"For a no-state-leak alternative see `service_password_wo`.\n\n" +
					"The value must not contain carriage return or line feed characters " +
					"(rejected at plan time): secrets are read with `ReadLine()`, so anything " +
					"from the first line break on would be silently truncated. If the value " +
					"comes from `file()`, wrap it with `trimspace()` to strip the trailing newline.",
				Validators: []validator.String{
					secretNoLineBreakValidator{},
				},
			},
			"service_password_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					// A WriteOnly value cannot be diffed, so the version
					// counter is what drives rotation and is mandatory
					// (windows_file content_wo precedent).
					stringvalidator.AlsoRequires(path.MatchRoot("service_password_wo_version")),
					// Secrets are read with ReadLine(): reject \r / \n at
					// plan time against the configured value (issue #195).
					secretNoLineBreakValidator{},
				},
				MarkdownDescription: "Write-only password for `service_account` (TPF v1.14+). " +
					"Same Windows-side semantics as `service_password` (sent to `Set-Service` / SCM " +
					"on Create / version-gated Update), **but the plaintext is never persisted in " +
					"`terraform.tfstate`** \u2014 the framework drops it from state automatically.\n\n" +
					"The value must not contain carriage return or line feed characters " +
					"(rejected at plan time): secrets are read with `ReadLine()`, so anything " +
					"from the first line break on would be silently truncated. If the value " +
					"comes from `file()`, wrap it with `trimspace()` to strip the trailing newline.\n\n" +
					"Because the value is not in state, Terraform cannot detect changes to the " +
					"password content. Rotation is driven exclusively by `service_password_wo_version`: " +
					"increment the version and re-apply with the new password value. Changing only " +
					"`service_password_wo` without bumping the version is a no-op.\n\n" +
					"When a password is sent (version bump, or a legacy `service_password` change), " +
					"the password is re-applied together with `service_account` via the SCM `Change` " +
					"call. Changing `service_account` to a non-built-in account in an apply that sends " +
					"no password fails closed (see `service_account`): the account is not re-applied " +
					"passwordlessly, which could clear the stored credential.\n\n" +
					"Mutually exclusive with `service_password`.",
			},
			"service_password_wo_version": schema.Int64Attribute{
				Optional: true,
				MarkdownDescription: "Version counter for `service_password_wo` rotation. " +
					"Change this value to rotate the password: when it changes between prior state " +
					"and plan, the provider re-applies the password via the SCM `Change` call " +
					"regardless of whether the password value changed. Conventionally starts at 1. " +
					"Changing only `service_password_wo` without changing this version leaves the " +
					"stored credential untouched. Removing the version is not a rotation.",
				Description: "Version counter for service_password_wo rotation. " +
					"Change this value to rotate the password: when it changes between prior state " +
					"and plan, the provider re-applies the password via the SCM Change call " +
					"regardless of whether the password value changed. Conventionally starts at 1. " +
					"Removing the version is not a rotation.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
			"dependencies": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				PlanModifiers: []planmodifier.List{
					listplanmodifier.UseStateForUnknown(),
				},
				Validators: []validator.List{
					// F12: SCM stores dependency names trimmed and
					// Read-ServiceState parses them trimmed, so a
					// padded spelling forwarded verbatim produces
					// "inconsistent result after apply" plus a
					// perpetual diff. Rewriting at plan time is not
					// an option (core rejects planned != configured
					// for known values), so the fail-closed answer
					// is an explicit rejection (F06/EC-14 precedent:
					// binaryPathNoOuterQuotesValidator).
					listvalidator.ValueStringsAre(
						serviceDependencyNameValidator{},
					),
				},
				Description: "Ordered list of short service names this service depends on.",
			},
			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to serviceDefaultTimeout
			// so a stalled remote command surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely (issue #109).
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// Configure extracts the shared winclient.Client from provider config.
func (r *windowsServiceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.svc = winclient.NewServiceClient(c)
}

// ConfigValidators wires up the cross-field validators.
//
//   - serviceAccountPasswordValidator: enforces EC-4 / EC-11 (a password
//     requires a non-built-in service_account) on whichever credential
//     attribute the operator picked (`service_password` or
//     `service_password_wo`).
//   - resourcevalidator.Conflicting on (service_password,
//     service_password_wo): at most one of the two may be set per
//     configuration block. Without this, an operator could silently leak
//     plaintext via the legacy field while believing they were on the
//     WriteOnly path.
func (r *windowsServiceResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		serviceAccountPasswordValidator{},
		resourcevalidator.Conflicting(
			path.MatchRoot("service_password"),
			path.MatchRoot("service_password_wo"),
		),
	}
}

// ModifyPlan folds a planned name that differs from the state name only by
// case back to the state spelling: name is RequiresReplace, so a case-only
// config spelling ("myagent" vs state "MyAgent") would otherwise force a
// perpetual replacement even though Windows service identity matching is
// case-insensitive (mirrors windows_capability / windows_feature, #549,
// #639). The fold is a *full* fold (windows_hostname attempt-2 residual):
// core blanks the pure-Computed attributes to (known after apply) when the
// RequiresReplace name "change" triggers, so restoring the state name alone
// still leaves a non-empty update plan. Restoring the computed values from
// state as well makes the folded plan equal the prior state and the plan
// empty — but ONLY when no other configured attribute changes; otherwise
// the plan flows through untouched so Update persists the config spelling.
// Genuinely different names flow through untouched and still replace via
// RequiresReplace. service_password_wo is excluded from the change guard:
// it is WriteOnly (always null in state, never diffable), so including it
// would block the fold for every WriteOnly user; rotation intent is carried
// by service_password_wo_version, which IS guarded. timeouts are excluded
// on the windows_capability / windows_feature precedent.
func (r *windowsServiceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, state windowsServiceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Case-only fold eligibility: both names known, differing only by
	// case, and no other configured attribute changing (unknown counts
	// as changing — a pending real change must keep the config-spelled
	// name in the plan so Update persists it into state).
	foldCaseOnlyName := !plan.Name.IsNull() && !plan.Name.IsUnknown() &&
		!state.Name.IsNull() && !state.Name.IsUnknown() &&
		plan.Name.ValueString() != state.Name.ValueString() &&
		strings.EqualFold(plan.Name.ValueString(), state.Name.ValueString()) &&
		!plan.DisplayName.IsUnknown() && !state.DisplayName.IsUnknown() &&
		plan.DisplayName.Equal(state.DisplayName) &&
		!plan.Description.IsUnknown() && !state.Description.IsUnknown() &&
		plan.Description.Equal(state.Description) &&
		!plan.BinaryPath.IsUnknown() && !state.BinaryPath.IsUnknown() &&
		plan.BinaryPath.Equal(state.BinaryPath) &&
		!plan.StartType.IsUnknown() && !state.StartType.IsUnknown() &&
		plan.StartType.Equal(state.StartType) &&
		!plan.Status.IsUnknown() && !state.Status.IsUnknown() &&
		plan.Status.Equal(state.Status) &&
		!plan.ServiceAccount.IsUnknown() && !state.ServiceAccount.IsUnknown() &&
		plan.ServiceAccount.Equal(state.ServiceAccount) &&
		!plan.ServicePassword.IsUnknown() && !state.ServicePassword.IsUnknown() &&
		plan.ServicePassword.Equal(state.ServicePassword) &&
		!plan.ServicePasswordWOVersion.IsUnknown() && !state.ServicePasswordWOVersion.IsUnknown() &&
		plan.ServicePasswordWOVersion.Equal(state.ServicePasswordWOVersion) &&
		!plan.Dependencies.IsUnknown() && !state.Dependencies.IsUnknown() &&
		plan.Dependencies.Equal(state.Dependencies)
	if !foldCaseOnlyName {
		// Identical name, genuine rename, pending config change or
		// create/destroy (handled above): the plan flows through untouched.
		return
	}
	// Full fold: restore the name AND the pure-Computed values from
	// state (core blanked them on the RequiresReplace trigger); the
	// folded plan then equals the prior state and is empty. The
	// Optional+Computed values are already equal under the guard above,
	// so restoring them is a no-op that also covers any blanking.
	plan.Name = state.Name
	plan.ID = state.ID
	plan.CurrentStatus = state.CurrentStatus
	plan.DisplayName = state.DisplayName
	plan.Description = state.Description
	plan.Status = state.Status
	plan.Dependencies = state.Dependencies
	resp.Diagnostics.Append(resp.Plan.Set(ctx, &plan)...)
}

// -----------------------------------------------------------------------------
// ImportState
// -----------------------------------------------------------------------------

// ImportState populates the id+name attribute from the import argument.
// The remaining fields are populated by the subsequent Read call.
func (r *windowsServiceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// -----------------------------------------------------------------------------
// CRUD
// -----------------------------------------------------------------------------

// Create creates the service on Windows and persists the full returned state.
func (r *windowsServiceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config windowsServiceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, serviceDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_service Create", map[string]interface{}{
		"name":            plan.Name.ValueString(),
		"start_type":      plan.StartType.ValueString(),
		"service_account": plan.ServiceAccount.ValueString(),
		"desired_status":  plan.Status.ValueString(),
		// The version counter is safe to log; the secret itself never is.
		"service_password_wo_version": plan.ServicePasswordWOVersion.ValueInt64(),
	})

	deps, diags := listToStrings(ctx, plan.Dependencies)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Fail-closed rotation guard (issue #194), mirroring Update: a set
	// service_password_wo_version with no password supplied must not reach
	// Windows as a blank credential. Built-in or empty service_account
	// values skip this guard so the EC-4/EC-11 ConfigValidator stays the
	// single diagnostic source for those cases. The secret itself is never
	// logged.
	servicePassword := effectiveServicePassword(plan, config)
	if !plan.ServicePasswordWOVersion.IsNull() && !plan.ServicePasswordWOVersion.IsUnknown() && servicePassword == "" {
		if acct := strings.TrimSpace(plan.ServiceAccount.ValueString()); acct != "" && !builtinAccountRe.MatchString(acct) {
			resp.Diagnostics.AddAttributeError(
				path.Root("service_password_wo_version"),
				"Service_password_wo_version is set but no password supplied",
				"`service_password_wo_version` is set but neither `service_password_wo` nor "+
					"`service_password` is set. Provide a non-empty value on one of them "+
					"(fail-closed: the service is not created with a blank credential).",
			)
			return
		}
	}

	input := winclient.ServiceInput{
		Name:            plan.Name.ValueString(),
		BinaryPath:      plan.BinaryPath.ValueString(),
		DisplayName:     plan.DisplayName.ValueString(),
		Description:     plan.Description.ValueString(),
		StartType:       plan.StartType.ValueString(),
		DesiredStatus:   plan.Status.ValueString(),
		ServiceAccount:  strings.TrimSpace(plan.ServiceAccount.ValueString()),
		ServicePassword: servicePassword,
		Dependencies:    deps,
	}

	state, err := r.svc.Create(ctx, input)
	if err != nil {
		// Partial failure (issue #341): the service may already exist on
		// Windows (e.g. reconcileStatus failed after New-Service). Persist
		// the observed state so the resource is tainted rather than
		// dropped from state. A nil state (e.g. already_exists pre-check)
		// stays error-only.
		if state != nil {
			final := modelFromState(state, plan)
			// A non-nil state alongside err means the status reconcile
			// failed after the service was created (winclient only
			// returns (state, err) from reconcileStatus): recording the
			// plan's status would pretend the failed Start/Stop/Pause
			// succeeded and the next plan would report No changes,
			// silently dropping the retry. Null it so the next plan
			// diffs against config and retries the status change
			// (mirrors the Update error path below).
			final.Status = types.StringNull()
			resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
		}
		addServiceDiag(&resp.Diagnostics, "Create windows_service failed", err)
		return
	}

	final := modelFromState(state, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes the Terraform state from the observed Windows state. Returns
// RemoveResource() on EC-2 (service not found).
func (r *windowsServiceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsServiceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, serviceDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_service Read", map[string]interface{}{"name": name})

	obs, err := r.svc.Read(ctx, name)
	if err != nil {
		addServiceDiag(&resp.Diagnostics, "Read windows_service failed", err)
		return
	}
	if obs == nil {
		// EC-2: service no longer exists.
		resp.State.RemoveResource(ctx)
		return
	}

	final := modelFromState(obs, state)
	// Preserve prior-state service_password (semantic write-only, SS6).
	final.ServicePassword = state.ServicePassword
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Update applies in-place changes to the service.
func (r *windowsServiceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior, config windowsServiceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	configRead := !req.Config.Raw.IsNull()
	if configRead {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, serviceDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	var deps []string
	if !plan.Dependencies.IsNull() && !plan.Dependencies.IsUnknown() {
		d, diags := listToStrings(ctx, plan.Dependencies)
		resp.Diagnostics.Append(diags...)
		if resp.Diagnostics.HasError() {
			return
		}
		if d == nil {
			d = []string{}
		}
		deps = d
	}

	name := plan.Name.ValueString()
	if name == "" {
		name = prior.Name.ValueString()
	}

	// Observe-only guard (issue #551 review): when `status` is not
	// configured, plan.Status carries the observed state copied by
	// UseStateForUnknown, not a desired state. Forwarding it would
	// force a needless reconcile round-trip and could spuriously fail
	// for Paused (PauseService has no already-in-state swallow).
	// Restore the exact pre-#551 semantics: no configured status ->
	// DesiredStatus "" (winclient skips the reconcile). Config values
	// at apply time are known or null; an unknown config value is
	// treated the same as null. When no Config was supplied at all
	// (unit tests driving Plan only), fall back to the plan value.
	desiredStatus := plan.Status.ValueString()
	if configRead && (config.Status.IsNull() || config.Status.IsUnknown()) {
		desiredStatus = ""
	}

	tflog.Debug(ctx, "windows_service Update", map[string]interface{}{
		"name":            name,
		"start_type":      plan.StartType.ValueString(),
		"service_account": plan.ServiceAccount.ValueString(),
		"desired_status":  desiredStatus,
		"prior_status":    prior.Status.ValueString(),
		// Version counters are safe to log; the secret itself never is.
		"plan_password_wo_version":  plan.ServicePasswordWOVersion.ValueInt64(),
		"prior_password_wo_version": prior.ServicePasswordWOVersion.ValueInt64(),
	})

	// Password rotation is version-gated (issue #194): the WriteOnly
	// service_password_wo value is null in state, so only a
	// service_password_wo_version bump between prior state and plan
	// forwards the configured secret to Windows. Changing only the
	// secret value without bumping the version is a no-op (the stored
	// credential is left untouched: empty means "no password change"
	// in the winclient Update script). The legacy service_password
	// path is still value-compared for post-import recovery.
	var servicePassword string
	if servicePasswordVersionChanged(plan, prior) {
		servicePassword = effectiveServicePassword(plan, config)
		if servicePassword == "" {
			resp.Diagnostics.AddAttributeError(
				path.Root("service_password_wo_version"),
				"Service_password_wo_version changed but no password supplied",
				"service_password_wo_version changed between prior state and plan, "+
					"but neither `service_password_wo` nor `service_password` is set. "+
					"Provide a non-empty value on one of them (fail-closed: the stored "+
					"credential is left untouched rather than blanked).",
			)
			return
		}
	} else if servicePasswordValueChanged(plan, prior) {
		servicePassword = effectiveServicePassword(plan, config)
	}

	// Credential safety (issue #624): never forward an unchanged
	// non-built-in account without a password. The winclient Update
	// script would otherwise run `sc.exe config <svc> obj= <account>`
	// with no password= on every unrelated update, which may clear the
	// stored credential (SCM semantics are lab-confirmed separately; the
	// omission below is safe under either answer). Only forward the
	// account when it actually changed or a password is being sent this
	// call (rotation / legacy change, incl. the changed-to-non-built-in
	// case: Win32_Service.Change needs StartName + StartPassword).
	// An empty ServiceAccount in the input makes the winclient skip both
	// credential branches, leaving the stored account+credential intact;
	// modelFromState then projects the observed account back into state,
	// so prior state (incl. post-import Read-populated state) is kept and
	// no diff is introduced. Changing TO a built-in account without a
	// password is allowed: it is forwarded passwordlessly (sc.exe obj=)
	// and SCM needs no credential for built-ins — leaving a non-built-in
	// account this way drops the stored password, which is exactly the
	// intent of the change.
	// Trim once (review LOW-1): serviceAccountChanged, normaliseState and
	// SCM all treat padded spellings as the trimmed account, so every
	// decision below — the built-in fail-closed check, the diagnostic
	// text and the forwarded account — must use the same canonical
	// spelling. Without this, " LocalSystem" spuriously fails the
	// built-in regex while "LocalSystem " passes.
	planAccount := strings.TrimSpace(plan.ServiceAccount.ValueString())
	priorAccount := strings.TrimSpace(prior.ServiceAccount.ValueString())
	accountChanged := serviceAccountChanged(planAccount, priorAccount)
	if accountChanged && servicePassword == "" && !builtinAccountRe.MatchString(planAccount) {
		resp.Diagnostics.AddAttributeError(
			path.Root("service_account"),
			"Service_account changed to a non-built-in account without a password",
			"`service_account` changed to '"+planAccount+"' but no password will be sent on this apply. "+
				"Changing to a non-built-in account requires its password: set `service_password_wo` and "+
				"bump `service_password_wo_version` (or change the legacy `service_password` value). "+
				"(fail-closed: the account is not re-applied without a password, which could clear the "+
				"stored credential).",
		)
		return
	}
	serviceAccount := ""
	if servicePassword != "" {
		serviceAccount = planAccount
		if serviceAccount == "" {
			// Plan account unknown/null (synthetic plan-only callers):
			// a password rotation re-applies the prior account.
			serviceAccount = priorAccount
		}
		if serviceAccount == "" {
			// Review LOW-3: a password is being sent but neither plan nor
			// prior state names an account. Forwarding "" would make the
			// winclient skip both credential branches: success without
			// the rotation ever being applied (and the version marker
			// would still advance). Fail closed instead, like the
			// no-password change above. The winclient enforces the same
			// rule in validateServiceAccountPassword (Create + Update).
			resp.Diagnostics.AddAttributeError(
				path.Root("service_account"),
				"Service_account is required when a password is sent",
				"A password will be sent on this apply (rotation or legacy `service_password` change) "+
					"but `service_account` is empty in both plan and prior state. Set an explicit "+
					"`service_account` so the credential can be applied to it. "+
					"(fail-closed: a password without an account would silently no-op the rotation).",
			)
			return
		}
	} else if accountChanged {
		// Built-in target only (non-built-in was rejected above).
		serviceAccount = planAccount
	}

	input := winclient.ServiceInput{
		Name:            name,
		DisplayName:     plan.DisplayName.ValueString(),
		Description:     plan.Description.ValueString(),
		StartType:       plan.StartType.ValueString(),
		DesiredStatus:   desiredStatus,
		ServiceAccount:  serviceAccount,
		ServicePassword: servicePassword,
		Dependencies:    deps,
	}

	state, err := r.svc.Update(ctx, name, input)
	if err != nil {
		// Partial failure (issue #341): persist the observed state so the
		// resource keeps its partial state rather than staying at prior
		// state. A nil state stays error-only. Credential markers come
		// from prior state: a failed rotation must not advance the stored
		// version marker or a retry would no longer diff.
		if state != nil {
			final := modelFromState(state, plan)
			final.ServicePassword = prior.ServicePassword
			final.ServicePasswordWOVersion = prior.ServicePasswordWOVersion
			// Same rule for the desired status: a non-nil state
			// alongside err means the status reconcile failed after the
			// other attributes were applied (winclient only returns
			// (state, err) from reconcileStatus). Persisting the plan's
			// status would pretend the failed Start/Stop/Pause
			// succeeded and the next plan would report No changes,
			// silently dropping the retry. Keep the prior desired
			// status so the next plan still diffs and retries.
			final.Status = prior.Status
			resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
		}
		addServiceDiag(&resp.Diagnostics, "Update windows_service failed", err)
		return
	}

	final := modelFromState(state, plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete removes the service from Windows (idempotent on EC-2 / 1060).
func (r *windowsServiceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsServiceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, diags := state.Timeouts.Delete(ctx, serviceDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	name := state.Name.ValueString()
	if name == "" {
		name = state.ID.ValueString()
	}
	tflog.Debug(ctx, "windows_service Delete", map[string]interface{}{"name": name})
	if err := r.svc.Delete(ctx, name); err != nil {
		addServiceDiag(&resp.Diagnostics, "Delete windows_service failed", err)
		return
	}
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

// listToStrings converts a types.List of strings into a native []string.
// Returns (nil, nil) when the list is null or unknown.
func listToStrings(ctx context.Context, list types.List) ([]string, diagsType) {
	if list.IsNull() || list.IsUnknown() {
		return nil, nil
	}
	var out []string
	diags := list.ElementsAs(ctx, &out, false)
	return out, diags
}

// diagsType is a shorthand to keep helper signatures compact; aliasing the
// framework diagnostics type avoids importing it at every helper site.
type diagsType = diag.Diagnostics

// modelFromState projects an observed ServiceState onto a windowsServiceModel,
// preserving service_password from prior. status is written back from the
// observed CurrentStatus so out-of-band drift surfaces as a plan diff
// (issue #551; windows_iis_app_pool state precedent). The canonical host
// Name wins for id only: when the prior (config/state) spelling matches
// the host name case-insensitively (strings.EqualFold), name preserves
// that prior spelling — name is RequiresReplace, so overwriting it with
// canonical host casing would force a perpetual replacement on the next
// plan for any config whose casing differs from the host's (mirrors
// windows_capability / windows_feature, #549/#639). A prior name that is
// null/unknown/empty (or denotes a different service) falls back to the
// canonical host spelling; on import the seeded state carries the import
// spelling, which is preserved the same way.
func modelFromState(s *winclient.ServiceState, prior windowsServiceModel) windowsServiceModel {
	name := s.Name
	// Preserve the config/state spelling of name when it denotes the same
	// service modulo case; canonical host casing lives only in id. A
	// prior name that is null/unknown/empty (or denotes a different
	// service) falls back to the canonical host spelling.
	if priorName := prior.Name.ValueString(); !prior.Name.IsNull() && !prior.Name.IsUnknown() &&
		priorName != "" && strings.EqualFold(priorName, s.Name) {
		name = priorName
	}
	out := windowsServiceModel{
		ID:             types.StringValue(s.Name),
		Name:           types.StringValue(name),
		DisplayName:    types.StringValue(s.DisplayName),
		BinaryPath:     types.StringValue(s.BinaryPath),
		StartType:      types.StringValue(s.StartType),
		CurrentStatus:  types.StringValue(s.CurrentStatus),
		ServiceAccount: types.StringValue(s.ServiceAccount),
	}

	// description: preserve null-ness if the prior value was null AND Windows
	// returns empty (avoids spurious "" <-> null diffs).
	if prior.Description.IsNull() && s.Description == "" {
		out.Description = types.StringNull()
	} else {
		out.Description = types.StringValue(s.Description)
	}

	// status is written back from the observed runtime state (issue
	// #551): echoing the prior desired value hid out-of-band drift
	// (a service stopped outside Terraform kept reporting the desired
	// Running in state, so the next plan showed "No changes" and the
	// service was never restarted). Writing the observed value makes
	// the next plan diff against config and re-enforce it; when status
	// is unconfigured, UseStateForUnknown keeps the plan neutral.
	// current_status above projects the same observed value
	// (back-compat duplicate). The partial-failure overrides in
	// Create/Update (#341) still run after this projection. An empty
	// observed value (defensive: the winclient script always emits a
	// normalized state) keeps the prior status instead of writing ""
	// outside the OneOf set — mirroring the null-preserving
	// Description pattern above.
	if s.CurrentStatus == "" {
		out.Status = prior.Status
	} else {
		out.Status = types.StringValue(s.CurrentStatus)
	}

	// service_password is never read from Windows (SS6). Carry the prior
	// state value through unchanged on the legacy attribute.
	out.ServicePassword = prior.ServicePassword
	// service_password_wo is WriteOnly: never persisted in state. The
	// framework strips WriteOnly attributes on resp.State.Set, so assign
	// null explicitly (matching scheduled_task buildPrincipalModel and the
	// local_user omission) instead of copying the prior value into the
	// state-bound model.
	out.ServicePasswordWO = types.StringNull()
	// service_password_wo_version IS persisted (the counter, never the
	// secret): carry it through like local_user PasswordWoVersion so a
	// bump between plan and apply is detectable at the next Update.
	out.ServicePasswordWOVersion = prior.ServicePasswordWOVersion

	// dependencies
	depVals := make([]attr.Value, 0, len(s.Dependencies))
	for _, d := range s.Dependencies {
		depVals = append(depVals, types.StringValue(d))
	}
	depList, _ := types.ListValue(types.StringType, depVals)
	out.Dependencies = depList
	// Preserve the user-configured per-operation timeouts across the
	// projection (Set overwrites the full state object).
	out.Timeouts = prior.Timeouts
	return out
}

// addServiceDiag converts a winclient error into a TPF diagnostic. The error
// Message is safe to surface; Context is appended as a detail block.
func addServiceDiag(diags *diag.Diagnostics, summary string, err error) {
	var se *winclient.ServiceError
	if errors.As(err, &se) {
		detail := se.Message
		if len(se.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range se.Context {
				if strings.HasPrefix(k, "service_password") {
					continue
				}
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if se.Cause != nil {
			detail += "\n\nCause: " + se.Cause.Error()
		}
		if se.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", se.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}

// -----------------------------------------------------------------------------
// serviceAccountPasswordValidator — EC-4 + EC-11
// -----------------------------------------------------------------------------

// serviceAccountPasswordValidator enforces the cross-field rules:
//   - EC-4: service_password requires a non-null, non-empty service_account.
//   - EC-11: service_password must not be paired with a built-in account
//     (LocalSystem, NT AUTHORITY\*).
//   - F04: service_password_wo_version set without any password
//     (neither service_password_wo nor service_password) on a non-built-in
//     account fails closed at plan time, mirroring the Create guard.
type serviceAccountPasswordValidator struct{}

var _ resource.ConfigValidator = serviceAccountPasswordValidator{}

// Description returns a plain-text description.
func (v serviceAccountPasswordValidator) Description(_ context.Context) string {
	return "service_password requires a non-empty, non-built-in service_account (EC-4, EC-11); service_password_wo_version without any password fails closed (F04)."
}

// MarkdownDescription returns a Markdown description.
func (v serviceAccountPasswordValidator) MarkdownDescription(_ context.Context) string {
	return "`service_password` requires a non-empty, non-built-in `service_account` (EC-4, EC-11); `service_password_wo_version` without any password fails closed (F04)."
}

// ValidateResource applies the rules at plan time.
//
// The validator fires whenever EITHER credential attribute is set
// (`service_password` legacy OR `service_password_wo` WriteOnly) and
// reports diagnostics on the specific attribute the operator used so
// the error pointer in `terraform plan` is accurate. The Conflicting
// validator on the same pair guarantees at most one is non-null when
// this function runs.
func (v serviceAccountPasswordValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data windowsServiceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	pwAttr, set := credentialAttrSet(data)
	if !set {
		// Fail-closed at plan time (F04/regress-F04): a set
		// service_password_wo_version with no password supplied must not
		// pass plan. Mirrors the Create guard ("service_password_wo_version
		// is set but no password supplied") so `terraform plan` fails
		// instead of apply. Built-in, empty or unknown service_account
		// values skip this branch so EC-4/EC-11 stays the single
		// diagnostic source for those cases (Create guard precedent).
		// Unknown or null versions never count: erroring on unknown
		// would false-positive legitimate configurations whose version
		// comes from another resource (scenario 10 shape A guard).
		if data.ServicePasswordWOVersion.IsNull() || data.ServicePasswordWOVersion.IsUnknown() {
			return
		}
		// F13: a variable-sourced password is unknown at ValidateConfig
		// time and credentialAttrSet treats unknown as unset, so an
		// unknown on either password attribute means the decision is
		// not plan-time knowable — skip the fail-closed branch. Null /
		// empty still fails closed (F04/regress-F04 true positive).
		if data.ServicePasswordWO.IsUnknown() || data.ServicePassword.IsUnknown() {
			return
		}
		acct := data.ServiceAccount
		if acct.IsNull() || acct.IsUnknown() || strings.TrimSpace(acct.ValueString()) == "" || builtinAccountRe.MatchString(strings.TrimSpace(acct.ValueString())) {
			return
		}
		resp.Diagnostics.AddAttributeError(
			path.Root("service_password_wo_version"),
			"Service_password_wo_version is set but no password supplied",
			"`service_password_wo_version` is set but neither `service_password_wo` nor "+
				"`service_password` is set. Provide a non-empty value on one of them "+
				"(fail-closed: the service is not created with a blank credential).",
		)
		return
	}

	if data.ServiceAccount.IsNull() || data.ServiceAccount.IsUnknown() || strings.TrimSpace(data.ServiceAccount.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(
			path.Root(pwAttr),
			"Password attribute requires service_account (EC-4)",
			pwAttr+" is set but service_account is null or empty. Provide a non-built-in service_account (e.g. DOMAIN\\svc-app or .\\localuser) when using "+pwAttr+".",
		)
		return
	}

	if builtinAccountRe.MatchString(strings.TrimSpace(data.ServiceAccount.ValueString())) {
		resp.Diagnostics.AddAttributeError(
			path.Root(pwAttr),
			"Password attribute must not be used with built-in accounts (EC-11)",
			"service_account '"+data.ServiceAccount.ValueString()+"' is a built-in account. Built-in accounts (LocalSystem, NT AUTHORITY\\*) do not accept a password; passing one causes SCM error 87.",
		)
	}
}

// credentialAttrSet returns ("service_password_wo", true) or
// ("service_password", true) when the corresponding attribute is set in
// configuration. Returns ("", false) when neither is set. The order of
// checks does not matter for correctness because the Conflicting
// ConfigValidator guarantees at most one is non-null at this point; the
// order is for diagnostic-pointer routing only.
func credentialAttrSet(m windowsServiceModel) (string, bool) {
	if !m.ServicePasswordWO.IsNull() && !m.ServicePasswordWO.IsUnknown() && m.ServicePasswordWO.ValueString() != "" {
		return "service_password_wo", true
	}
	if !m.ServicePassword.IsNull() && !m.ServicePassword.IsUnknown() && m.ServicePassword.ValueString() != "" {
		return "service_password", true
	}
	return "", false
}

// serviceDependencyNameValidator rejects dependency entries with
// leading/trailing whitespace or empty names at plan time (F12, EC-14
// fail-closed precedent: binaryPathNoOuterQuotesValidator, F06).
//
// SCM stores dependency names trimmed and Read-ServiceState parses them
// trimmed, so a padded spelling forwarded verbatim produces "inconsistent
// result after apply" plus a perpetual diff. Stripping at plan time is
// not an option (core rejects planned != configured for known values),
// so padded entries are rejected with an actionable diagnostic instead.
// Null and unknown values are skipped (variable-sourced / computed names
// cannot be decided at plan). Null/unknown lists never reach this
// validator with elements, so nil (preserve) vs [] (clear via depend= /)
// semantics are unchanged.
type serviceDependencyNameValidator struct{}

// Description returns a plain-text description.
func (serviceDependencyNameValidator) Description(_ context.Context) string {
	return "must not contain leading or trailing whitespace"
}

// MarkdownDescription returns a Markdown description.
func (v serviceDependencyNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects dependency names with leading/trailing whitespace
// (including whitespace-only entries, whose trimmed form is empty) and
// empty names, which would otherwise reach sc.exe as empty depend=
// elements. Null and unknown values are skipped.
func (serviceDependencyNameValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	v := req.ConfigValue.ValueString()
	if v == "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Dependencies must not contain empty names",
			"Remove the empty entry: an empty dependency name has no meaning "+
				"to SCM and would be forwarded to sc.exe as an empty depend= element.",
		)
		return
	}
	if v != strings.TrimSpace(v) {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Dependencies must not contain leading or trailing whitespace",
			"Remove the surrounding whitespace: SCM stores dependency names trimmed, "+
				"so a padded entry would produce \"inconsistent result after apply\" and a "+
				"perpetual diff. Use the trimmed name instead.",
		)
	}
}

// binaryPathNoOuterQuotesValidator rejects symmetrically outer-quoted
// binary_path spellings at plan time (EC-14, F06).
//
// normaliseState strips one pair of symmetric outer double-quotes from the
// observed BINARY_PATH_NAME while the plan keeps the configured quoted
// spelling, so a quoted value produces "inconsistent result after apply"
// and leaves an orphan whose SCM entry carries literal quotes. Stripping
// at plan time is not an option (core rejects planned != configured for
// known values) and Optional+Computed dead-ends the same way, so the
// fail-closed answer is an explicit rejection telling the operator to drop
// the surrounding quotes.
type binaryPathNoOuterQuotesValidator struct{}

// Description returns a plain-text description.
func (binaryPathNoOuterQuotesValidator) Description(_ context.Context) string {
	return "must not be wrapped in surrounding quotes (EC-14)"
}

// MarkdownDescription returns a Markdown description.
func (v binaryPathNoOuterQuotesValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

// ValidateString rejects values wrapped in a symmetric pair of outer
// single- or double-quotes. Null and unknown values are skipped. Values
// that merely contain quotes around an inner argument (e.g.
// `"C:\Program Files\app.exe" --flag`) are accepted: only a wrapping
// pair spanning the whole value is rejected.
func (binaryPathNoOuterQuotesValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	v := req.ConfigValue.ValueString()
	if len(v) < 2 {
		return
	}
	quoted := (strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`)) ||
		(strings.HasPrefix(v, `'`) && strings.HasSuffix(v, `'`))
	if !quoted {
		return
	}
	resp.Diagnostics.AddAttributeError(
		req.Path,
		"Binary_path must not be wrapped in quotes (EC-14)",
		"Remove the surrounding quotes: binary_path is passed to New-Service verbatim and "+
			"SCM stores the quotes literally in BINARY_PATH_NAME. Quote arguments inside the "+
			"value instead of wrapping the whole value.",
	)
}

// serviceAccountChanged reports whether the planned service_account differs
// from the prior-state account, for issue #624 Update forwarding. Account
// names are case-insensitive. It mirrors the winclient SS10 normaliseState
// (internal/winclient/service.go:278-284), which TrimSpace's the observed
// account, maps `NT AUTHORITY\SYSTEM` and `LocalSystem` (case-insensitive)
// both to "LocalSystem", and resolves a dot-local `.\user` (single
// backslash) to `<hostname>\user`. Spellings that normalisation collapses
// into one stored form therefore count as unchanged here too. An
// empty/unknown planned account (ValueString "" for null or unknown) never
// counts as a change: there is nothing to forward, and the observed
// account is projected back into state by modelFromState.
//
// Dot-local equivalence: normaliseState substitutes the host's actual
// hostname for ".", but this helper receives no hostname (state carries
// only the account string), so it compares account-name parts
// case-insensitively and treats dot-local as same-host: `.\user` counts as
// unchanged against any prior `HOST\user` with a matching name, and
// symmetrically for a dot-local prior (legacy/hostname-less states). The
// prior host part is not checked against a known hostname — `OTHERHOST\user`
// (or `DOMAIN\user`) with the same name is indistinguishable from the
// normalised hostname form in these inputs, so it also counts as unchanged.
// That is the safe direction for #624: the account is omitted on Update and
// the stored credential is never cleared by an unrelated change. UPN
// spellings (`user@domain`) are intentionally not equated: normaliseState
// has no UPN case, so neither does this helper.
func serviceAccountChanged(planAccount, priorAccount string) bool {
	// Mirror normaliseState's TrimSpace (winclient/service.go:278).
	planAccount = strings.TrimSpace(planAccount)
	priorAccount = strings.TrimSpace(priorAccount)
	if planAccount == "" {
		return false
	}
	if strings.EqualFold(planAccount, priorAccount) {
		return false
	}
	// SS10 dot-local equivalence (winclient/service.go:282-283): the prefix
	// is a dot followed by a SINGLE backslash, matching normaliseState's
	// literal. Compare only the account-name parts, case-insensitively.
	// An empty name part never equates (degenerate `.\` / `HOST\` inputs
	// stay "changed" unless the EqualFold above already matched).
	if local, ok := strings.CutPrefix(planAccount, `.\`); ok && local != "" {
		if idx := strings.LastIndex(priorAccount, `\`); idx >= 0 && strings.EqualFold(priorAccount[idx+1:], local) {
			return false
		}
	}
	if local, ok := strings.CutPrefix(priorAccount, `.\`); ok && local != "" {
		if idx := strings.LastIndex(planAccount, `\`); idx >= 0 && strings.EqualFold(planAccount[idx+1:], local) {
			return false
		}
	}
	systemSpellings := func(a string) bool {
		return strings.EqualFold(a, "LocalSystem") || strings.EqualFold(a, `NT AUTHORITY\SYSTEM`)
	}
	if systemSpellings(planAccount) && systemSpellings(priorAccount) {
		return false
	}
	return true
}

// servicePasswordVersionChanged reports whether service_password_wo_version
// changed between prior state and plan. Unknown values (first apply, import
// paths) never count as a change: Int64 Equal returns false when either
// side is unknown, which would otherwise trigger a spurious rotation
// (local_user localUserPasswordVersionChanged precedent). A null plan
// (version removed) is not a rotation either, so removing the version
// never trips the fail-closed guard.
func servicePasswordVersionChanged(plan, prior windowsServiceModel) bool {
	if plan.ServicePasswordWOVersion.IsUnknown() || prior.ServicePasswordWOVersion.IsUnknown() {
		return false
	}
	if plan.ServicePasswordWOVersion.IsNull() {
		return false
	}
	return !plan.ServicePasswordWOVersion.Equal(prior.ServicePasswordWOVersion)
}

// servicePasswordValueChanged reports whether the legacy service_password
// value changed between prior state and plan (post-import recovery path).
// Unknown values never count as a change. The WriteOnly
// service_password_wo is always null in state, so it is intentionally not
// compared here: only a version bump rotates it.
func servicePasswordValueChanged(plan, prior windowsServiceModel) bool {
	if plan.ServicePassword.IsUnknown() || prior.ServicePassword.IsUnknown() {
		return false
	}
	return !plan.ServicePassword.Equal(prior.ServicePassword)
}

// effectiveServicePassword returns the plaintext to forward to the
// underlying winclient.ServiceClient at Create / Update time, picking
// whichever of `service_password` (legacy) or `service_password_wo`
// (WriteOnly) the operator set. Returns "" when neither is set, which
// preserves the pre-Tier-3 behaviour (the SCM call interprets an empty
// password as "no password change" depending on context).
//
// The WriteOnly value is null in the plan handed to ApplyResourceChange,
// so it must be read from config (windows_file content_wo precedent).
// The plan value is still consulted as a fallback for callers that bypass
// Config (unit tests driving Plan only).
func effectiveServicePassword(plan, config windowsServiceModel) string {
	if !config.ServicePasswordWO.IsNull() && !config.ServicePasswordWO.IsUnknown() {
		if v := config.ServicePasswordWO.ValueString(); v != "" {
			return v
		}
	}
	if !plan.ServicePasswordWO.IsNull() && !plan.ServicePasswordWO.IsUnknown() {
		if v := plan.ServicePasswordWO.ValueString(); v != "" {
			return v
		}
	}
	if !plan.ServicePassword.IsNull() && !plan.ServicePassword.IsUnknown() {
		return plan.ServicePassword.ValueString()
	}
	if !config.ServicePassword.IsNull() && !config.ServicePassword.IsUnknown() {
		return config.ServicePassword.ValueString()
	}
	return ""
}

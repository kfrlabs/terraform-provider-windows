// Package provider: windows_environment_variable resource implementation.
//
// Manages a single Windows environment variable (machine or user scope) on a
// remote host via SSH + PowerShell using the .NET Microsoft.Win32.Registry
// API (ADR-EV-1). Broadcasts WM_SETTINGCHANGE after every mutation so that
// newly started processes inherit the change without a reboot (ADR-EV-2).
//
// Spec alignment: windows_environment_variable spec v1 (2026-04-26).
package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsEnvVarResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsEnvVarResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsEnvVarResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsEnvVarResource)(nil)
)

// NewWindowsEnvironmentVariableResource is the constructor registered in provider.go.
func NewWindowsEnvironmentVariableResource() resource.Resource {
	return &windowsEnvVarResource{}
}

// windowsEnvVarResource is the TPF resource type for windows_environment_variable.
type windowsEnvVarResource struct {
	client winclient.EnvVarClient
}

// envVarDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Variable operations (registry
// writes plus the WM_SETTINGCHANGE broadcast) issue blocking Win32 calls
// that can stall on an unhealthy host; every CRUD handler bounds its work
// with this default so a stall surfaces a timeout diagnostic instead of
// blocking Terraform indefinitely (issue #150).
const envVarDefaultTimeout = 10 * time.Minute

// ---------------------------------------------------------------------------
// windowsEnvVarModel — Terraform state/plan model
// ---------------------------------------------------------------------------

// windowsEnvVarModel is the Terraform state/plan model for the
// windows_environment_variable resource and its data source counterpart.
//
// The computed id is assembled at Create/Import time as "<scope>:<name>"
// (e.g. "machine:JAVA_HOME"). It is never mutated by Update operations.
type windowsEnvVarModel struct {
	ID             types.String   `tfsdk:"id"`
	Name           types.String   `tfsdk:"name"`
	Value          types.String   `tfsdk:"value"`
	ValueWO        types.String   `tfsdk:"value_wo"`
	ValueWOVersion types.Int64    `tfsdk:"value_wo_version"`
	Scope          types.String   `tfsdk:"scope"`
	Expand         types.Bool     `tfsdk:"expand"`
	Timeouts       timeouts.Value `tfsdk:"timeouts"`
}

// effectiveEnvVarValue resolves the value to write on Create/Update
// (#574): the write-only value (config first, then plan — the plan
// handed to ApplyResourceChange carries null for WriteOnly attributes,
// the certificate effectiveCertificatePFX precedent) wins; isWO
// reports write-only mode, in which state must keep `value` null so
// the secret is never persisted. ok is false when NEITHER source is
// known-set (distinct from an explicitly configured empty string,
// which is valid): callers must fail closed with a diagnostic rather
// than silently writing "" (certificate precedent).
func effectiveEnvVarValue(plan, config windowsEnvVarModel) (value string, isWO bool, ok bool) {
	for _, m := range []windowsEnvVarModel{config, plan} {
		if !m.ValueWO.IsNull() && !m.ValueWO.IsUnknown() {
			return m.ValueWO.ValueString(), true, true
		}
	}
	if plan.Value.IsNull() || plan.Value.IsUnknown() {
		return "", false, false
	}
	return plan.Value.ValueString(), false, true
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

// envVarNameValidator rejects environment variable names that are empty or
// that contain the equals sign character ('=').
type envVarNameValidator struct{}

func (v envVarNameValidator) Description(_ context.Context) string {
	return "environment variable name must be non-empty and must not contain '='"
}

func (v envVarNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v envVarNameValidator) ValidateString(
	_ context.Context,
	req validator.StringRequest,
	resp *validator.StringResponse,
) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if val == "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Environment Variable Name",
			"Environment variable name must not be empty.",
		)
		return
	}
	if strings.ContainsRune(val, '=') {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid Environment Variable Name",
			fmt.Sprintf(
				"Environment variable name %q contains '=', which is the "+
					"key=value delimiter in the Windows environment block and "+
					"is not allowed in variable names.",
				val,
			),
		)
	}
}

// ---------------------------------------------------------------------------
// Schema definition
// ---------------------------------------------------------------------------

// windowsEnvVarSchemaDefinition returns the schema.Schema for the
// windows_environment_variable resource.
func windowsEnvVarSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages a single Windows environment variable " +
			"(`machine` or `user` scope) on a remote host via SSH + PowerShell. " +
			"Uses the .NET `Microsoft.Win32.Registry` API for type-safe `REG_SZ` / " +
			"`REG_EXPAND_SZ` storage and broadcasts `WM_SETTINGCHANGE` after every " +
			"mutation so that newly started processes inherit the change without a reboot.\n\n" +
			"**Scope registry paths:**\n" +
			"- `machine` → `HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment` (requires Local Administrator)\n" +
			"- `user` → `HKCU\\Environment` (no elevation required)\n\n" +
			"**Out of scope:** PATH-like list semantics.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				MarkdownDescription: "Terraform resource ID. Composite string formatted as " +
					"`\"<scope>:<name>\"` (e.g. `\"machine:JAVA_HOME\"`). " +
					"Identical to the import ID format.",
			},
			"name": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					envVarNameValidator{},
				},
				MarkdownDescription: "Windows environment variable name (e.g. `JAVA_HOME`). " +
					"Must be non-empty and must not contain `=`. " +
					"**ForceNew:** changing `name` destroys the old variable and creates a new one.",
			},
			"value": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				MarkdownDescription: "Value of the environment variable, written verbatim to the " +
					"registry. An empty string is valid. For `expand = true`, the value should " +
					"contain `%VAR%` tokens; they are stored as-is and read back unexpanded. " +
					"Exactly one of `value` / `value_wo` must be set. Sensitive: redacted in " +
					"plan/apply output (the value still persists in state — use `value_wo` to " +
					"keep it out of state entirely). State imported by provider versions " +
					"before #664 may already contain the observed value; that history " +
					"cannot be un-leaked — rotate the secret and purge the affected " +
					"state history (including state backups and logs).",
			},
			"value_wo": schema.StringAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				Validators: []validator.String{
					stringvalidator.AlsoRequires(path.MatchRoot("value_wo_version")),
				},
				MarkdownDescription: "Write-only value of the environment variable (TPF v1.14+ WriteOnly). " +
					"The plaintext is never persisted in state — state keeps `value` null in this mode. " +
					"Exactly one of `value` / `value_wo` must be set, and `value_wo` requires " +
					"`value_wo_version`. Rotation requires bumping `value_wo_version`: a changed " +
					"value alone produces no plan diff (WriteOnly values are undetectable " +
					"state-side), while bumping the version rotates the value in place via " +
					"Update with the configured value (no replacement). Changing only the " +
					"write-only value without bumping the version is a no-op.",
			},
			"value_wo_version": schema.Int64Attribute{
				Optional: true,
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
					int64validator.AlsoRequires(path.MatchRoot("value_wo")),
				},
				MarkdownDescription: "Version counter for `value_wo` rotation. Bump to rotate the " +
					"value in place via Update. Conventionally starts at `1`. Changing only " +
					"the write-only value without bumping the version leaves the stored " +
					"value untouched: a changed WriteOnly value alone produces no plan " +
					"diff. After `terraform import` this holds the state-only sentinel " +
					"`0` (never a valid configured value, which must be at least `1`); " +
					"setting `value` — or `value_wo` with a version of at least `1` — " +
					"before the first apply reconciles the imported variable in place.",
			},
			"scope": schema.StringAttribute{
				Required: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.OneOf("machine", "user"),
				},
				MarkdownDescription: "Scope of the environment variable. " +
					"`\"machine\"` targets `HKLM\\\\SYSTEM\\\\CurrentControlSet\\\\Control\\\\Session Manager\\\\Environment` " +
					"(requires **Local Administrator**). " +
					"`\"user\"` targets `HKCU\\\\Environment`. " +
					"**ForceNew:** changing `scope` destroys the old variable and creates a new one.",
			},
			"expand": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				MarkdownDescription: "Controls the registry value kind. " +
					"`false` (default): `REG_SZ` — plain string. " +
					"`true`: `REG_EXPAND_SZ` — Windows expands `%VAR%` tokens for applications. " +
					"Updatable in-place: changing `expand` rewrites the registry kind without replacement.",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to envVarDefaultTimeout
			// so a stalled variable operation surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely (issue #150).
			"timeouts": timeoutsAttribute(ctx, evTimeoutsOpts),
		},
	}
}

// windowsEnvVarConfigValidators returns resource-level ConfigValidators:
// exactly one of value / value_wo must be set (#574).
func windowsEnvVarConfigValidators() []resource.ConfigValidator {
	return []resource.ConfigValidator{
		resourcevalidator.ExactlyOneOf(
			path.MatchRoot("value"),
			path.MatchRoot("value_wo"),
		),
	}
}

// ---------------------------------------------------------------------------
// Metadata / Schema / ConfigValidators
// ---------------------------------------------------------------------------

// evTimeoutsOpts declares which per-operation timeouts the resource exposes.
// The schema and evNullTimeouts both derive from it; keep them together,
// since a null timeouts value whose attribute types disagree with the schema
// is rejected by the framework as a provider type error.
var evTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// evNullTimeouts returns a null timeouts value carrying the schema's attribute
// types. The zero timeouts.Value wraps an object with NO attribute types,
// which the framework rejects on State.Set — the failure mode on import,
// where there is no prior state to copy the value from.
func evNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if evTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if evTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if evTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if evTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// Metadata sets the resource type name ("windows_environment_variable").
func (r *windowsEnvVarResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_environment_variable"
}

// Schema returns the full TPF schema for windows_environment_variable.
func (r *windowsEnvVarResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsEnvVarSchemaDefinition(ctx)
}

// ConfigValidators returns resource-level config validators.
func (r *windowsEnvVarResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return windowsEnvVarConfigValidators()
}

// Configure extracts the shared *winclient.Client from provider data and
// constructs the EnvVarClient.
func (r *windowsEnvVarResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewEnvVarClient(c)
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

// envVarID constructs the composite resource ID "<scope>:<name>" (ADR-EV-4).
func envVarID(scope winclient.EnvVarScope, name string) string {
	return string(scope) + ":" + name
}

// addEnvVarDiag appends a diagnostic from an EnvVarClient error.
func addEnvVarDiag(diags *diag.Diagnostics, op string, err error) {
	var eve *winclient.EnvVarError
	if errors.As(err, &eve) {
		switch eve.Kind {
		case winclient.EnvVarErrorPermission:
			diags.AddError(
				fmt.Sprintf("Permission denied during %s", op),
				fmt.Sprintf("%s. Ensure the SSH credentials have the required privileges "+
					"(Local Administrator required for scope=machine).", eve.Message),
			)
		case winclient.EnvVarErrorInvalidInput:
			diags.AddError(
				fmt.Sprintf("Invalid input during %s", op),
				eve.Message,
			)
		default:
			diags.AddError(
				fmt.Sprintf("Error during windows_environment_variable %s", op),
				eve.Message,
			)
		}
		return
	}
	diags.AddError(
		fmt.Sprintf("Error during windows_environment_variable %s", op),
		err.Error(),
	)
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

// Create creates a new Windows environment variable and sets the resource ID.
func (r *windowsEnvVarResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config windowsEnvVarModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, envVarDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	scope := winclient.EnvVarScope(plan.Scope.ValueString())
	effectiveValue, isWO, valueOK := effectiveEnvVarValue(plan, config)
	if !valueOK {
		resp.Diagnostics.AddError(
			"Missing environment variable value",
			"Exactly one of value / value_wo must be set (the plan-time ExactlyOneOf validator normally enforces this; reaching apply with neither set would silently write an empty value).",
		)
		return
	}
	input := winclient.EnvVarInput{
		Scope:  scope,
		Name:   plan.Name.ValueString(),
		Value:  effectiveValue,
		Expand: plan.Expand.ValueBool(),
	}

	tflog.Debug(ctx, "windows_environment_variable Create", map[string]interface{}{
		"scope": string(scope),
		"name":  input.Name,
	})

	evState, err := r.client.Set(ctx, input)
	if err != nil {
		addEnvVarDiag(&resp.Diagnostics, "Create", err)
		return
	}

	if evState.BroadcastWarning != "" {
		tflog.Warn(ctx, "WM_SETTINGCHANGE broadcast warning after Create", map[string]interface{}{
			"warning": evState.BroadcastWarning,
		})
	}

	model := windowsEnvVarModel{
		ID:             types.StringValue(envVarID(scope, input.Name)),
		Scope:          plan.Scope,
		Name:           plan.Name,
		Expand:         types.BoolValue(evState.Expand),
		ValueWO:        types.StringNull(),
		ValueWOVersion: plan.ValueWOVersion,
		// Preserve the user-configured per-operation timeouts: the remote
		// projection carries only Win32-observed fields, and Set overwrites
		// the full state object.
		Timeouts: plan.Timeouts,
	}
	if isWO {
		// #574: write-only mode must never persist the secret in state.
		model.Value = types.StringNull()
	} else {
		model.Value = types.StringValue(evState.Value)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// Read refreshes Terraform state from the actual Windows environment variable.
//
// Returns (nil, nil) from the client when the variable is absent (EC-4);
// calls resp.State.RemoveResource() to signal drift.
func (r *windowsEnvVarResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsEnvVarModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, envVarDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	id := state.ID.ValueString()
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		// EC-7: malformed state ID.
		resp.Diagnostics.AddError(
			"Malformed resource ID",
			fmt.Sprintf(
				"Resource ID %q is malformed (expected \"<scope>:<name>\"). "+
					"Run 'terraform state rm' on this resource and re-import.",
				id,
			),
		)
		return
	}

	scope := winclient.EnvVarScope(parts[0])
	if scope != winclient.EnvVarScopeMachine && scope != winclient.EnvVarScopeUser {
		resp.Diagnostics.AddError(
			"Malformed resource ID — unknown scope",
			fmt.Sprintf(
				"Resource ID %q has unknown scope %q. "+
					"Run 'terraform state rm' on this resource and re-import.",
				id, parts[0],
			),
		)
		return
	}
	name := parts[1]

	tflog.Debug(ctx, "windows_environment_variable Read", map[string]interface{}{
		"scope": string(scope),
		"name":  name,
	})

	evState, err := r.client.Read(ctx, scope, name)
	if err != nil {
		addEnvVarDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if evState == nil {
		// EC-4: variable deleted out-of-band; remove from state.
		resp.State.RemoveResource(ctx)
		return
	}

	// #574: in write-only mode the observed value must not be written
	// back into state (it would persist the secret and diff forever
	// against the null configured value).
	if state.ValueWOVersion.IsNull() || state.ValueWOVersion.IsUnknown() {
		state.Value = types.StringValue(evState.Value)
	} else {
		state.Value = types.StringNull()
	}
	state.Expand = types.BoolValue(evState.Expand)

	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update applies an in-place update to value and/or expand.
//
// name and scope are ForceNew so they cannot change here.
func (r *windowsEnvVarResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, config windowsEnvVarModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, envVarDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	scope := winclient.EnvVarScope(plan.Scope.ValueString())
	effectiveValue, isWO, valueOK := effectiveEnvVarValue(plan, config)
	if !valueOK {
		resp.Diagnostics.AddError(
			"Missing environment variable value",
			"Exactly one of value / value_wo must be set (the plan-time ExactlyOneOf validator normally enforces this; reaching apply with neither set would silently write an empty value).",
		)
		return
	}
	input := winclient.EnvVarInput{
		Scope:  scope,
		Name:   plan.Name.ValueString(),
		Value:  effectiveValue,
		Expand: plan.Expand.ValueBool(),
	}

	tflog.Debug(ctx, "windows_environment_variable Update", map[string]interface{}{
		"scope": string(scope),
		"name":  input.Name,
	})

	evState, err := r.client.Set(ctx, input)
	if err != nil {
		addEnvVarDiag(&resp.Diagnostics, "Update", err)
		return
	}

	if evState.BroadcastWarning != "" {
		tflog.Warn(ctx, "WM_SETTINGCHANGE broadcast warning after Update", map[string]interface{}{
			"warning": evState.BroadcastWarning,
		})
	}

	if isWO {
		// #574: never persist the write-only secret in state.
		plan.Value = types.StringNull()
		plan.ValueWO = types.StringNull()
	} else {
		plan.Value = types.StringValue(evState.Value)
	}
	plan.Expand = types.BoolValue(evState.Expand)

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete removes the Windows environment variable.
//
// Idempotent via the client: a missing variable is a silent no-op (EC-8).
func (r *windowsEnvVarResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsEnvVarModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, envVarDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	id := state.ID.ValueString()
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		// Malformed state; nothing to delete.
		return
	}

	scope := winclient.EnvVarScope(parts[0])
	name := parts[1]

	tflog.Debug(ctx, "windows_environment_variable Delete", map[string]interface{}{
		"scope": string(scope),
		"name":  name,
	})

	if err := r.client.Delete(ctx, scope, name); err != nil {
		addEnvVarDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ImportState imports a Windows environment variable by its composite ID.
//
// ID format: "<scope>:<name>"  (e.g. "machine:JAVA_HOME" or "user:MY_VAR").
// Splits on the first colon (ADR-EV-4). Returns a Terraform error (not
// RemoveResource) when the variable does not exist (EC-10).
//
// #664: the observed value is NOT persisted in imported state (it may be a
// secret). State instead carries value=null and the state-only sentinel
// value_wo_version=0 — below the configured AtLeast(1) floor, so it is
// never a valid configured value and the first apply always diffs. The
// following Read does not report the observed value as drift either: the
// Read gate (version non-null, including the 0 sentinel) keeps value null
// until the operator configures `value`, or `value_wo` with a version,
// which the first apply then reconciles in place via Update.
func (r *windowsEnvVarResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// #568: bound the import remote calls with the resource default.
	ctx, cancel := context.WithTimeout(ctx, envVarDefaultTimeout)
	defer cancel()

	id := req.ID
	parts := strings.SplitN(id, ":", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		resp.Diagnostics.AddError(
			"Invalid import ID",
			fmt.Sprintf(
				"Import ID must be in the format \"<scope>:<name>\" (e.g. \"machine:JAVA_HOME\"), got %q.",
				id,
			),
		)
		return
	}

	scope := winclient.EnvVarScope(parts[0])
	name := parts[1]

	if scope != winclient.EnvVarScopeMachine && scope != winclient.EnvVarScopeUser {
		resp.Diagnostics.AddError(
			"Invalid import ID — unknown scope",
			fmt.Sprintf("scope must be \"machine\" or \"user\", got %q.", parts[0]),
		)
		return
	}

	if strings.ContainsRune(name, '=') {
		resp.Diagnostics.AddError(
			"Invalid import ID — illegal character in name",
			fmt.Sprintf("Variable name %q contains '=', which is not allowed.", name),
		)
		return
	}

	tflog.Debug(ctx, "windows_environment_variable ImportState", map[string]interface{}{
		"scope": string(scope),
		"name":  name,
	})

	evState, err := r.client.Read(ctx, scope, name)
	if err != nil {
		addEnvVarDiag(&resp.Diagnostics, "ImportState", err)
		return
	}
	if evState == nil {
		// EC-10: import for a non-existent variable returns an error (not RemoveResource).
		resp.Diagnostics.AddError(
			"Import failed: variable not found",
			fmt.Sprintf(
				"Environment variable %q (scope=%q) does not exist on the target host. "+
					"Verify the scope and name, or use config+apply to create it.",
				name, string(scope),
			),
		)
		return
	}

	// #664: never persist the observed value in imported state. value stays
	// null and value_wo_version carries the state-only sentinel 0 (below
	// the configured AtLeast(1) floor): the first apply — with `value`, or
	// `value_wo` plus a version >= 1 — therefore always diffs and
	// reconciles the variable in place, with no delete/blank/replace.
	resp.Diagnostics.AddWarning(
		"Imported environment variable value not stored in state",
		fmt.Sprintf(
			"The observed value of %q (scope=%q) was NOT stored in state, so the imported secret is not persisted by this import. "+
				"Before the next apply, set `value`, or set `value_wo` together with `value_wo_version` (>= 1). "+
				"The first apply reconciles the variable in place (no delete, blanking, or replacement).",
			name, string(scope),
		),
	)

	model := windowsEnvVarModel{
		ID:             types.StringValue(envVarID(scope, name)),
		Scope:          types.StringValue(string(scope)),
		Name:           types.StringValue(name),
		Value:          types.StringNull(),
		ValueWO:        types.StringNull(),
		ValueWOVersion: types.Int64Value(0),
		Expand:         types.BoolValue(evState.Expand),
		// Import starts from no prior state: use a schema-typed null (a
		// zero timeouts.Value without attribute types would be rejected).
		Timeouts: evNullTimeouts(),
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

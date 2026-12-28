// Package provider: windows_dsc_resource resource implementation.
//
// This file contains the TPF schema, model and full CRUD handlers for the
// windows_dsc_resource generic DSC gateway. All SSH interaction is delegated
// to winclient.DSCResourceClient (internal/winclient).
//
// Spec alignment: issue #293 (windows_dsc_resource, resource only, no data
// source in v1).
// Framework:       terraform-plugin-framework v1.19.0.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/dynamicvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// Framework interface assertions.
var (
	_ resource.Resource                     = (*windowsDSCResourceResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsDSCResourceResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsDSCResourceResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsDSCResourceResource)(nil)
)

// NewWindowsDSCResource is the constructor registered in provider.go.
func NewWindowsDSCResource() resource.Resource { return &windowsDSCResourceResource{} }

// windowsDSCResourceResource is the TPF resource type for
// windows_dsc_resource.
type windowsDSCResourceResource struct {
	dsc winclient.WindowsDSCResourceClient
}

// dscDefaultTimeout bounds create/update/delete, which run Test/Set/Get
// round trips and may compile MOFs on slow hosts. Read only runs Test/Get
// and defaults to dscDefaultReadTimeout.
const (
	dscDefaultTimeout     = 30 * time.Minute
	dscDefaultReadTimeout = 10 * time.Minute
)

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsDSCResourceModel is the Terraform state/plan model for
// windows_dsc_resource. Every tfsdk tag matches an attribute key in
// windowsDSCResourceSchemaDefinition.
type windowsDSCResourceModel struct {
	ID                        types.String   `tfsdk:"id"`
	ModuleName                types.String   `tfsdk:"module_name"`
	ModuleVersion             types.String   `tfsdk:"module_version"`
	ResolvedModuleVersion     types.String   `tfsdk:"resolved_module_version"`
	ResourceName              types.String   `tfsdk:"resource_name"`
	Properties                types.Dynamic  `tfsdk:"properties"`
	CredentialPropertiesWO    types.Map      `tfsdk:"credential_properties_wo"`
	CredentialPropertiesWOVer types.Int64    `tfsdk:"credential_properties_wo_version"`
	PropertiesWO              types.Map      `tfsdk:"properties_wo"`
	PropertiesWOList          types.Map      `tfsdk:"properties_wo_list"`
	PropertiesWOInt           types.Map      `tfsdk:"properties_wo_int"`
	PropertiesWOIntList       types.Map      `tfsdk:"properties_wo_int_list"`
	PropertiesWOBool          types.Map      `tfsdk:"properties_wo_bool"`
	PropertiesWOBoolList      types.Map      `tfsdk:"properties_wo_bool_list"`
	PropertiesWOObject        types.Dynamic  `tfsdk:"properties_wo_object"`
	PropertiesWOVersion       types.Int64    `tfsdk:"properties_wo_version"`
	DestroyProperties         types.Dynamic  `tfsdk:"destroy_properties"`
	InDesiredState            types.Bool     `tfsdk:"in_desired_state"`
	CurrentStateJSON          types.String   `tfsdk:"current_state_json"`
	RebootRequired            types.Bool     `tfsdk:"reboot_required"`
	Timeouts                  timeouts.Value `tfsdk:"timeouts"`
}

// dscCredentialModel is one entry of credential_properties_wo: the map key
// is the DSC property name, the value carries the PSCredential material.
type dscCredentialModel struct {
	Username types.String `tfsdk:"username"`
	Password types.String `tfsdk:"password"`
}

// ---------------------------------------------------------------------------
// Metadata / Schema / Configure
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsDSCResourceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dsc_resource"
}

// Schema returns the complete TPF schema for windows_dsc_resource.
func (r *windowsDSCResourceResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsDSCResourceSchemaDefinition(ctx)
}

// windowsDSCResourceSchemaDefinition returns the complete TPF schema for
// the windows_dsc_resource resource.
func windowsDSCResourceSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages one instance of any Windows DSC resource on a remote host " +
			"via `Invoke-DscResource` (`Test`/`Set`/`Get`) over SSH and PowerShell.\n\n" +
			"Every operation first checks the Local Configuration Manager and fails closed with " +
			"`lcm_conflict` when the node uses Pull refresh mode or reports a busy/pending LCM state. " +
			"The provider never changes LCM settings.\n\n" +
			"Convergence is Test-driven: `Set` runs only on drift and a follow-up `Test` verifies it " +
			"(`not_converged` otherwise). `in_desired_state` reports the last `Test` outcome. " +
			"Delete applies `destroy_properties` when configured (full replacement, e.g. `Ensure = \"Absent\"`), " +
			"and is state-only otherwise.\n\n" +
			"`Test` runs inside the DSC engine on the target, not in the provider's session: " +
			"a resource whose `Test` depends on the engine host's own process environment can report " +
			"false indefinitely even when the machine state is correct. The inbox `Environment` resource " +
			"is one such case (its `Test` requires the variable in the engine host's process, which a " +
			"long-running host predating the variable never has), so `windows_dsc_resource` managing plain " +
			"environment variables shows a perpetual `in_desired_state = false -> true` diff with a no-op " +
			"`Set` on every apply. Prefer `windows_environment_variable` for plain variables; it reads " +
			"machine state directly and converges.\n\n" +
			"Secret values are supplied write-only by value shape (issue #689): `properties_wo` " +
			"(string), `properties_wo_list` (string[]), `properties_wo_int` / `properties_wo_int_list` " +
			"(integers), `properties_wo_bool` / `properties_wo_bool_list` (bools) and " +
			"`properties_wo_object` (embedded instances), all guarded by the shared " +
			"`properties_wo_version` counter and never persisted in state or plan. Secret-sounding " +
			"names in plain `properties` warn at plan (any nesting depth, any type) and are dropped " +
			"from `current_state_json` for every schema type. There is no write-only channel at " +
			"destroy time: secret-sounding keys in `destroy_properties` are refused at plan.\n\n" +
			"Import is not supported: a generic gateway cannot reconstruct the original property " +
			"authorship from live state. Write configuration matching the live state and let the first " +
			"apply adopt it (no-op when already in the desired state).\n\n" +
			"Windows PowerShell 5.1 only (`Invoke-DscResource`, DSC 1.1): PowerShell 7 / DSCv3 is not supported.",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier: `<module>|<resource>|<sha256 hex of the canonical key-properties JSON>`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"module_name": schema.StringAttribute{
				Required:    true,
				Description: "DSC module name (for example `PSDesiredStateConfiguration`). ForceNew.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"module_version": schema.StringAttribute{
				Optional:    true,
				Description: "Exact DSC module version to use. When unset, the highest installed version is used and reported in `resolved_module_version`. ForceNew.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"resolved_module_version": schema.StringAttribute{
				Computed:    true,
				Description: "Module version the last operation ran against: the pinned `module_version`, or the highest installed version.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"resource_name": schema.StringAttribute{
				Required:    true,
				Description: "DSC resource name within the module (for example `Environment`). ForceNew.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"properties": schema.DynamicAttribute{
				Required: true,
				MarkdownDescription: "Desired DSC resource properties as an object (for example " +
					"`{ Ensure = \"Present\", Name = \"FOO\", Value = \"bar\" }`). Property names are " +
					"case-insensitive and validated against the live `Get-DscResource` schema on every " +
					"operation; values are coerced pure-Go (string/int/bool/list/one-level objects, " +
					"ValueMap-enforced). PSCredential properties must NOT appear here: pass them through " +
					"`credential_properties_wo` instead. Secret properties should pass through the " +
					"write-only channel matching their type (`properties_wo`, `properties_wo_list`, " +
					"`properties_wo_int`, `properties_wo_int_list`, `properties_wo_bool`, " +
					"`properties_wo_bool_list`, `properties_wo_object`) instead so their values never " +
					"persist in state or plan.",
			},
			"credential_properties_wo": schema.MapNestedAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"username": schema.StringAttribute{
							Required:  true,
							WriteOnly: true,
							Description: "Credential user name for this DSC property. " +
								"Must not contain carriage return or line feed characters.",
							Validators: []validator.String{
								secretNoLineBreakValidator{},
							},
						},
						"password": schema.StringAttribute{
							Required:  true,
							Sensitive: true,
							WriteOnly: true,
							Description: "Credential password for this DSC property. " +
								"Must not contain carriage return or line feed characters.",
							Validators: []validator.String{
								secretNoLineBreakValidator{},
							},
						},
					},
				},
				MarkdownDescription: "PSCredential property values keyed by DSC property name. " +
					"Write-only: the map key is the property name and each value carries `username` plus " +
					"the secret `password`, which travels to the host on stdin and is never persisted in " +
					"state. Rotation is marked with `credential_properties_wo_version`: changing only the " +
					"map without bumping the version is a no-op for converge decisions that need no new " +
					"credential, while DSC `Set` calls always forward the configured values. " +
					"At destroy time no credential is available (WriteOnly values do not survive to the " +
					"destroy plan): destroying a credential-bearing resource whose destroy configuration " +
					"still requires the credential fails closed.",
				Validators: []validator.Map{
					// A credential map without its version marker is a no-op
					// rotation signal (windows_service precedent).
					mapvalidator.AlsoRequires(path.MatchRoot("credential_properties_wo_version")),
				},
			},
			"credential_properties_wo_version": schema.Int64Attribute{
				Optional: true,
				MarkdownDescription: "Version counter for `credential_properties_wo` rotation. " +
					"Conventionally starts at 1. Changing only the credential map without changing " +
					"this version leaves converge decisions that need no new credential untouched.",
				Description: "Version counter for credential_properties_wo rotation. " +
					"Conventionally starts at 1.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
			"properties_wo": schema.MapAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for string-typed DSC properties (secrets) keyed by " +
					"DSC property name. Values travel to the host on stdin and are never stored in state " +
					"or plan, and Get output under these names is redacted from `current_state_json`. " +
					"Rotation requires bumping `properties_wo_version`: a changed value alone produces " +
					"no plan diff (WriteOnly values are undetectable state-side), while bumping the " +
					"version re-applies `Set` with the configured values. Only exact string-typed " +
					"properties are accepted here: PSCredential properties belong in " +
					"`credential_properties_wo`; string[]-typed secret properties use " +
					"`properties_wo_list`, integer secrets use `properties_wo_int` / " +
					"`properties_wo_int_list`, bool secrets use `properties_wo_bool` / " +
					"`properties_wo_bool_list`, and embedded-instance secrets use " +
					"`properties_wo_object`. At destroy time no write-only value is " +
					"available (see `destroy_properties`). Do not use a write-only property as the " +
					"resource's sole identity (Key) property: write-only values never feed the ID " +
					"hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for string-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					// A properties_wo map without its version marker is a no-op
					// rotation signal (credential_properties_wo precedent).
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_list": schema.MapAttribute{
				ElementType: types.ListType{ElemType: types.StringType},
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for string[]-typed DSC properties (secrets) keyed by " +
					"DSC property name; each value is a list of strings. Values travel to the host on stdin " +
					"and are never stored in state or plan, and Get output under these names is redacted " +
					"from `current_state_json`. Rotation shares the `properties_wo_version` counter with " +
					"`properties_wo`: a changed value alone produces no plan diff (WriteOnly values are " +
					"undetectable state-side), while bumping the version re-applies `Set` with the " +
					"configured values. Only exact string[]-typed properties are accepted here: " +
					"PSCredential properties belong in `credential_properties_wo`, exact string-typed " +
					"secret properties use `properties_wo`, integer and bool secrets use the typed " +
					"`properties_wo_int` / `properties_wo_bool` channels (and their list forms), and " +
					"embedded-instance secrets use `properties_wo_object`. " +
					"At destroy time no write-only value is available (see `destroy_properties`). Do not " +
					"use a write-only property as the resource's sole identity (Key) property: write-only " +
					"values never feed the ID hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for string[]-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					// A properties_wo_list map without its version marker is a no-op
					// rotation signal (properties_wo precedent).
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_int": schema.MapAttribute{
				ElementType: types.Int64Type,
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for integer-typed DSC properties (secrets) keyed by " +
					"DSC property name (issue #689). Values travel to the host on stdin and are never stored " +
					"in state or plan, and Get output under these names is redacted from " +
					"`current_state_json`. Rotation shares the `properties_wo_version` counter with the " +
					"other `properties_wo*` channels. Only integer scalar properties are accepted here: " +
					"integer[]-typed secrets use `properties_wo_int_list`, string secrets use " +
					"`properties_wo`, and PSCredential properties belong in `credential_properties_wo`. " +
					"At destroy time no write-only value is available (see `destroy_properties`). Do not " +
					"use a write-only property as the resource's sole identity (Key) property: write-only " +
					"values never feed the ID hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for integer-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_int_list": schema.MapAttribute{
				ElementType: types.ListType{ElemType: types.Int64Type},
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for integer[]-typed DSC properties (secrets) keyed by " +
					"DSC property name; each value is a list of integers (issue #689). Values travel to the " +
					"host on stdin and are never stored in state or plan, and Get output under these names " +
					"is redacted from `current_state_json`. Rotation shares the `properties_wo_version` " +
					"counter with the other `properties_wo*` channels. Only integer[]-typed properties " +
					"are accepted here: exact integer secrets use `properties_wo_int`. At destroy time no " +
					"write-only value is available (see `destroy_properties`). Do not use a write-only " +
					"property as the resource's sole identity (Key) property: write-only values never " +
					"feed the ID hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for integer[]-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_bool": schema.MapAttribute{
				ElementType: types.BoolType,
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for bool-typed DSC properties (secrets) keyed by DSC " +
					"property name (issue #689). Values travel to the host on stdin and are never stored " +
					"in state or plan, and Get output under these names is redacted from " +
					"`current_state_json`. Rotation shares the `properties_wo_version` counter with the " +
					"other `properties_wo*` channels. Only bool-typed properties are accepted here: " +
					"bool[]-typed secrets use `properties_wo_bool_list`. At destroy time no write-only " +
					"value is available (see `destroy_properties`). Do not use a write-only property as " +
					"the resource's sole identity (Key) property: write-only values never feed the ID " +
					"hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for bool-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_bool_list": schema.MapAttribute{
				ElementType: types.ListType{ElemType: types.BoolType},
				Optional:    true,
				Sensitive:   true,
				WriteOnly:   true,
				MarkdownDescription: "Write-only values for bool[]-typed DSC properties (secrets) keyed by DSC " +
					"property name; each value is a list of bools (issue #689). Values travel to the host " +
					"on stdin and are never stored in state or plan, and Get output under these names is " +
					"redacted from `current_state_json`. Rotation shares the `properties_wo_version` " +
					"counter with the other `properties_wo*` channels. Only bool[]-typed properties are " +
					"accepted here: exact bool secrets use `properties_wo_bool`. At destroy time no " +
					"value is available (see `destroy_properties`). Do not use a write-only property as " +
					"the resource's sole identity (Key) property: write-only values never feed the ID " +
					"hash, so two instances differing only there would collide.",
				Description: "Write-only secret values for bool[]-typed DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Map{
					mapvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_object": schema.DynamicAttribute{
				Optional:  true,
				Sensitive: true,
				WriteOnly: true,
				MarkdownDescription: "Write-only values for embedded-instance DSC properties (secrets) keyed by " +
					"DSC property name (issue #689): an object mapping each property name to an embedded " +
					"instance (an object with scalar or scalar-array values), or — for embedded-array " +
					"properties — to a list of such objects. Values are coerced and validated pure-Go " +
					"against the live schema, travel to the host on stdin and are never stored in state " +
					"or plan, and Get output under these names (including nested secret-sounding keys) " +
					"is redacted from `current_state_json`. Rotation shares the `properties_wo_version` " +
					"counter with the other `properties_wo*` channels. Only embedded-instance schema " +
					"types are accepted here: scalar and scalar-array secrets use the typed " +
					"`properties_wo*` channels and PSCredential properties belong in " +
					"`credential_properties_wo`. At destroy time no write-only value is available (see " +
					"`destroy_properties`). Do not use a write-only property as the resource's sole " +
					"identity (Key) property: write-only values never feed the ID hash, so two instances " +
					"differing only there would collide.",
				Description: "Write-only secret values for embedded-instance DSC properties, keyed by property name. " +
					"Never stored in state or plan; rotation requires bumping properties_wo_version.",
				Validators: []validator.Dynamic{
					dynamicvalidator.AlsoRequires(path.MatchRoot("properties_wo_version")),
				},
			},
			"properties_wo_version": schema.Int64Attribute{
				Optional: true,
				MarkdownDescription: "Version counter for every `properties_wo*` channel (`properties_wo`, " +
					"`properties_wo_list`, `properties_wo_int`, `properties_wo_int_list`, " +
					"`properties_wo_bool`, `properties_wo_bool_list`, `properties_wo_object`) rotation. " +
					"Conventionally starts at 1. Changing only a write-only value without changing " +
					"this version leaves converge decisions that need no new secret untouched.",
				Description: "Version counter for all properties_wo* channels rotation. " +
					"Conventionally starts at 1.",
				Validators: []validator.Int64{
					int64validator.AtLeast(1),
				},
			},
			"destroy_properties": schema.DynamicAttribute{
				Optional: true,
				MarkdownDescription: "Absent-state properties applied with `Set` on destroy " +
					"(full replacement, for example `{ Ensure = \"Absent\", Name = \"FOO\" }`). " +
					"When unset, destroy is state-only and makes no remote call. Credential-typed " +
					"values cannot be supplied at destroy time (see `credential_properties_wo`). " +
					"Secret-sounding keys are REFUSED at plan (issue #689): there is no write-only " +
					"channel at destroy time and `destroy_properties` persists in state, so a " +
					"secret-sounding key at any nesting depth or of any type fails validation " +
					"instead of being stored in plaintext. Remove the secret-sounding property from " +
					"the destroy configuration, or clean up the instance out-of-band and remove it " +
					"from state with `terraform state rm`.",
			},
			"in_desired_state": schema.BoolAttribute{
				Computed: true,
				Description: "Outcome of the last `Test-DscConfiguration`-equivalent `Invoke-DscResource -Method Test` " +
					"call: true when the host reports the desired state. Always planned as true so a failed " +
					"Test produces an update plan that re-converges on apply.",
				PlanModifiers: []planmodifier.Bool{
					dscInDesiredStateModifier{},
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			"current_state_json": schema.StringAttribute{
				Computed: true,
				Description: "Redacted `Invoke-DscResource -Method Get` output as canonical JSON " +
					"(credential, write-only `properties_wo*`, and secret-sounding property values of " +
					"every type at every nesting depth dropped — the name-based heuristic does not " +
					"cover innocuous property names, which rely on recorded write-only names — " +
					"nulls omitted, schema-declared properties only). " +
					"Informational only: never produces drift.",
				PlanModifiers: []planmodifier.String{
					dscCurrentStateUnknownOnUpdateModifier{},
				},
			},
			"reboot_required": schema.BoolAttribute{
				Computed: true,
				Description: "Whether the last converge reported RebootRequired. Advisory only: " +
					"the provider schedules no reboot (warns instead).",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.UseStateForUnknown(),
				},
			},
			// Per-operation timeouts. Create/Update/Delete run Test/Set/Get
			// round trips (30m defaults); Read only runs Test/Get (10m).
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// ConfigValidators returns the resource-level config validators: the
// secret-sounding plain property name warning (issue #567).
func (r *windowsDSCResourceResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{dscSecretNameConfigValidator{}}
}

// dscSecretNameConfigValidator flags secret-sounding keys in plain
// `properties` and `destroy_properties` at any nesting depth and of any
// value type (the shared winclient.DSCSecretLikeName matcher, issues
// #567/#660/#689). The check is name-only — no DSC schema is known at
// plan time — so false positives (for example a boolean
// PasswordNeverExpires) are possible and the diagnostics say so.
// `properties` findings WARN (a write-only channel exists for every
// shape since #689, and innocuous names must stay usable);
// `destroy_properties` findings are ERRORS — refused at plan — because
// there is no write-only channel at destroy time and the values would
// persist in plaintext state. Unknown or null dynamic values skip the
// check for that attribute; values unknown at plan but resolved by
// apply are re-checked in Create/Update (properties warning) and
// Create/Update/Delete (destroy refusal).
type dscSecretNameConfigValidator struct{}

func (v dscSecretNameConfigValidator) Description(_ context.Context) string {
	return "Warns on secret-sounding keys in windows_dsc_resource properties at any depth, and refuses secret-sounding keys in destroy_properties at plan (no write-only channel exists at destroy time)."
}

func (v dscSecretNameConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v dscSecretNameConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg windowsDSCResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if paths := dscSecretPathsFromDynamic(cfg.Properties); len(paths) > 0 {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("properties"),
			"Secret-sounding DSC property names in properties",
			"Properties "+strings.Join(paths, ", ")+" look like they may hold secrets. Values in `properties` persist in state and plan: move each secret to the write-only channel matching its type — `properties_wo` (string), `properties_wo_list` (string[]), `properties_wo_int` / `properties_wo_int_list` (integers), `properties_wo_bool` / `properties_wo_bool_list` (bools), `properties_wo_object` (embedded instances), all sharing `properties_wo_version`; PSCredential properties belong in `credential_properties_wo`. If a named property is not sensitive, this warning can be ignored.",
		)
	}
	if paths := dscSecretPathsFromDynamic(cfg.DestroyProperties); len(paths) > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("destroy_properties"),
			"Secret-sounding DSC property names in destroy_properties are refused",
			"Destroy properties "+strings.Join(paths, ", ")+" look like they may hold secrets. There is no write-only channel at destroy time: `credential_properties_wo` and every `properties_wo*` value are unavailable during destroy, and `destroy_properties` persists in state, plan and history. Refusing at plan instead of persisting the secret in plaintext (issue #689). Remove the secret-sounding properties from the destroy configuration (an absent-state destroy usually needs only key properties such as Ensure), or clean up the instance out-of-band and remove it from state with `terraform state rm`. If a named property is not sensitive, remove it from `destroy_properties` anyway or use the out-of-band cleanup path — the refusal is name-based and cannot be bypassed.",
		)
	}
}

// dscSuspiciousPropertyNames returns the sorted top-level keys of a DSC
// dynamic object value whose names sound like secrets, via the shared
// winclient.DSCSecretLikeName matcher (issues #567/#660). Null, unknown,
// non-object and undecodable values yield no names (the check is skipped
// for that attribute).
func dscSuspiciousPropertyNames(ctx context.Context, dv types.Dynamic) []string {
	if dv.IsNull() || dv.IsUnknown() {
		return nil
	}
	uv := dv.UnderlyingValue()
	if uv == nil {
		return nil
	}
	obj, ok := uv.(types.Object)
	if !ok || obj.IsUnknown() || obj.IsNull() {
		return nil
	}
	var names []string
	for name := range obj.AttributeTypes(ctx) {
		// Single shared matcher (issue #660): the same helper backs the
		// winclient heuristic redaction — never reimplement the loop here.
		if winclient.DSCSecretLikeName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// dscSecretPathsFromDynamic returns the sorted dotted paths of every
// secret-sounding key in a dynamic DSC properties value, at any depth
// and inside objects nested in lists/sets/tuples/maps (issue #689). The
// scan is name-only (no schema at plan time) and skips unknown/null
// subtrees, so a value unknown at plan never produces a finding here —
// the apply-time guards in Create/Update/Delete re-check resolved
// values. Only key paths are returned, never values.
func dscSecretPathsFromDynamic(dv types.Dynamic) []string {
	if dv.IsNull() || dv.IsUnknown() {
		return nil
	}
	uv := dv.UnderlyingValue()
	if uv == nil {
		return nil
	}
	found := make(map[string]bool)
	dscSecretPathsWalkValue(uv, "", found)
	if len(found) == 0 {
		return nil
	}
	paths := make([]string, 0, len(found))
	for path := range found {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// dscSecretPathsWalkValue is the recursive worker for
// dscSecretPathsFromDynamic over framework attribute values.
func dscSecretPathsWalkValue(v attr.Value, prefix string, found map[string]bool) {
	if v == nil || v.IsNull() || v.IsUnknown() {
		return
	}
	switch node := v.(type) {
	case types.Object:
		for name, elem := range node.Attributes() {
			if elem.IsNull() {
				continue // unset: coercion drops nulls, nothing persists
			}
			path := joinDSCSecretPath(prefix, name)
			if winclient.DSCSecretLikeName(name) {
				found[path] = true
			}
			dscSecretPathsWalkValue(elem, path, found)
		}
	case types.Map:
		for name, elem := range node.Elements() {
			if elem.IsNull() {
				continue // unset: coercion drops nulls, nothing persists
			}
			path := joinDSCSecretPath(prefix, name)
			if winclient.DSCSecretLikeName(name) {
				found[path] = true
			}
			dscSecretPathsWalkValue(elem, path, found)
		}
	case types.List:
		for _, elem := range node.Elements() {
			dscSecretPathsWalkValue(elem, prefix, found)
		}
	case types.Set:
		for _, elem := range node.Elements() {
			dscSecretPathsWalkValue(elem, prefix, found)
		}
	case types.Tuple:
		for _, elem := range node.Elements() {
			dscSecretPathsWalkValue(elem, prefix, found)
		}
	}
}

// joinDSCSecretPath joins a secret-key path prefix and key name.
func joinDSCSecretPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// dscDynamicHasUnknown reports whether a dynamic value (or anything
// nested inside it) is unknown. Create/Update use it to re-warn about
// secret-sounding plain properties that were unknown when the plan-time
// validator ran (issue #689 residual path).
func dscDynamicHasUnknown(dv types.Dynamic) bool {
	if dv.IsUnknown() {
		return true
	}
	if dv.IsNull() {
		return false
	}
	uv := dv.UnderlyingValue()
	if uv == nil {
		return false
	}
	return dscValueHasUnknown(uv)
}

// dscValueHasUnknown is the recursive worker for dscDynamicHasUnknown.
func dscValueHasUnknown(v attr.Value) bool {
	if v == nil || v.IsNull() {
		return false
	}
	if v.IsUnknown() {
		return true
	}
	switch node := v.(type) {
	case types.Object:
		for _, elem := range node.Attributes() {
			if dscValueHasUnknown(elem) {
				return true
			}
		}
	case types.Map:
		for _, elem := range node.Elements() {
			if dscValueHasUnknown(elem) {
				return true
			}
		}
	case types.List:
		for _, elem := range node.Elements() {
			if dscValueHasUnknown(elem) {
				return true
			}
		}
	case types.Set:
		for _, elem := range node.Elements() {
			if dscValueHasUnknown(elem) {
				return true
			}
		}
	case types.Tuple:
		for _, elem := range node.Elements() {
			if dscValueHasUnknown(elem) {
				return true
			}
		}
	}
	return false
}

// Configure extracts the shared winclient.Client from provider config.
func (r *windowsDSCResourceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.dsc = winclient.NewDSCResourceClient(c)
}

// -----------------------------------------------------------------------------
// ImportState — unsupported by design
// ---------------------------------------------------------------------------

// ImportState always fails: a generic gateway cannot reconstruct the
// original property authorship (key selection, credential bindings, destroy
// intent) from live host state. The diagnostic guides the operator to write
// configuration matching the live state and let the first apply adopt it.
func (r *windowsDSCResourceResource) ImportState(_ context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.AddError(
		"Import is not supported for windows_dsc_resource",
		"windows_dsc_resource cannot be imported: the gateway cannot reconstruct the configured "+
			"property set, credential bindings or destroy intent from live host state.\n\n"+
			"To adopt an existing DSC configuration, write a windows_dsc_resource block whose "+
			"module_name, resource_name and properties match the live state, then apply: when the "+
			"host already reports the desired state the first converge is a no-op Test and the "+
			"resource is adopted into state.",
	)
}

// -----------------------------------------------------------------------------
// CRUD
// ---------------------------------------------------------------------------

// Create converges the target to the desired state and persists the observed
// outcome.
func (r *windowsDSCResourceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan, config windowsDSCResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, dscDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_dsc_resource Create", map[string]interface{}{
		"module":   plan.ModuleName.ValueString(),
		"resource": plan.ResourceName.ValueString(),
	})

	input, diags := dscEnsureInputFromPlan(ctx, plan, config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Record the write-only property NAMES (never values) before any host
	// call: a private-state failure aborts fail-loud with no host change
	// (eventlog snapshot-capture posture, issue #567 review).
	if resp.Private != nil {
		resp.Diagnostics.Append(dscStoreWOPropNames(ctx, resp.Private.SetKey, dscAllWOPropNames(input))...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	result, err := r.dsc.Ensure(ctx, input)
	if err != nil {
		addDSCDiag(&resp.Diagnostics, "Create windows_dsc_resource failed", err)
		return
	}

	final, diags := dscModelFromResult(plan, result)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if result.RebootRequired {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("reboot_required"),
			"DSC resource reports a reboot is required",
			"The converge of DSC resource \""+plan.ResourceName.ValueString()+"\" (module \""+
				plan.ModuleName.ValueString()+"\") reported RebootRequired. windows_dsc_resource "+
				"never reboots the node: reboot the host out-of-band when the pending reboot matters.",
		)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Read refreshes the observed state without changing the host (Test plus
// Get, never Set). A module or resource gone from the host drops the
// Terraform resource from state.
func (r *windowsDSCResourceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsDSCResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, dscDefaultReadTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_dsc_resource Read", map[string]interface{}{
		"module":   state.ModuleName.ValueString(),
		"resource": state.ResourceName.ValueString(),
	})

	props, diags := dscDynamicToGo(ctx, state.Properties, path.Root("properties"))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// WriteOnly credentials and write-only string secrets do not survive
	// to refresh: Read runs without their values. A missing_property
	// outcome therefore means a mandatory credential (or mandatory
	// properties_wo string) is unavailable at refresh time — keep the prior
	// observed state, mark the resource not-verified (the always-true plan
	// modifier turns this into an update plan that re-converges with the
	// configured write-only values on apply) and warn, instead of failing
	// every plan. The properties_wo NAMES recorded in provider private
	// state at the last apply still let the winclient drop those values
	// from the refreshed current_state_json.
	var woNames []string
	if req.Private != nil {
		woNames = dscWOPropNamesFromPrivate(ctx, req.Private.GetKey)
	}
	input := winclient.DSCEnsureInput{
		ModuleName:          state.ModuleName.ValueString(),
		ModuleVersion:       state.ModuleVersion.ValueString(),
		ResourceName:        state.ResourceName.ValueString(),
		Properties:          props,
		Credentials:         map[string]winclient.DSCredential{},
		SecretPropertyNames: woNames,
	}
	result, err := r.dsc.Read(ctx, input)
	if err != nil {
		if winclient.IsDSCResourceError(err, winclient.DSCResourceErrorModuleNotFound) ||
			winclient.IsDSCResourceError(err, winclient.DSCResourceErrorResourceNotFound) {
			// Module or resource gone from the host.
			resp.State.RemoveResource(ctx)
			return
		}
		if winclient.IsDSCResourceError(err, winclient.DSCResourceErrorMissingProperty) {
			state.InDesiredState = types.BoolValue(false)
			resp.Diagnostics.AddAttributeWarning(
				path.Root("in_desired_state"),
				"DSC state could not be verified without credentials",
				"The refresh Test of DSC resource \""+state.ResourceName.ValueString()+"\" (module \""+
					state.ModuleName.ValueString()+"\") needs a mandatory PSCredential or write-only "+
					"secret that is WriteOnly and therefore unavailable at refresh time. The prior observed "+
					"state is kept and the next apply re-converges with the configured "+
					"write-only values (credential_properties_wo / properties_wo*).",
			)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
		addDSCDiag(&resp.Diagnostics, "Read windows_dsc_resource failed", err)
		return
	}
	if result == nil {
		// Defensive fallback: the live Read path never returns (nil, nil)
		// (gone module/resource arrives as a typed error handled above).
		resp.State.RemoveResource(ctx)
		return
	}

	final, diags := dscModelFromResult(state, result)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
	if resp.Private != nil {
		// Carry the recorded names forward (the framework copies private
		// state automatically; re-setting keeps manually built responses
		// in unit tests consistent too). Diagnostics surface (never
		// swallowed, issue #567 review); Read mutates no host state, so
		// there is nothing to abort before.
		resp.Diagnostics.Append(dscStoreWOPropNames(ctx, resp.Private.SetKey, woNames)...)
	}
}

// Update re-converges the target to the desired state.
func (r *windowsDSCResourceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior, config windowsDSCResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if !req.Config.Raw.IsNull() {
		resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	}
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, dscDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_dsc_resource Update", map[string]interface{}{
		"module":   plan.ModuleName.ValueString(),
		"resource": plan.ResourceName.ValueString(),
	})

	input, diags := dscEnsureInputFromPlan(ctx, plan, config)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Prior write-only names recorded at the previous apply (issue #660
	// review): reading them through the same tolerant decode helper as
	// refresh. They are forwarded to the winclient as SecretPropertyNames
	// so the removal apply itself exact-name-redacts a just-removed
	// write-only property in the echoed current_state_json (the ID hash
	// is unaffected: it only excludes names present in the write-only
	// maps). Private state is pruned to the current names after a
	// successful converge (issue #689, C4), so a removed name stops
	// being exact-name-redacted from the next refresh on.
	var priorNames []string
	if req.Private != nil {
		priorNames = dscWOPropNamesFromPrivate(ctx, req.Private.GetKey)
	}
	input.SecretPropertyNames = priorNames

	// Record the write-only property NAMES (never values) before any host
	// call: a private-state failure aborts fail-loud with no host change
	// (eventlog snapshot-capture posture, issue #567 review). The pre-store
	// is the prior/current UNION so a failed apply (prior state retained)
	// still redacts on later refreshes; the post-success store below
	// prunes it to the current names only.
	if resp.Private != nil {
		names := dscWOPropNamesUnion(priorNames, dscAllWOPropNames(input))
		resp.Diagnostics.Append(dscStoreWOPropNames(ctx, resp.Private.SetKey, names)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	result, err := r.dsc.Ensure(ctx, input)
	if err != nil {
		addDSCDiag(&resp.Diagnostics, "Update windows_dsc_resource failed", err)
		return
	}

	final, diags := dscModelFromResult(plan, result)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Prune private WO names to those still present in config (issue
	// #689, C4): the removal apply above already forwarded the prior
	// names for this run's redaction, and the heuristic covers
	// secret-sounding names on refresh, so names no longer supplied
	// write-only must not stay recorded forever (permanent
	// over-redaction). A store failure aborts before the state write.
	if resp.Private != nil {
		resp.Diagnostics.Append(dscStoreWOPropNames(ctx, resp.Private.SetKey, dscAllWOPropNames(input))...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if result.RebootRequired {
		resp.Diagnostics.AddAttributeWarning(
			path.Root("reboot_required"),
			"DSC resource reports a reboot is required",
			"The converge of DSC resource \""+plan.ResourceName.ValueString()+"\" (module \""+
				plan.ModuleName.ValueString()+"\") reported RebootRequired. windows_dsc_resource "+
				"never reboots the node: reboot the host out-of-band when the pending reboot matters.",
		)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &final)...)
}

// Delete applies destroy_properties via Set (full replacement) when
// configured, and is state-only otherwise.
func (r *windowsDSCResourceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsDSCResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	deleteTimeout, diags := state.Timeouts.Delete(ctx, dscDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	tflog.Debug(ctx, "windows_dsc_resource Delete", map[string]interface{}{
		"module":   state.ModuleName.ValueString(),
		"resource": state.ResourceName.ValueString(),
	})

	if state.DestroyProperties.IsNull() || state.DestroyProperties.IsUnknown() {
		// State-only destroy: no remote call.
		return
	}
	props, diags := dscDynamicToGo(ctx, state.DestroyProperties, path.Root("destroy_properties"))
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Destroy-secret refusal (issue #689): plan-time validation refuses
	// secret-sounding destroy keys, but state written before that refusal
	// (or unknown-at-plan values resolved later) must also fail closed
	// here — before any host call — instead of persisting or sending the
	// plaintext. The winclient Delete enforces the same rule for direct
	// callers.
	if paths := dscSecretPathsFromDynamic(state.DestroyProperties); len(paths) > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("destroy_properties"),
			"Secret-sounding DSC property names in destroy_properties are refused",
			"Destroy properties "+strings.Join(paths, ", ")+" look like they may hold secrets. There is no write-only channel at destroy time, and `destroy_properties` persists in state, plan and history. Refusing the destroy instead of sending a plaintext secret to the host (issue #689). Remove the secret-sounding properties from the destroy configuration and re-apply, or clean up the instance out-of-band and remove it from state with `terraform state rm`.",
		)
		return
	}

	// WriteOnly credentials are unavailable at destroy time, so destroy
	// configurations requiring a mandatory PSCredential fail closed with a
	// guided diagnostic instead of a bare host error. A missing mandatory
	// property of any other type gets a generic diagnostic naming the
	// property from the winclient error — credential guidance would be
	// wrong there (issue #660 review).
	input := winclient.DSCDeleteInput{
		ModuleName:        state.ModuleName.ValueString(),
		ModuleVersion:     state.ModuleVersion.ValueString(),
		ResourceName:      state.ResourceName.ValueString(),
		DestroyProperties: props,
		HasDestroy:        true,
		Credentials:       map[string]winclient.DSCredential{},
	}
	if err := r.dsc.Delete(ctx, input); err != nil {
		if winclient.IsDSCResourceError(err, winclient.DSCResourceErrorMissingProperty) && dscMissingPropertyIsCredential(err) {
			resp.Diagnostics.AddError(
				"Delete windows_dsc_resource failed: destroy needs a credential",
				"The destroy Set of DSC resource \""+state.ResourceName.ValueString()+"\" (module \""+
					state.ModuleName.ValueString()+"\") requires a mandatory PSCredential, but "+
					"credential_properties_wo is WriteOnly and therefore unavailable at destroy time. "+
					"Remove the credential requirement from the destroy configuration (for example a "+
					"credential-free Ensure=Absent state) or clean up the instance out-of-band and "+
					"remove it from state with terraform state rm.",
			)
			return
		}
		if winclient.IsDSCResourceError(err, winclient.DSCResourceErrorMissingProperty) {
			resp.Diagnostics.AddError(
				"Delete windows_dsc_resource failed: destroy configuration is incomplete",
				"The destroy Set of DSC resource \""+state.ResourceName.ValueString()+"\" (module \""+
					state.ModuleName.ValueString()+"\") cannot run because a mandatory property is missing "+
					"from destroy_properties: "+err.Error()+
					" Add the missing property to destroy_properties, or clean up the instance out-of-band "+
					"and remove it from state with terraform state rm.",
			)
			return
		}
		addDSCDiag(&resp.Diagnostics, "Delete windows_dsc_resource failed", err)
		return
	}
}

// -----------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// dscMissingPropertyIsCredential reports whether a missing_property
// error concerns a PSCredential-typed property (issue #660 review). The
// winclient coercion errors carry the schema type in the error Context
// ("property_type"); errors without that key (fakes, older paths) fall
// back to the credential guidance phrase in the message.
func dscMissingPropertyIsCredential(err error) bool {
	var de *winclient.DSCResourceError
	if !errors.As(err, &de) {
		return false
	}
	if de.Context["property_type"] == "pscredential" {
		return true
	}
	return strings.Contains(de.Message, "credential_properties_wo")
}

// dscEnsureInputFromPlan builds the winclient input from the plan plus the
// WriteOnly credentials from config (the values are null in the plan handed
// to ApplyResourceChange, so they must be read from config — the
// service_password_wo precedent). Fail-closed guards mirror the service
// rotation guard: a version without credentials, or credentials without a
// version, never reaches Windows silently.
func dscEnsureInputFromPlan(ctx context.Context, plan, config windowsDSCResourceModel) (winclient.DSCEnsureInput, diag.Diagnostics) {
	var diags diag.Diagnostics

	props, d := dscDynamicToGo(ctx, plan.Properties, path.Root("properties"))
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	creds, d := dscCredentialsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woStrings, d := dscStringsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woLists, d := dscListsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woInts, d := dscIntsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woIntLists, d := dscIntListsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woBools, d := dscBoolsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woBoolLists, d := dscBoolListsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	woObjects, d := dscObjectsFromConfig(ctx, config)
	diags.Append(d...)
	if diags.HasError() {
		return winclient.DSCEnsureInput{}, diags
	}

	versionSet := !plan.CredentialPropertiesWOVer.IsNull() && !plan.CredentialPropertiesWOVer.IsUnknown()
	if len(creds) > 0 && !versionSet {
		// The mapvalidator AlsoRequires guard normally catches this at
		// plan time; this is the defence-in-depth path for callers that
		// bypass config validation.
		diags.AddAttributeError(
			path.Root("credential_properties_wo_version"),
			"credential_properties_wo requires credential_properties_wo_version",
			"credential_properties_wo is set but credential_properties_wo_version is not. "+
				"Set the version counter (conventionally 1) alongside the credential map.",
		)
		return winclient.DSCEnsureInput{}, diags
	}
	if versionSet && len(creds) == 0 {
		diags.AddAttributeError(
			path.Root("credential_properties_wo_version"),
			"credential_properties_wo_version is set but no credential supplied",
			"credential_properties_wo_version is set but credential_properties_wo carries no entry. "+
				"Provide the credential map entry or remove the version (fail-closed: no blank credential is sent).",
		)
		return winclient.DSCEnsureInput{}, diags
	}

	// One shared version counter guards every write-only channel
	// (issues #660/#689): any channel requires properties_wo_version, and
	// the version requires at least one entry across all channels.
	woCount := len(woStrings) + len(woLists) + len(woInts) + len(woIntLists) + len(woBools) + len(woBoolLists) + len(woObjects)
	woVersionSet := !plan.PropertiesWOVersion.IsNull() && !plan.PropertiesWOVersion.IsUnknown()
	if woCount > 0 && !woVersionSet {
		// Defence-in-depth mirror of the credential guard above (the
		// AlsoRequires validators normally catch this at plan time).
		diags.AddAttributeError(
			path.Root("properties_wo_version"),
			"properties_wo* requires properties_wo_version",
			"A properties_wo* write-only channel is set but properties_wo_version is not. "+
				"Set the version counter (conventionally 1) alongside the write-only values.",
		)
		return winclient.DSCEnsureInput{}, diags
	}
	if woVersionSet && woCount == 0 {
		diags.AddAttributeError(
			path.Root("properties_wo_version"),
			"properties_wo_version is set but no write-only value supplied",
			"properties_wo_version is set but no properties_wo* channel carries an entry. "+
				"Provide a write-only value or remove the version (fail-closed: no blank secret is sent).",
		)
		return winclient.DSCEnsureInput{}, diags
	}

	// Destroy-secret refusal at apply time (issue #689): secret-sounding
	// destroy_properties keys are refused at plan by the config validator;
	// a value unknown at plan and resolved by apply must not bypass the
	// refusal. This runs before any host call and before state is written,
	// so the plaintext never persists through this apply either.
	if !plan.DestroyProperties.IsNull() && !plan.DestroyProperties.IsUnknown() {
		destroyProps, d := dscDynamicToGo(ctx, plan.DestroyProperties, path.Root("destroy_properties"))
		diags.Append(d...)
		if diags.HasError() {
			return winclient.DSCEnsureInput{}, diags
		}
		if paths := winclient.DSCSecretPathsInValue(destroyProps); len(paths) > 0 {
			diags.AddAttributeError(
				path.Root("destroy_properties"),
				"Secret-sounding DSC property names in destroy_properties are refused",
				"Destroy properties "+strings.Join(paths, ", ")+" look like they may hold secrets. There is no write-only channel at destroy time, and `destroy_properties` persists in state, plan and history. Refusing instead of persisting the secret in plaintext (issue #689). Remove the secret-sounding properties from the destroy configuration, or clean up the instance out-of-band and remove it from state with `terraform state rm`.",
			)
			return winclient.DSCEnsureInput{}, diags
		}
	}

	// Unknown-at-plan plain warning (issue #689 residual path): when the
	// configured properties contained unknown values, the plan-time
	// validator skipped the secret-name check; warn now that the resolved
	// values are known. Known-at-plan values already warned during plan
	// validation and are not warned twice.
	if dscDynamicHasUnknown(config.Properties) {
		if paths := winclient.DSCSecretPathsInValue(props); len(paths) > 0 {
			diags.AddAttributeWarning(
				path.Root("properties"),
				"Secret-sounding DSC property names in properties",
				"Properties "+strings.Join(paths, ", ")+" look like they may hold secrets and were unknown at plan time, so the plan-time warning could not run. Values in `properties` persist in state and plan: move each secret to the write-only channel matching its type (`properties_wo*`, all sharing `properties_wo_version`). If a named property is not sensitive, this warning can be ignored.",
			)
		}
	}

	return winclient.DSCEnsureInput{
		ModuleName:           plan.ModuleName.ValueString(),
		ModuleVersion:        plan.ModuleVersion.ValueString(),
		ResourceName:         plan.ResourceName.ValueString(),
		Properties:           props,
		Credentials:          creds,
		PropertiesWO:         woStrings,
		PropertiesWOList:     woLists,
		PropertiesWOInt:      woInts,
		PropertiesWOIntList:  woIntLists,
		PropertiesWOBool:     woBools,
		PropertiesWOBoolList: woBoolLists,
		PropertiesWOObject:   woObjects,
	}, diags
}

// dscCredentialsFromConfig reads the WriteOnly credential map from config.
// Unknown values never count as configured.
func dscCredentialsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string]winclient.DSCredential, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string]winclient.DSCredential{}
	if config.CredentialPropertiesWO.IsNull() || config.CredentialPropertiesWO.IsUnknown() {
		return out, diags
	}
	var raw map[string]dscCredentialModel
	diags.Append(config.CredentialPropertiesWO.ElementsAs(ctx, &raw, false)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, entry := range raw {
		if entry.Username.IsUnknown() || entry.Password.IsUnknown() {
			continue
		}
		out[name] = winclient.DSCredential{
			Username: entry.Username.ValueString(),
			Password: entry.Password.ValueString(),
		}
	}
	return out, diags
}

// dscStringsFromConfig reads the WriteOnly properties_wo map from config.
// Unknown values never count as configured.
func dscStringsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string]string{}
	if config.PropertiesWO.IsNull() || config.PropertiesWO.IsUnknown() {
		return out, diags
	}
	var raw map[string]string
	diags.Append(config.PropertiesWO.ElementsAs(ctx, &raw, false)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, v := range raw {
		out[name] = v
	}
	return out, diags
}

// dscListsFromConfig reads the WriteOnly properties_wo_list map from
// config (issue #660). A whole unknown or null list is skipped silently
// (deferred computed list), but a known list containing an unknown or
// null element fails loud — aligned with the scalar reader: silently
// skipping the entry would converge without the configured secret while
// Ensure still reports in_desired_state=true.
func dscListsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string][]string, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string][]string{}
	if config.PropertiesWOList.IsNull() || config.PropertiesWOList.IsUnknown() {
		return out, diags
	}
	var raw map[string]types.List
	// Unknown per-property lists are excluded below, so decoding must
	// tolerate them instead of failing the whole map.
	diags.Append(config.PropertiesWOList.ElementsAs(ctx, &raw, true)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, lv := range raw {
		if lv.IsNull() || lv.IsUnknown() {
			continue
		}
		// Decode elements as typed values with unknowns tolerated so the
		// unknown/null check below can name the property (elements are
		// never echoed) instead of aborting inside ElementsAs.
		var elems []types.String
		diags.Append(lv.ElementsAs(ctx, &elems, true)...)
		if diags.HasError() {
			return nil, diags
		}
		strs := make([]string, len(elems))
		for i, e := range elems {
			if e.IsUnknown() || e.IsNull() {
				diags.AddAttributeError(
					path.Root("properties_wo_list"),
					"Unknown or null element in properties_wo_list",
					fmt.Sprintf("properties_wo_list[%q] contains an unknown or null element. "+
						"Elements must be known, non-null strings at apply time: silently skipping the "+
						"entry would converge without the configured secret while reporting "+
						"in_desired_state=true, so this fails loud instead.", name),
				)
				return nil, diags
			}
			strs[i] = e.ValueString()
		}
		out[name] = strs
	}
	return out, diags
}

// dscIntsFromConfig reads the WriteOnly properties_wo_int map from
// config (issue #689). Unknown values never count as configured.
func dscIntsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string]int64, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string]int64{}
	if config.PropertiesWOInt.IsNull() || config.PropertiesWOInt.IsUnknown() {
		return out, diags
	}
	var raw map[string]int64
	diags.Append(config.PropertiesWOInt.ElementsAs(ctx, &raw, false)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, v := range raw {
		out[name] = v
	}
	return out, diags
}

// dscIntListsFromConfig reads the WriteOnly properties_wo_int_list map
// from config (issue #689). Mirrors dscListsFromConfig: a whole unknown
// or null list is skipped silently, but a known list containing an
// unknown or null element fails loud (elements are never echoed).
func dscIntListsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string][]int64, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string][]int64{}
	if config.PropertiesWOIntList.IsNull() || config.PropertiesWOIntList.IsUnknown() {
		return out, diags
	}
	var raw map[string]types.List
	diags.Append(config.PropertiesWOIntList.ElementsAs(ctx, &raw, true)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, lv := range raw {
		if lv.IsNull() || lv.IsUnknown() {
			continue
		}
		var elems []types.Int64
		diags.Append(lv.ElementsAs(ctx, &elems, true)...)
		if diags.HasError() {
			return nil, diags
		}
		ints := make([]int64, len(elems))
		for i, e := range elems {
			if e.IsUnknown() || e.IsNull() {
				diags.AddAttributeError(
					path.Root("properties_wo_int_list"),
					"Unknown or null element in properties_wo_int_list",
					fmt.Sprintf("properties_wo_int_list[%q] contains an unknown or null element. "+
						"Elements must be known, non-null integers at apply time: silently skipping the "+
						"entry would converge without the configured secret while reporting "+
						"in_desired_state=true, so this fails loud instead.", name),
				)
				return nil, diags
			}
			ints[i] = e.ValueInt64()
		}
		out[name] = ints
	}
	return out, diags
}

// dscBoolsFromConfig reads the WriteOnly properties_wo_bool map from
// config (issue #689). Unknown values never count as configured.
func dscBoolsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string]bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string]bool{}
	if config.PropertiesWOBool.IsNull() || config.PropertiesWOBool.IsUnknown() {
		return out, diags
	}
	var raw map[string]bool
	diags.Append(config.PropertiesWOBool.ElementsAs(ctx, &raw, false)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, v := range raw {
		out[name] = v
	}
	return out, diags
}

// dscBoolListsFromConfig reads the WriteOnly properties_wo_bool_list map
// from config (issue #689). Mirrors dscListsFromConfig: a whole unknown
// or null list is skipped silently, but a known list containing an
// unknown or null element fails loud (elements are never echoed).
func dscBoolListsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string][]bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string][]bool{}
	if config.PropertiesWOBoolList.IsNull() || config.PropertiesWOBoolList.IsUnknown() {
		return out, diags
	}
	var raw map[string]types.List
	diags.Append(config.PropertiesWOBoolList.ElementsAs(ctx, &raw, true)...)
	if diags.HasError() {
		return nil, diags
	}
	for name, lv := range raw {
		if lv.IsNull() || lv.IsUnknown() {
			continue
		}
		var elems []types.Bool
		diags.Append(lv.ElementsAs(ctx, &elems, true)...)
		if diags.HasError() {
			return nil, diags
		}
		bools := make([]bool, len(elems))
		for i, e := range elems {
			if e.IsUnknown() || e.IsNull() {
				diags.AddAttributeError(
					path.Root("properties_wo_bool_list"),
					"Unknown or null element in properties_wo_bool_list",
					fmt.Sprintf("properties_wo_bool_list[%q] contains an unknown or null element. "+
						"Elements must be known, non-null bools at apply time: silently skipping the "+
						"entry would converge without the configured secret while reporting "+
						"in_desired_state=true, so this fails loud instead.", name),
				)
				return nil, diags
			}
			bools[i] = e.ValueBool()
		}
		out[name] = bools
	}
	return out, diags
}

// dscObjectsFromConfig reads the WriteOnly properties_wo_object dynamic
// object from config (issue #689), reusing the plain-properties dynamic
// conversion: a whole unknown or null value counts as not configured,
// but unknown values nested inside a known object fail loud through
// dscDynamicToGo (silently dropping an embedded secret would converge
// without it while reporting in_desired_state=true).
func dscObjectsFromConfig(ctx context.Context, config windowsDSCResourceModel) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := map[string]any{}
	if config.PropertiesWOObject.IsNull() || config.PropertiesWOObject.IsUnknown() {
		return out, diags
	}
	objects, d := dscDynamicToGo(ctx, config.PropertiesWOObject, path.Root("properties_wo_object"))
	diags.Append(d...)
	if diags.HasError() {
		return nil, diags
	}
	for name, v := range objects {
		out[name] = v
	}
	return out, diags
}

// dscWOPrivateKey is the provider private-state key holding the JSON
// array of properties_wo property NAMES (issue #567). Refresh (Read) runs
// without the WriteOnly values and without config, so the names are the
// only way to redact write-only string secrets from current_state_json on
// refresh. Values are never stored here — property names are not secret.
const dscWOPrivateKey = "properties_wo_names"

// dscStoreWOPropNames persists the sorted properties_wo names (never the
// values) into provider private state and returns the SetKey diagnostics
// (issue #567 review: failures must surface, never be swallowed — a silent
// names loss would reopen the refresh leak for non-heuristic names).
// A nil setKey (unit tests construct responses without framework private
// state) is a no-op returning no diagnostics. Create/Update call this
// BEFORE the host call and abort on error (fail loud, no host change),
// mirroring the eventlog snapshot-capture posture.
func dscStoreWOPropNames(ctx context.Context, setKey func(context.Context, string, []byte) diag.Diagnostics, names []string) diag.Diagnostics {
	var diags diag.Diagnostics
	if setKey == nil {
		return diags
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	if sorted == nil {
		sorted = []string{}
	}
	raw, err := json.Marshal(sorted)
	if err != nil {
		diags.AddError(
			"windows_dsc_resource failed to record write-only property names",
			"The properties_wo property names could not be encoded for provider private state: "+err.Error(),
		)
		return diags
	}
	diags.Append(setKey(ctx, dscWOPrivateKey, raw)...)
	return diags
}

// dscWOPropNamesFromPrivate reads the properties_wo names recorded at the
// last apply. A nil getKey, a missing key, or undecodable bytes yield no
// names: exact-name redaction is then unavailable until the next apply
// records them, but the winclient heuristic in RedactDSCState still drops
// secret-sounding string-typed properties (issue #567 review).
func dscWOPropNamesFromPrivate(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics)) []string {
	if getKey == nil {
		return nil
	}
	raw, diags := getKey(ctx, dscWOPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		return nil
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		return nil
	}
	return names
}

// dscWOKeys returns the property names of a properties_wo value map
// (values discarded).
func dscWOKeys(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOListKeys returns the property names of a properties_wo_list value
// map (values discarded).
func dscWOListKeys(m map[string][]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOIntKeys returns the property names of a properties_wo_int value
// map (values discarded, issue #689).
func dscWOIntKeys(m map[string]int64) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOIntListKeys returns the property names of a properties_wo_int_list
// value map (values discarded, issue #689).
func dscWOIntListKeys(m map[string][]int64) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOBoolKeys returns the property names of a properties_wo_bool value
// map (values discarded, issue #689).
func dscWOBoolKeys(m map[string]bool) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOBoolListKeys returns the property names of a properties_wo_bool_list
// value map (values discarded, issue #689).
func dscWOBoolListKeys(m map[string][]bool) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscWOObjectKeys returns the property names of a properties_wo_object
// value map (values discarded, issue #689).
func dscWOObjectKeys(m map[string]any) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	return names
}

// dscAllWOPropNames returns the union of the write-only property names
// carried by input (every properties_wo* channel, issues #567/#660/#689)
// — the names recorded in provider private state at apply time so
// refresh redaction also covers list/int/bool/embedded secrets. Values
// are discarded.
func dscAllWOPropNames(input winclient.DSCEnsureInput) []string {
	names := dscWOKeys(input.PropertiesWO)
	names = append(names, dscWOListKeys(input.PropertiesWOList)...)
	names = append(names, dscWOIntKeys(input.PropertiesWOInt)...)
	names = append(names, dscWOIntListKeys(input.PropertiesWOIntList)...)
	names = append(names, dscWOBoolKeys(input.PropertiesWOBool)...)
	names = append(names, dscWOBoolListKeys(input.PropertiesWOBoolList)...)
	names = append(names, dscWOObjectKeys(input.PropertiesWOObject)...)
	return names
}

// dscWOPropNamesUnion merges write-only property names recorded at a
// previous apply (prior) with the names from the current apply (current),
// de-duplicated case-insensitively. Update uses it ONLY for the
// failure-safe pre-store before the host call (a failed apply keeps the
// prior state, whose refresh still needs the prior names); on success
// Update overwrites private state with the current names only, pruning
// names no longer present so redaction does not become permanent
// (issue #689, criterion C4). Names only — never values.
func dscWOPropNamesUnion(prior, current []string) []string {
	seen := make(map[string]bool, len(prior)+len(current))
	names := make([]string, 0, len(prior)+len(current))
	for _, n := range prior {
		if !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			names = append(names, n)
		}
	}
	for _, n := range current {
		if !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			names = append(names, n)
		}
	}
	return names
}

// dscModelFromResult projects a converge/read outcome onto the state model.
// properties and destroy intent carry over from the prior model (properties
// is Required, so config and state agree); the ID is the deterministic
// module|resource|key-hash. current_state_json is the canonical redacted Get
// JSON: informational only and never a drift source.
func dscModelFromResult(prior windowsDSCResourceModel, result *winclient.DSCEnsureResult) (windowsDSCResourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	out := windowsDSCResourceModel{
		ModuleName:                prior.ModuleName,
		ModuleVersion:             prior.ModuleVersion,
		ResolvedModuleVersion:     types.StringValue(result.ResolvedModuleVersion),
		ResourceName:              prior.ResourceName,
		Properties:                prior.Properties,
		CredentialPropertiesWO:    types.MapNull(dscCredentialObjectType()),
		CredentialPropertiesWOVer: prior.CredentialPropertiesWOVer,
		PropertiesWO:              types.MapNull(types.StringType),
		PropertiesWOList:          types.MapNull(types.ListType{ElemType: types.StringType}),
		PropertiesWOInt:           types.MapNull(types.Int64Type),
		PropertiesWOIntList:       types.MapNull(types.ListType{ElemType: types.Int64Type}),
		PropertiesWOBool:          types.MapNull(types.BoolType),
		PropertiesWOBoolList:      types.MapNull(types.ListType{ElemType: types.BoolType}),
		PropertiesWOObject:        types.DynamicNull(),
		PropertiesWOVersion:       prior.PropertiesWOVersion,
		DestroyProperties:         prior.DestroyProperties,
		InDesiredState:            types.BoolValue(result.InDesiredState),
		RebootRequired:            types.BoolValue(result.RebootRequired),
		Timeouts:                  prior.Timeouts,
	}

	if result.ID == "" {
		diags.AddError(
			"windows_dsc_resource converge returned no ID",
			"The DSC converge completed but returned no resource ID. This is a provider bug: "+
				"report it with the module and resource names.",
		)
		return windowsDSCResourceModel{}, diags
	}
	out.ID = types.StringValue(result.ID)

	stateJSON, err := json.Marshal(result.CurrentState)
	if err != nil {
		diags.AddError(
			"windows_dsc_resource failed to encode observed state",
			"The DSC Get output could not be encoded as JSON: "+err.Error(),
		)
		return windowsDSCResourceModel{}, diags
	}
	out.CurrentStateJSON = types.StringValue(string(stateJSON))
	return out, diags
}

// dscCredentialObjectType is the element type of credential_properties_wo.
func dscCredentialObjectType() attr.Type {
	return types.ObjectType{
		AttrTypes: map[string]attr.Type{
			"username": types.StringType,
			"password": types.StringType,
		},
	}
}

// dscDynamicToGo converts a types.Dynamic object value into a native
// map[string]any. Null converts to an empty map (treated as unset); unknown
// values — at any depth — are an error, since the host call cannot run on
// values Terraform has not resolved yet. attrPath names the source attribute
// ("properties" or "destroy_properties") for diagnostics.
func dscDynamicToGo(ctx context.Context, dv types.Dynamic, attrPath path.Path) (map[string]any, diag.Diagnostics) {
	var diags diag.Diagnostics
	if dv.IsNull() {
		return map[string]any{}, diags
	}
	if dv.IsUnknown() {
		diags.AddAttributeError(
			attrPath,
			"Unknown DSC properties",
			"The DSC properties value is unknown at apply time. Values feeding properties must be known before apply.",
		)
		return nil, diags
	}
	uv := dv.UnderlyingValue()
	if uv == nil {
		return map[string]any{}, diags
	}
	tv, err := uv.ToTerraformValue(ctx)
	if err != nil {
		diags.AddAttributeError(
			attrPath,
			"Unreadable DSC properties",
			"The DSC properties value could not be decoded: "+err.Error(),
		)
		return nil, diags
	}
	native, err := dscTftypesToGo(tv)
	if err != nil {
		diags.AddAttributeError(
			attrPath,
			"Unknown DSC property value",
			"The DSC properties contain an unknown value nested inside the object: "+err.Error(),
		)
		return nil, diags
	}
	m, ok := native.(map[string]any)
	if !ok {
		diags.AddAttributeError(
			attrPath,
			"Invalid DSC properties shape",
			"The DSC properties value must be an object mapping property names to values.",
		)
		return nil, diags
	}
	return m, diags
}

// dscTftypesToGo converts a tftypes.Value into native Go values (string,
// bool, int64 for integral numbers, float64 otherwise, []any, map[string]any,
// nil for null). Unknown values are an error.
func dscTftypesToGo(v tftypes.Value) (any, error) {
	if !v.IsKnown() {
		return nil, fmt.Errorf("unknown value")
	}
	if v.IsNull() {
		return nil, nil
	}
	t := v.Type()
	switch {
	case t.Equal(tftypes.String):
		var s string
		if err := v.As(&s); err != nil {
			return nil, err
		}
		return s, nil
	case t.Equal(tftypes.Bool):
		var b bool
		if err := v.As(&b); err != nil {
			return nil, err
		}
		return b, nil
	case t.Equal(tftypes.Number):
		var f *big.Float
		if err := v.As(&f); err != nil {
			return nil, err
		}
		if f.IsInt() {
			i, _ := f.Int64()
			return i, nil
		}
		fl, _ := f.Float64()
		return fl, nil
	case t.Equal(tftypes.DynamicPseudoType):
		// Dynamic-wrapped concrete value: unwrap one level.
		var inner tftypes.Value
		if err := v.As(&inner); err != nil {
			return nil, err
		}
		return dscTftypesToGo(inner)
	}
	switch t.(type) {
	case tftypes.Map, tftypes.Object:
		var m map[string]tftypes.Value
		if err := v.As(&m); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(m))
		for k, ev := range m {
			nv, err := dscTftypesToGo(ev)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = nv
		}
		return out, nil
	case tftypes.List, tftypes.Set, tftypes.Tuple:
		var elems []tftypes.Value
		if err := v.As(&elems); err != nil {
			return nil, err
		}
		out := make([]any, 0, len(elems))
		for _, ev := range elems {
			nv, err := dscTftypesToGo(ev)
			if err != nil {
				return nil, err
			}
			out = append(out, nv)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unsupported type %T", t)
}

// addDSCDiag converts a winclient error into a TPF diagnostic. The error
// Message is safe to surface; Context is appended as a detail block with
// any password-carrying key dropped defence-in-depth (winclient never sets
// such keys, but diagnostics must stay secret-free by construction).
func addDSCDiag(diags *diag.Diagnostics, summary string, err error) {
	var de *winclient.DSCResourceError
	if errors.As(err, &de) {
		detail := de.Message
		if len(de.Context) > 0 {
			detail += "\n\nContext:"
			for k, v := range de.Context {
				if strings.Contains(strings.ToLower(k), "password") {
					continue
				}
				detail += fmt.Sprintf("\n  %s = %s", k, v)
			}
		}
		if de.Cause != nil {
			detail += "\n\nCause: " + de.Cause.Error()
		}
		if de.Kind != "" {
			detail += fmt.Sprintf("\n\nKind: %s", de.Kind)
		}
		diags.AddError(summary, detail)
		return
	}
	diags.AddError(summary, err.Error())
}

// -----------------------------------------------------------------------------
// dscInDesiredStateModifier — always-plan-true
// ---------------------------------------------------------------------------

// dscInDesiredStateModifier plans in_desired_state as true unconditionally.
// A failed Test persists state=false; without this modifier the next plan
// would echo state (no diff, no update). Planning true forces the update
// that re-converges on apply. Refresh (Read) always overwrites with the
// live Test outcome, so the modifier never masks drift: it only decides the
// plan when the value would otherwise be unknown.
type dscInDesiredStateModifier struct{}

var _ planmodifier.Bool = dscInDesiredStateModifier{}

// Description returns a plain-text description.
func (m dscInDesiredStateModifier) Description(_ context.Context) string {
	return "Plans in_desired_state as true so a failed Test produces an update plan."
}

// MarkdownDescription returns a Markdown description.
func (m dscInDesiredStateModifier) MarkdownDescription(_ context.Context) string {
	return "Plans `in_desired_state` as `true` so a failed `Test` produces an update plan that re-converges on apply."
}

// PlanModifyBool always plans true.
func (m dscInDesiredStateModifier) PlanModifyBool(_ context.Context, _ planmodifier.BoolRequest, resp *planmodifier.BoolResponse) {
	resp.PlanValue = types.BoolValue(true)
}

// -----------------------------------------------------------------------------
// dscCurrentStateUnknownOnUpdateModifier — unknown when converging
// ---------------------------------------------------------------------------

// dscCurrentStateUnknownOnUpdateModifier plans current_state_json as unknown
// whenever the resource will be updated, and preserves state otherwise
// (UseStateForUnknown equivalent when no update is pending).
//
// Without it, a drifted refresh pins the drifted Get output in the plan
// while Update re-converges and persists the fresh post-Set Get output, so
// Terraform core aborts with "Provider produced inconsistent result after
// apply" (F03): the plan and the final state can never agree by
// construction. Planning unknown when an update is pending lets the
// post-converge value land without a mismatch; the next refresh then shows
// the converged value with no diff.
type dscCurrentStateUnknownOnUpdateModifier struct{}

var _ planmodifier.String = dscCurrentStateUnknownOnUpdateModifier{}

// Description returns a plain-text description.
func (m dscCurrentStateUnknownOnUpdateModifier) Description(_ context.Context) string {
	return "Plans current_state_json as unknown when the resource will be updated, preserving state otherwise."
}

// MarkdownDescription returns a Markdown description.
func (m dscCurrentStateUnknownOnUpdateModifier) MarkdownDescription(_ context.Context) string {
	return "Plans `current_state_json` as unknown when the resource will be updated " +
		"(drift or configuration change), preserving state otherwise, so the post-converge " +
		"`Get` output never mismatches the plan."
}

// PlanModifyString plans unknown when an update is pending (drift or config
// change) and preserves state otherwise. On create (no prior state) it has
// no opinion and keeps the framework-proposed unknown.
func (m dscCurrentStateUnknownOnUpdateModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.StateValue.IsNull() || req.StateValue.IsUnknown() {
		return // create (or no prior observation): keep the framework-proposed unknown
	}
	var plan, state windowsDSCResourceModel
	if diags := req.Plan.Get(ctx, &plan); diags.HasError() {
		return // undecodable plan: no opinion, keep the proposed value
	}
	if diags := req.State.Get(ctx, &state); diags.HasError() {
		return
	}
	if dscCurrentStateNeedsUnknown(state, plan) {
		resp.PlanValue = types.StringUnknown()
		return
	}
	if req.PlanValue.IsUnknown() {
		resp.PlanValue = req.StateValue
	}
}

// dscCurrentStateNeedsUnknown reports whether the planned resource will run
// an update converge (Test/Set/Get) whose observed Get output may
// legitimately differ from the refreshed state: drift (state
// in_desired_state=false, which the always-true modifier turns into an
// update plan) or any change to a converge input.
func dscCurrentStateNeedsUnknown(state, plan windowsDSCResourceModel) bool {
	if !state.InDesiredState.IsNull() && !state.InDesiredState.IsUnknown() && !state.InDesiredState.ValueBool() {
		return true
	}
	for _, same := range []bool{
		plan.ModuleName.Equal(state.ModuleName),
		plan.ModuleVersion.Equal(state.ModuleVersion),
		plan.ResourceName.Equal(state.ResourceName),
		plan.Properties.Equal(state.Properties),
		plan.DestroyProperties.Equal(state.DestroyProperties),
		plan.CredentialPropertiesWOVer.Equal(state.CredentialPropertiesWOVer),
		plan.PropertiesWOVersion.Equal(state.PropertiesWOVersion),
	} {
		if !same {
			return true
		}
	}
	return false
}

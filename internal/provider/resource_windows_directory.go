// Package provider: windows_directory resource implementation.
//
// Manages the presence and attributes of a directory on a remote
// Windows host over SSH + PowerShell. Content of the directory (files,
// sub-directories) is never managed here; only the directory entry itself.
//
// Spec alignment: windows_directory spec v1 (2026-10-01) (#319: ensure
// removed; absence is now managed by destroying the resource).
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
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
	_ resource.Resource                 = (*windowsDirectoryResource)(nil)
	_ resource.ResourceWithConfigure    = (*windowsDirectoryResource)(nil)
	_ resource.ResourceWithImportState  = (*windowsDirectoryResource)(nil)
	_ resource.ResourceWithUpgradeState = (*windowsDirectoryResource)(nil)
)

// NewWindowsDirectoryResource is the constructor registered in provider.go.
func NewWindowsDirectoryResource() resource.Resource {
	return &windowsDirectoryResource{}
}

// windowsDirectoryResource is the TPF resource type for windows_directory.
type windowsDirectoryResource struct {
	client winclient.DirectoryClient
}

// windowsDirectoryModel is the Terraform plan/state model for windows_directory.
type windowsDirectoryModel struct {
	ID                      types.String `tfsdk:"id"`
	Path                    types.String `tfsdk:"path"`
	RecursiveDelete         types.Bool   `tfsdk:"recursive_delete"`
	CreateParentDirectories types.Bool   `tfsdk:"create_parent_directories"`
	Attributes              types.List   `tfsdk:"attributes"`

	ExistsChildren types.Bool     `tfsdk:"exists_children"`
	ItemCount      types.Int64    `tfsdk:"item_count"`
	LastWriteTime  types.String   `tfsdk:"last_write_time"`
	Timeouts       timeouts.Value `tfsdk:"timeouts"`
}

// directoryDefaultTimeout is the fallback per-operation timeout when the user
// does not provide a `timeouts {}` block. Recursive deletes of large trees
// can take a while, but a stalled PowerShell/SSH session must never block
// Terraform forever: every CRUD handler bounds its work with this default.
const directoryDefaultTimeout = 10 * time.Minute

// windowsDirectoryPathRegex accepts a drive-letter path or a UNC path with at
// least one path segment beyond the root, and rejects the characters Windows
// forbids in a path (EC-8). A bare drive root (e.g. "C:\") is rejected
// (EC-10): recreating/deleting a drive root does not make sense for this
// resource.
var windowsDirectoryPathRegex = regexp.MustCompile(`^([A-Za-z]:\\|\\\\[^\\/:*?"<>|\x00-\x1f]+\\[^\\/:*?"<>|\x00-\x1f]+\\)[^<>:"|?*\x00-\x1f]+$`)

// ---------------------------------------------------------------------------
// Metadata / Schema
// ---------------------------------------------------------------------------

func (r *windowsDirectoryResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_directory"
}

func (r *windowsDirectoryResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsDirectorySchemaDefinition(ctx)
}

func windowsDirectorySchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		Version: 1,
		MarkdownDescription: "Manages a directory on a remote Windows host over SSH + PowerShell: presence and " +
			"NTFS attributes.\n\n" +
			"Content of the directory (files, sub-directories) is never managed here; this resource owns only " +
			"the directory entry itself. Ownership and ACLs are intentionally **not** managed here either: use " +
			"`windows_file_acl`, which already accepts a directory target.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "Normalised absolute path of the directory. Identical to the import ID format.",
			},
			"path": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
				Validators: []validator.String{
					stringvalidator.RegexMatches(windowsDirectoryPathRegex,
						`must be an absolute Windows path (C:\\dir\\subdir) or a UNC path (\\\\server\\share\\dir), and not a bare drive root`),
					directoryNoTraversalValidator{},
				},
				Description: "Absolute path of the directory on the target host. ForceNew.",
			},
			"recursive_delete": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				Default:  booldefault.StaticBool(false),
				Description: "When true, deleting the resource removes the directory's content as well " +
					"(`Remove-Item -Recurse`). When false (default), deleting a non-empty directory fails " +
					"explicitly rather than silently discarding files not managed by Terraform.",
			},
			"create_parent_directories": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Create missing parent directories. They are never removed on destroy.",
			},
			"attributes": schema.ListAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Validators: []validator.List{
					listvalidator.UniqueValues(),
					directoryAttributesCanonicalOrderValidator{},
				},
				Description: "Directory attributes to enforce: hidden, readonly, system. " +
					"Values must be unique and in canonical order: hidden, readonly, system " +
					"(subsets allowed, e.g. [hidden, system]). Unknown keywords fail at apply time. " +
					"Attributes not listed here (e.g. archive/not-content-indexed on directories) are left untouched.",
			},

			"exists_children": schema.BoolAttribute{
				Computed:    true,
				Description: "True when the directory directly contains at least one file or sub-directory.",
			},
			"item_count": schema.Int64Attribute{
				Computed:    true,
				Description: "Number of items (files and sub-directories) directly contained in the directory (non-recursive).",
			},
			"last_write_time": schema.StringAttribute{
				Computed:    true,
				Description: "Last write timestamp of the directory, ISO 8601 UTC.",
			},
			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to directoryDefaultTimeout
			// so a stalled remote command surfaces a timeout diagnostic
			// instead of blocking Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, timeouts.Opts{
				Create: true,
				Read:   true,
				Update: true,
				Delete: true,
			}),
		},
	}
}

// ---------------------------------------------------------------------------
// State upgrade (issue #319: ensure removed)
// ---------------------------------------------------------------------------

// windowsDirectoryModelV0 is the prior (v0) state shape, which still carries
// the removed `ensure` attribute.
type windowsDirectoryModelV0 struct {
	ID                      types.String `tfsdk:"id"`
	Path                    types.String `tfsdk:"path"`
	Ensure                  types.String `tfsdk:"ensure"`
	RecursiveDelete         types.Bool   `tfsdk:"recursive_delete"`
	CreateParentDirectories types.Bool   `tfsdk:"create_parent_directories"`
	Attributes              types.List   `tfsdk:"attributes"`

	ExistsChildren types.Bool     `tfsdk:"exists_children"`
	ItemCount      types.Int64    `tfsdk:"item_count"`
	LastWriteTime  types.String   `tfsdk:"last_write_time"`
	Timeouts       timeouts.Value `tfsdk:"timeouts"`
}

// windowsDirectoryPriorSchemaV0 returns the v0 schema: the current schema
// plus the removed `ensure` attribute.
func windowsDirectoryPriorSchemaV0(ctx context.Context) *schema.Schema {
	s := windowsDirectorySchemaDefinition(ctx)
	s.Version = 0
	s.Attributes["ensure"] = schema.StringAttribute{
		Optional: true,
		Computed: true,
	}
	return &s
}

// UpgradeState drops the removed `ensure` attribute from prior state.
func (r *windowsDirectoryResource) UpgradeState(ctx context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {
			PriorSchema:   windowsDirectoryPriorSchemaV0(ctx),
			StateUpgrader: upgradeWindowsDirectoryStateV0ToV1,
		},
	}
}

// upgradeWindowsDirectoryStateV0ToV1 copies every v0 field except `ensure`
// into the current (v1) state shape.
func upgradeWindowsDirectoryStateV0ToV1(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
	var prior windowsDirectoryModelV0
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	upgraded := windowsDirectoryModel{
		ID:                      prior.ID,
		Path:                    prior.Path,
		RecursiveDelete:         prior.RecursiveDelete,
		CreateParentDirectories: prior.CreateParentDirectories,
		Attributes:              prior.Attributes,
		ExistsChildren:          prior.ExistsChildren,
		ItemCount:               prior.ItemCount,
		LastWriteTime:           prior.LastWriteTime,
		Timeouts:                prior.Timeouts,
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &upgraded)...)
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

func (r *windowsDirectoryResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.client = winclient.NewDirectoryClient(c)
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

// addDirectoryDiag appends a diagnostic from a DirectoryClient error.
func addDirectoryDiag(diags *diag.Diagnostics, op string, err error) {
	var de *winclient.DirectoryError
	if errors.As(err, &de) {
		switch de.Kind {
		case winclient.DirectoryErrorPermission:
			diags.AddError(
				fmt.Sprintf("Permission denied during %s", op),
				fmt.Sprintf("%s. Ensure the SSH credentials have sufficient NTFS permissions on the target directory.", de.Message),
			)
		case winclient.DirectoryErrorTypeConflict:
			diags.AddError(
				fmt.Sprintf("Path conflict during %s", op),
				de.Message,
			)
		case winclient.DirectoryErrorNotEmpty:
			diags.AddError(
				fmt.Sprintf("Directory not empty during %s", op),
				de.Message+" Set recursive_delete=true to delete its content as well.",
			)
		case winclient.DirectoryErrorInvalidInput:
			diags.AddError(
				fmt.Sprintf("Invalid input during %s", op),
				de.Message,
			)
		case winclient.DirectoryErrorNotFound:
			diags.AddError(
				fmt.Sprintf("Directory not found during %s", op),
				de.Message,
			)
		default:
			diags.AddError(
				fmt.Sprintf("Error during windows_directory %s", op),
				de.Message,
			)
		}
		return
	}
	diags.AddError(
		fmt.Sprintf("Error during windows_directory %s", op),
		err.Error(),
	)
}

// directoryAttributesFromModel extracts the string slice behind a
// types.List attribute. A null/unknown list yields an empty slice.
func directoryAttributesFromModel(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	var attrs []string
	if l.IsNull() || l.IsUnknown() {
		return attrs
	}
	diags.Append(l.ElementsAs(ctx, &attrs, false)...)
	return attrs
}

// applyDirectoryState folds the observed host state into the model.
func applyDirectoryState(m *windowsDirectoryModel, ds *winclient.DirectoryState, diags *diag.Diagnostics) {
	m.ID = types.StringValue(ds.Path)
	m.ExistsChildren = types.BoolValue(ds.ExistsChildren)
	m.ItemCount = types.Int64Value(ds.ItemCount)
	m.LastWriteTime = types.StringValue(ds.LastWriteTime)

	attrs := ds.Attributes
	if attrs == nil {
		attrs = []string{}
	}
	elems := make([]attr.Value, len(attrs))
	for i, a := range attrs {
		elems[i] = types.StringValue(a)
	}
	list, d := types.ListValue(types.StringType, elems)
	diags.Append(d...)
	if !d.HasError() {
		m.Attributes = list
	}
}

// ---------------------------------------------------------------------------
// CRUD handlers
// ---------------------------------------------------------------------------

// Create creates the directory with the declared attributes and adopts
// an already-present directory (EC-9).
func (r *windowsDirectoryResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsDirectoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, directoryDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	attrs := directoryAttributesFromModel(ctx, plan.Attributes, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	input := winclient.DirectoryInput{
		Path:          plan.Path.ValueString(),
		CreateParents: plan.CreateParentDirectories.ValueBool(),
		Attributes:    attrs,
	}

	tflog.Debug(ctx, "windows_directory Create", map[string]interface{}{"path": input.Path})

	ds, err := r.client.Create(ctx, input)
	if err != nil {
		addDirectoryDiag(&resp.Diagnostics, "Create", err)
		return
	}

	applyDirectoryState(&plan, ds, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes Terraform state from the actual Windows directory.
//
// Returns (nil, nil) from the client when the directory is absent (EC-1);
// calls resp.State.RemoveResource() to signal drift.
func (r *windowsDirectoryResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsDirectoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, directoryDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	path := state.Path.ValueString()
	if path == "" {
		path = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_directory Read", map[string]interface{}{"path": path})

	ds, err := r.client.Read(ctx, path)
	if err != nil {
		addDirectoryDiag(&resp.Diagnostics, "Read", err)
		return
	}
	if ds == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	applyDirectoryState(&state, ds, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update applies in-place changes to attributes.
//
// path is ForceNew so it cannot change here. Attributes are applied via
// DirectoryClient.Update.
func (r *windowsDirectoryResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan windowsDirectoryModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, directoryDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	path := plan.Path.ValueString()

	attrs := directoryAttributesFromModel(ctx, plan.Attributes, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "windows_directory Update", map[string]interface{}{"path": path})

	ds, err := r.client.Update(ctx, path, attrs)
	if err != nil {
		if winclient.IsDirectoryError(err, winclient.DirectoryErrorNotFound) {
			// The directory vanished out-of-band; (re)create it to converge.
			created, cerr := r.client.Create(ctx, winclient.DirectoryInput{
				Path:          path,
				CreateParents: plan.CreateParentDirectories.ValueBool(),
				Attributes:    attrs,
			})
			if cerr != nil {
				addDirectoryDiag(&resp.Diagnostics, "Update", cerr)
				return
			}
			ds = created
		} else {
			addDirectoryDiag(&resp.Diagnostics, "Update", err)
			return
		}
	}

	applyDirectoryState(&plan, ds, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete removes the Windows directory.
//
// Idempotent via the client: a missing directory is a silent no-op (EC-5).
func (r *windowsDirectoryResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsDirectoryModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, directoryDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	path := state.Path.ValueString()
	if path == "" {
		path = state.ID.ValueString()
	}

	tflog.Debug(ctx, "windows_directory Delete", map[string]interface{}{"path": path})

	if err := r.client.Delete(ctx, path, state.RecursiveDelete.ValueBool()); err != nil {
		addDirectoryDiag(&resp.Diagnostics, "Delete", err)
	}
}

// ImportState imports a directory by its absolute Windows path.
//
// ID format: the absolute path itself (e.g. "C:\ProgramData\app\logs").
// recursive_delete and create_parent_directories fall back to their schema
// defaults, since neither is observable on the host (EC-7).
func (r *windowsDirectoryResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// #568: bound the import remote calls with the resource default
	// (no prior state exists at import time to honour timeouts from).
	ctx, cancel := context.WithTimeout(ctx, directoryDefaultTimeout)
	defer cancel()

	path := req.ID
	if path == "" {
		resp.Diagnostics.AddError("Invalid import ID", "Import ID must be the absolute Windows path of the directory.")
		return
	}

	if r.client == nil {
		resp.Diagnostics.AddError("Provider not configured",
			"ImportState needs a configured provider client. Configure the windows provider (or WINDOWS_* environment) and retry the import.")
		return
	}

	tflog.Debug(ctx, "windows_directory ImportState", map[string]interface{}{"path": path})

	ds, err := r.client.Read(ctx, path)
	if err != nil {
		addDirectoryDiag(&resp.Diagnostics, "ImportState", err)
		return
	}
	if ds == nil {
		resp.Diagnostics.AddError(
			"Import failed: directory not found",
			fmt.Sprintf("Directory %q does not exist on the target host. Verify the path, or use config+apply to create it.", path),
		)
		return
	}

	model := windowsDirectoryModel{
		Path:                    types.StringValue(path),
		RecursiveDelete:         types.BoolValue(false),
		CreateParentDirectories: types.BoolValue(true),
		Timeouts:                dirNullTimeouts(),
	}
	applyDirectoryState(&model, ds, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// dirNullTimeouts returns a null timeouts value carrying the schema's
// attribute types. The zero timeouts.Value wraps an object with NO attribute
// types, which the framework rejects on State.Set — the failure mode on
// import, where there is no prior state to copy the value from.
func dirNullTimeouts() timeouts.Value {
	return timeouts.Value{Object: types.ObjectNull(map[string]attr.Type{
		"create": types.StringType,
		"read":   types.StringType,
		"update": types.StringType,
		"delete": types.StringType,
	})}
}

// directoryAttributesCanonicalOrderValidator rejects non-canonical
// attribute order at plan time (strategy B+). Rewriting a known List config
// value at plan time is rejected by Terraform core ("Provider produced
// invalid plan"), so duplicates and scrambled order must fail fast with an
// explicit diagnostic instead of being normalised: duplicates are reported
// by listvalidator.UniqueValues, and this validator requires the remaining
// values to follow the canonical hidden < readonly < system order
// (ordered subsets allowed, e.g. [hidden, system]). Null and unknown lists
// pass through; unknown keywords are left untouched so they still surface
// as a DirectoryErrorInvalidInput diagnostic at apply time.
type directoryAttributesCanonicalOrderValidator struct{}

func (directoryAttributesCanonicalOrderValidator) Description(_ context.Context) string {
	return "attributes must be unique and in canonical order: hidden, readonly, system."
}

func (v directoryAttributesCanonicalOrderValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (directoryAttributesCanonicalOrderValidator) ValidateList(ctx context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	// A known list may still carry null/unknown elements (e.g. a computed
	// value flowing into the plan). Like listvalidator.UniqueValues, ignore
	// those and leave convergence to apply time instead of failing on a
	// framework ElementsAs conversion error.
	for _, e := range req.ConfigValue.Elements() {
		if e.IsNull() || e.IsUnknown() {
			return
		}
	}
	var raw []string
	resp.Diagnostics.Append(req.ConfigValue.ElementsAs(ctx, &raw, false)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rank := map[string]int{
		winclient.DirectoryAttributeHidden:   0,
		winclient.DirectoryAttributeReadOnly: 1,
		winclient.DirectoryAttributeSystem:   2,
	}
	last := -1
	for _, a := range raw {
		r, ok := rank[a]
		if !ok {
			return // unknown keywords surface as DirectoryErrorInvalidInput at apply time
		}
		if r <= last {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid attributes order",
				fmt.Sprintf("attributes %q must be unique and in canonical order: hidden, readonly, system", raw))
			return
		}
		last = r
	}
}

// directoryNoTraversalValidator rejects ".." segments and wildcards in
// windows_directory paths. The directory path regex already blocks most
// illegal characters, but it permits ".." segments (e.g. `C:\foo\..\bar` or
// the forward-slash variant `C:\foo/../bar`), which would resolve outside
// the declared tree. Trailing separators are allowed for directories, unlike
// windows_file.
type directoryNoTraversalValidator struct{}

func (v directoryNoTraversalValidator) Description(_ context.Context) string {
	return `must not contain ".." segments or wildcards`
}
func (v directoryNoTraversalValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}
func (v directoryNoTraversalValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	p := req.ConfigValue.ValueString()
	if containsDotDotSegment(p) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid path",
			fmt.Sprintf(`path %q must not contain ".." segments`, p))
		return
	}
	if containsPathWildcard(p) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid path",
			fmt.Sprintf("path %q must not contain wildcards", p))
	}
	validateFinalPathSegment(p, req.Path, &resp.Diagnostics)
}

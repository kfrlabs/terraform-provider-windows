// Package provider - resource_windows_iis_binding implements the full
// Terraform resource lifecycle for windows_iis_binding.
//
// One IIS binding on one site (New-WebBinding -SslFlags /
// Remove-WebBinding, AddSslCertificate / RemoveSslCertificate for the
// certificate pair, Start-Website when the site's serverAutoStart asks for
// it). The binding identity is "<site>|<protocol>|<bindingInformation>"
// (bindingInformation is "IP:port:hostheader", e.g. "*:443:example.com").
//
// site_name, protocol, ip_address, port and host_header are Required (or
// defaulted) and ForceNew: they identify the listener. require_sni,
// certificate_thumbprint and certificate_store_name are updated in place
// (remove plus re-add in one script) — except on hostile host headers
// (backtick, '$()', '${}', brackets), where ModifyPlan forces
// delete+create replacement instead (F12): the native in-place mutation
// cannot survive the cmdlets' internal match failure on such headers. An
// SSH-port lockout guard refuses to
// bind the management port (provider port plus probed ManagementPath
// ServerPort) fail-closed with would_lock_out before anything is applied.
//
// Spec alignment: windows_iis_binding spec v1 (issue #285).
// Framework:      terraform-plugin-framework v1.19.0.
package provider

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

// ---------------------------------------------------------------------------
// Interface assertions
// ---------------------------------------------------------------------------

var (
	_ resource.Resource                     = (*windowsIISBindingResource)(nil)
	_ resource.ResourceWithConfigure        = (*windowsIISBindingResource)(nil)
	_ resource.ResourceWithImportState      = (*windowsIISBindingResource)(nil)
	_ resource.ResourceWithConfigValidators = (*windowsIISBindingResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*windowsIISBindingResource)(nil)
)

// NewWindowsIISBindingResource is the constructor registered in provider.go.
func NewWindowsIISBindingResource() resource.Resource {
	return &windowsIISBindingResource{}
}

// windowsIISBindingResource is the TPF resource type for windows_iis_binding.
type windowsIISBindingResource struct {
	binding winclient.WindowsIISBindingClient
}

// iisBindingDefaultTimeout is the fallback per-operation timeout when the
// user does not provide a `timeouts {}` block. Binding operations are
// normally fast, but a stalled PowerShell/SSH session must never block
// Terraform forever: every CRUD handler bounds its work with this default.
const iisBindingDefaultTimeout = 10 * time.Minute

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

// windowsIISBindingModel is the Terraform state/plan model for
// windows_iis_binding. Every tfsdk tag matches an attribute key in
// windowsIISBindingSchemaDefinition.
type windowsIISBindingModel struct {
	ID                    types.String `tfsdk:"id"`
	SiteName              types.String `tfsdk:"site_name"`
	Protocol              types.String `tfsdk:"protocol"`
	IPAddress             types.String `tfsdk:"ip_address"`
	Port                  types.Int64  `tfsdk:"port"`
	HostHeader            types.String `tfsdk:"host_header"`
	RequireSNI            types.Bool   `tfsdk:"require_sni"`
	CertificateThumbprint types.String `tfsdk:"certificate_thumbprint"`
	// CertificateHash is the Computed alias of CertificateThumbprint under
	// the twin data source's name (#760); always the exact same value.
	CertificateHash      types.String   `tfsdk:"certificate_hash"`
	CertificateStoreName types.String   `tfsdk:"certificate_store_name"`
	BindingInformation   types.String   `tfsdk:"binding_information"`
	Timeouts             timeouts.Value `tfsdk:"timeouts"`
}

// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

// Metadata sets the resource type name.
func (r *windowsIISBindingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_iis_binding"
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

// Schema returns the complete TPF schema for the windows_iis_binding resource.
func (r *windowsIISBindingResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = windowsIISBindingSchemaDefinition(ctx)
}

// windowsIISBindingSchemaDefinition returns the complete TPF schema for
// windows_iis_binding. The identity attributes (site_name, protocol,
// ip_address, port, host_header) are ForceNew; require_sni,
// certificate_thumbprint and certificate_store_name are updated in place;
// binding_information is Computed (the canonical "IP:port:hostheader").
//
// #632 decision — no computed ssl_flags attribute on this resource: only
// bit 0 is managed (require_sni), unmanaged bits above it are preserved
// silently on Update by the winclient derivation, and the full observed
// value is already exposed read-only by the windows_iis_binding data
// source (ssl_flags). Adding a Computed attribute here would change the
// state shape and require a docs regeneration for no managed meaning,
// so the resource deliberately keeps modelling bit 0 only.
func windowsIISBindingSchemaDefinition(ctx context.Context) schema.Schema {
	return schema.Schema{
		MarkdownDescription: "Manages one IIS binding on a site on a remote Windows host via SSH and PowerShell " +
			"(`WebAdministration` module: `New-WebBinding -SslFlags`, `Remove-WebBinding`, `AddSslCertificate` / " +
			"`RemoveSslCertificate`, `Start-Website`).\n\n" +
			"The binding identity is `<site>|<protocol>|<bindingInformation>` (`bindingInformation` is " +
			"`IP:port:hostheader`, e.g. `*:443:example.com`). `site_name`, `protocol`, `ip_address`, `port` " +
			"and `host_header` identify the listener and are immutable after creation (ForceNew); `require_sni`, " +
			"`certificate_thumbprint` and `certificate_store_name` are updated in place (the binding is removed " +
			"and re-added with the new certificate/SNI pair in one script).\n\n" +
			"`certificate_thumbprint` and `require_sni` need `protocol = \"https\"`, and `protocol = \"https\"` " +
			"requires `certificate_thumbprint` (except a certless hostile-SNI binding: `require_sni = true` with a " +
			"hostile host header, which cannot carry a certificate); `require_sni = true` " +
			"additionally needs a `host_header` (SNI selects the certificate by server name). Certificates live " +
			"in `Cert:\\LocalMachine\\<store>` and are managed by `windows_certificate` — they are never created " +
			"implicitly, and a certificate without a private key is refused.\n\n" +
			"Safety: creating a binding on the SSH management port is refused fail-closed (`would_lock_out`): " +
			"binding HTTP.sys to the port the provider's own session arrived on risks cutting the management " +
			"connection.\n\n" +
			"If auto-starting the site after creation fails, the binding is recorded in state (tainted) and " +
			"creation returns an error; fix the cause and re-apply (replace) to retry.\n\n" +
			"Requires IIS on the target host: install it with the `windows_feature` resource (`Web-Server`; " +
			"add `Web-Mgmt-Console` / `Web-Scripting-Tools` for the `WebAdministration` module on Server Core).\n\n" +
			"**Timeouts, IIS write locking and the stall watchdog:** IIS operations (reads and writes) are " +
			"aborted with a timeout diagnostic (including `bytes_before_stall` / time-to-first-byte " +
			"context) after 60 seconds without a single byte of output on stdout or stderr, so a " +
			"legitimate operation that stays silent longer than 60 seconds now fails instead of " +
			"running until `timeouts {}` expires. Write operations wait for the global IIS write lock " +
			"before executing; `timeouts {}` budgets that lock wait and the execution separately, so " +
			"worst-case wall time queued behind other IIS writers can reach about 2x the configured " +
			"value; the lock-wait timeout error suggests retrying with `-parallelism=1`. Once the " +
			"lock is acquired, execution runs on a fresh budget of the configured " +
			"value rather than the time remaining on the original deadline (the original " +
			"deadline no longer bounds execution); cancelling the Terraform operation " +
			"explicitly still aborts execution promptly — execution remains bounded " +
			"by that fresh budget and, for IIS envelope calls, by the 60-second no-output watchdog.\n\n" +
			"Import format: `<site>|<protocol>|<bindingInformation>` (e.g. `web|https|*:443:example.com`).",

		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Resource identifier: `<site>|<protocol>|<bindingInformation>`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},

			"site_name": schema.StringAttribute{
				Required: true,
				Description: "Owning IIS site. 1-64 characters; must not contain `/ \\ [ ] : ; , ? * \" < > |` " +
					"and must not have leading or trailing spaces. The site must already exist (manage it with " +
					"`windows_iis_site`); it is never created implicitly. Immutable after creation (ForceNew).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringvalidator.LengthBetween(1, 64),
					iisSiteNameValidator{},
				},
			},

			"protocol": schema.StringAttribute{
				Required:    true,
				Description: "Binding protocol. One of `http`, `https` (case-insensitive, canonical lower-case). Immutable after creation (ForceNew).",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					iisBindingProtocolValidator{},
				},
			},

			"ip_address": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("*"),
				Description: "IP address to listen on (`\"*\"` listens on all unassigned addresses; zone IDs are rejected). The configured spelling is preserved in state; the canonical form (`netip`: lower-case, compressed IPv6) appears in `binding_information` and `id`. Immutable after creation (ForceNew). Defaults to `\"*\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					iisBindingIPAddressValidator{},
				},
			},

			"port": schema.Int64Attribute{
				Required:    true,
				Description: "Port to listen on (1-65535). Binding the SSH management port is refused fail-closed (`would_lock_out`). Immutable after creation (ForceNew).",
				PlanModifiers: []planmodifier.Int64{
					int64planmodifier.RequiresReplace(),
				},
				Validators: []validator.Int64{
					int64validator.Between(1, 65535),
				},
			},

			"host_header": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString(""),
				Description: "Host header (server name). Empty means the catch-all binding. Must not contain `|`, `:` or whitespace. Required when `require_sni` is true. The configured spelling is preserved in state; the lower-case canonical form appears in `binding_information` and `id`. Immutable after creation (ForceNew). Defaults to `\"\"`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					iisBindingHostHeaderValidator{},
				},
			},

			"require_sni": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Whether the binding requires Server Name Indication (`SslFlags` bit 0). Needs `protocol = \"https\"` and a non-empty `host_header`. Updated in place. Defaults to `false`. Only bit 0 is managed: in-place updates preserve any unmanaged `SslFlags` bits above bit 0 (e.g. the central certificate store bit), so drift in those upper bits is invisible to this resource — read the full observed `ssl_flags` value through the `windows_iis_binding` data source to observe it.",
			},

			"certificate_thumbprint": schema.StringAttribute{
				Optional: true,
				Description: "Thumbprint of the certificate to bind (`Cert:\\LocalMachine\\<store>`). 40 hex characters (spaces allowed, case-insensitive). Needs `protocol = \"https\"`, and is required for `https` bindings (except the certless hostile-SNI shape: `require_sni = true` with a hostile host header, which cannot carry a certificate); omit (null) for `http`. The certificate must already exist (manage it with `windows_certificate`) and carry a private key. Updated in place. The configured spelling is preserved in state while it matches the bound certificate; an out-of-band change surfaces the observed canonical thumbprint (upper-case without spaces). " +
					"On an in-place update that dispatches no new thumbprint (keep mode: a null or unknown plan thumbprint with no thumbprint in prior state to reconcile), the bound certificate is left unchanged, except that an SNI flip (`require_sni` change) re-binds the same certificate under the new HTTP.sys key and fails loud if that cannot be verified. For a hostile-header binding (a `host_header` the WebAdministration cmdlets cannot match internally), an in-place `require_sni`/certificate change with the header known at plan time goes through replacement (delete plus create) at the Terraform layer; a keep-mode SNI flip that reaches an in-place update anyway (for example with an unknown plan header) and whose previously bound certificate pair cannot be verified fails loud before any change is made, rather than deciding from unverifiable scan values. Removing `certificate_thumbprint` from config while prior state holds a thumbprint still reconciles as an explicit detach, and an explicit `\"\"` detaches where legal; both are refused on `https` except the certless hostile-SNI shape. Known limit: `http` bindings do not observe HTTP.sys-only certificates, so an out-of-band certificate on an `http` binding may not surface as drift. Under the central certificate store bit (`SslFlags` bit 1; observable through the `windows_iis_binding` data source `ssl_flags`), the host carries no per-binding certificate hash (`certificate_hash` reads empty there), so the configured thumbprint is preserved in state while that bit is set.",
				Validators: []validator.String{
					iisBindingThumbprintValidator{},
				},
			},

			"certificate_hash": schema.StringAttribute{
				Computed:    true,
				Description: "Computed alias of `certificate_thumbprint` under the name used by the twin `windows_iis_binding` data source (#760). Always carries exactly the same value as `certificate_thumbprint` in state: null when no certificate is bound, the configured spelling while it matches the bound certificate, and the observed canonical thumbprint (upper-case without spaces) on out-of-band drift. Configure `certificate_thumbprint`, never this attribute.",
			},

			"certificate_store_name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Default:     stringdefault.StaticString("My"),
				Description: "LocalMachine store holding the certificate. One of `My`, `WebHosting` (case-insensitive, canonical exact spelling). Only meaningful alongside `certificate_thumbprint`. Updated in place. Defaults to `My`.",
				Validators: []validator.String{
					iisBindingStoreNameValidator{},
				},
			},

			"binding_information": schema.StringAttribute{
				Computed:    true,
				Description: "Canonical binding information (`IP:port:hostheader`, e.g. `*:443:example.com`; IPv6 addresses are bracketed).",
			},

			// Per-operation timeouts (terraform-plugin-framework-timeouts).
			// Create/Read/Update/Delete each default to
			// iisBindingDefaultTimeout so a stalled or severed remote
			// command surfaces a timeout diagnostic instead of blocking
			// Terraform indefinitely.
			"timeouts": timeoutsAttribute(ctx, iisBindingTimeoutsOpts),
		},
	}
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

// iisBindingProtocolValidator accepts http/https case-insensitively at
// plan time, mirroring winclient.CanonicalizeIISBindingProtocol (lower-case
// canonical form). The strict stringvalidator.OneOf it replaces rejected
// e.g. "HTTP" before canonicalisation ran (F19).
type iisBindingProtocolValidator struct{}

func (v iisBindingProtocolValidator) Description(_ context.Context) string {
	return "Binding protocol must be http or https (case-insensitive)."
}

func (v iisBindingProtocolValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingProtocolValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := winclient.CanonicalizeIISBindingProtocol(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid protocol", err.Error())
	}
}

// iisBindingStoreNameValidator accepts My/WebHosting case-insensitively at
// plan time, mirroring winclient.CanonicalizeIISBindingStoreName (exact
// canonical spelling). Same F19 inconsistency as protocol.
type iisBindingStoreNameValidator struct{}

func (v iisBindingStoreNameValidator) Description(_ context.Context) string {
	return "Certificate store name must be My or WebHosting (case-insensitive)."
}

func (v iisBindingStoreNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingStoreNameValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if _, err := winclient.CanonicalizeIISBindingStoreName(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid certificate store name", err.Error())
	}
}

// iisBindingIPAddressValidator accepts "*" or a parseable IP address
// without a zone ID at plan time (canonicalisation happens in the CRUD
// handlers via winclient.NormalizeIISBindingIPAddress).
type iisBindingIPAddressValidator struct{}

func (v iisBindingIPAddressValidator) Description(_ context.Context) string {
	return "IP address must be \"*\" or a valid IPv4/IPv6 address without a zone ID."
}

func (v iisBindingIPAddressValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingIPAddressValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	raw := req.ConfigValue.ValueString()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "*" {
		return
	}
	if strings.Contains(trimmed, "[") || strings.Contains(trimmed, "]") {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid IP address",
			fmt.Sprintf("ip_address must be \"*\" or a bare IP address without brackets (remove \"[\" and \"]\"); got %q.", raw),
		)
		return
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid IP address",
			fmt.Sprintf("ip_address must be \"*\" or a valid IPv4/IPv6 address; got %q.", raw),
		)
		return
	}
	if zone := addr.Zone(); zone != "" {
		resp.Diagnostics.AddAttributeError(
			req.Path,
			"Invalid IP address",
			fmt.Sprintf("ip_address must not carry a zone ID (%q); got %q.", zone, raw),
		)
	}
}

// iisBindingHostHeaderValidator mirrors
// winclient.ValidateIISBindingHostHeader at plan time: the header is the
// last bindingInformation segment and the import-ID-safe alphabet, so "|",
// ":" and whitespace are rejected.
type iisBindingHostHeaderValidator struct{}

func (v iisBindingHostHeaderValidator) Description(_ context.Context) string {
	return "Host header must not contain \"|\", \":\" or whitespace."
}

func (v iisBindingHostHeaderValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingHostHeaderValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	val := req.ConfigValue.ValueString()
	if err := winclient.ValidateIISBindingHostHeader(val); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid host header", err.Error())
	}
}

// iisBindingThumbprintValidator accepts a 40-hex thumbprint (spaces
// tolerated, case-insensitive) at plan time. Null, unknown and empty
// values mean "no certificate" and are skipped.
type iisBindingThumbprintValidator struct{}

func (v iisBindingThumbprintValidator) Description(_ context.Context) string {
	return "Certificate thumbprint must be 40 hex characters (spaces allowed)."
}

func (v iisBindingThumbprintValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingThumbprintValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if strings.TrimSpace(req.ConfigValue.ValueString()) == "" {
		return
	}
	if _, err := winclient.NormalizeIISBindingThumbprint(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid certificate thumbprint", err.Error())
	}
}

// iisBindingHTTPSNeedsCertificateDetail is the shared detail text for the
// https-needs-a-certificate errors: the config validator (#571) raises it
// at plan time and the Update guard (#661) reuses it verbatim at apply.
const iisBindingHTTPSNeedsCertificateDetail = "https bindings require certificate_thumbprint: set it to the thumbprint of the certificate to bind (omit it only for http bindings; the certless hostile-SNI shape — require_sni = true with a hostile host header — is the sole exception)."

// iisBindingConfigValidator cross-checks the https-only matrix at plan
// time: certificate_thumbprint and require_sni need protocol https, https
// bindings require a certificate_thumbprint (except certless hostile-SNI
// bindings, whose hostname cannot carry a certificate), and require_sni
// additionally needs a host header (SNI selects the certificate by server
// name). Unknown values defer to the client-side check instead of erroring
// early.
type iisBindingConfigValidator struct{}

func (v iisBindingConfigValidator) Description(_ context.Context) string {
	return "Validates that certificate_thumbprint and require_sni are only set for https bindings, that https bindings require certificate_thumbprint (except certless hostile-SNI bindings), and that require_sni has a host header."
}

func (v iisBindingConfigValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v iisBindingConfigValidator) ValidateResource(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var protocol types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("protocol"), &protocol)...)
	var requireSNI types.Bool
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("require_sni"), &requireSNI)...)
	var hostHeader types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("host_header"), &hostHeader)...)
	var thumbprint types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("certificate_thumbprint"), &thumbprint)...)
	var storeName types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("certificate_store_name"), &storeName)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if protocol.IsNull() || protocol.IsUnknown() {
		return
	}
	proto := strings.ToLower(strings.TrimSpace(protocol.ValueString()))
	thumbSet := !thumbprint.IsNull() && !thumbprint.IsUnknown() && strings.TrimSpace(thumbprint.ValueString()) != ""
	if !thumbSet && !storeName.IsNull() && !storeName.IsUnknown() {
		if canon, err := winclient.CanonicalizeIISBindingStoreName(storeName.ValueString()); err == nil && canon != winclient.IISBindingStoreMy {
			resp.Diagnostics.AddAttributeWarning(path.Root("certificate_store_name"), "Certificate_store_name without a certificate",
				fmt.Sprintf("certificate_store_name = %q is ignored without certificate_thumbprint (no certificate is bound, so the store carries no host meaning); omit it or set certificate_thumbprint.", storeName.ValueString()))
		}
	}
	if thumbSet && proto != winclient.IISBindingProtocolHTTPS {
		resp.Diagnostics.AddAttributeError(path.Root("certificate_thumbprint"), "Certificate_thumbprint needs HTTPS",
			fmt.Sprintf("certificate_thumbprint requires protocol = \"https\" (SNI certificates cannot ride a clear-text binding); got protocol %q.", protocol.ValueString()))
	}
	// https needs a certificate (#571): a certless https binding serves no
	// TLS (or silently inherits a netsh-managed HTTP.sys certificate this
	// provider does not own), so fail at plan time instead of creating it.
	// Sole exception: the certless hostile-SNI shape (require_sni = true
	// with a hostile host header), whose hostname cannot carry a
	// certificate at all (the F20 limitation below) — that shape stays
	// legal. Unknown thumbprint/SNI/host values defer to the apply-side
	// checks (the provider Update guard and the winclient Update guard,
	// #661) rather than erroring on a value that may still resolve to a
	// certificate or to the exception.
	if proto == winclient.IISBindingProtocolHTTPS && !thumbSet && !thumbprint.IsUnknown() {
		hostileSNI := !requireSNI.IsNull() && !requireSNI.IsUnknown() && requireSNI.ValueBool() &&
			!hostHeader.IsNull() && !hostHeader.IsUnknown() &&
			winclient.IsIISBindingHostileHeader(hostHeader.ValueString())
		hostileUnknown := !requireSNI.IsNull() && !requireSNI.IsUnknown() && requireSNI.ValueBool() && hostHeader.IsUnknown()
		if !hostileSNI && !hostileUnknown && !requireSNI.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root("certificate_thumbprint"), "HTTPS needs a certificate",
				iisBindingHTTPSNeedsCertificateDetail)
		}
	}
	if requireSNI.IsNull() || requireSNI.IsUnknown() {
		return
	}
	if !requireSNI.ValueBool() {
		return
	}
	if proto != winclient.IISBindingProtocolHTTPS {
		resp.Diagnostics.AddAttributeError(path.Root("require_sni"), "Require_sni needs HTTPS",
			fmt.Sprintf("require_sni requires protocol = \"https\"; got protocol %q.", protocol.ValueString()))
		return
	}
	if hostHeader.IsUnknown() {
		return
	}
	// An omitted host_header (Optional+Computed+Default) reads as null in
	// Config, which is equivalent to the "" default for the SNI rule: SNI
	// selects the certificate by server name, so there is no valid
	// serverless spelling. Only unknown stays deferred (F19).
	if hostHeader.IsNull() || strings.TrimSpace(hostHeader.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(path.Root("require_sni"), "Require_sni needs a host header",
			"require_sni = true requires a non-empty host_header: SNI selects the certificate by server name.")
		return
	}
	// A hostile SNI hostname cannot carry a certificate (F20, proven live):
	// neither the WebAdministration AddSslCertificate call ('Value does not
	// fall within the expected range') nor 'netsh http add sslcert
	// hostnameport' (exit 1) can bind a certificate to an SNI hostname
	// containing a backtick, '$()', '${}' or brackets (HTTP.sys/MWA
	// limitation), while the bare binding creates fine. Fail closed at plan
	// time instead of proposing a replacement whose create step would fail.
	// Cert-less hostile SNI shapes stay legal, as do hostile bindings
	// without SNI (ForceNew replacement path, F12). Unknown thumbprints
	// defer to the apply-side check.
	if thumbSet && winclient.IsIISBindingHostileHeader(hostHeader.ValueString()) {
		resp.Diagnostics.AddAttributeError(path.Root("require_sni"), "Hostile SNI host header cannot carry a certificate",
			fmt.Sprintf("require_sni = true with host_header %q and certificate_thumbprint set cannot be bound: neither the WebAdministration AddSslCertificate call nor 'netsh http add sslcert hostnameport' accepts such an SNI hostname (backtick, '$()', '${}' or brackets) — HTTP.sys/MWA limitation. Use a plain hostname, drop the certificate, or set require_sni = false.", hostHeader.ValueString()))
	}
}

// ConfigValidators returns the resource-level cross-field validators.
func (r *windowsIISBindingResource) ConfigValidators(_ context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{
		iisBindingConfigValidator{},
	}
}

// ---------------------------------------------------------------------------
// ModifyPlan — ForceNew on hostile headers (F12)
// ---------------------------------------------------------------------------

// ModifyPlan forces replacement for in-place changes touching a hostile
// host header (F12, user-arbitrated 2026-11-29): the WebAdministration
// cmdlets cannot match such headers internally, so the native remove plus
// re-add in Update fails deterministically with 'Value does not fall
// within the expected range' and semi-mutates the host (SNI bit flipped,
// certificate lost). Replacement deletes then recreates the same identity
// through the Delete/Create paths, which both tolerate hostile headers via
// the applicationHost.config fallback (Delete: F06/F11; Create: F20).
// Replacement recreates the binding through Create, which writes exactly
// the managed SslFlags bit (0/1 from require_sni), so unmanaged bits
// above bit 0 are reset — the warning below states this.
// Deletion runs first (the framework default): the identical listener
// cannot be created twice, so create-before-destroy would always collide
// with already_exists/conflict. Plain-header updates are untouched and
// stay fully in place.
func (r *windowsIISBindingResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || req.State.Raw.IsNull() {
		return // create / destroy
	}
	var plan, prior windowsIISBindingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !iisBindingHostileReplacementNeeded(plan, prior) {
		return
	}
	resp.RequiresReplace = append(resp.RequiresReplace,
		path.Root("require_sni"),
		path.Root("certificate_thumbprint"),
		path.Root("certificate_store_name"),
	)
	hostile := prior.HostHeader.ValueString()
	if h := plan.HostHeader.ValueString(); winclient.IsIISBindingHostileHeader(h) {
		hostile = h
	}
	resp.Diagnostics.AddWarning(
		"Hostile host header forces replacement",
		fmt.Sprintf("The host header %q contains a sequence the WebAdministration cmdlets cannot match internally (backtick, '$()', '${}' or brackets), so the planned in-place change (require_sni/certificate) cannot be applied natively and would fail. Terraform will delete and recreate the binding with the same identity instead; both paths tolerate hostile headers via the applicationHost.config fallback. Replacement recreates the binding with exactly the managed SslFlags bit (0 or 1 from require_sni), so any unmanaged SslFlags bits above bit 0 on the existing binding are reset. Deletion runs first because the identical listener cannot be created twice.", hostile),
	)
}

// ---------------------------------------------------------------------------
// Configure
// ---------------------------------------------------------------------------

// Configure stores the provider-level SSH client and creates an
// IISBindingClient for this resource instance.
func (r *windowsIISBindingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c := configuredClient(req.ProviderData, &resp.Diagnostics)
	if c == nil {
		return
	}
	r.binding = winclient.NewIISBindingClient(c)
}

// ---------------------------------------------------------------------------
// Helpers: canonicalisation, input projection, state projection
// ---------------------------------------------------------------------------

// canonicalIISBindingPlan resolves the configured identity fields to their
// canonical forms: lower-case protocol, netip IP ("*" stays "*"),
// lower-case host, validated port. Attribute validators already enforce
// the shapes; errors here surface as attribute diagnostics.
func canonicalIISBindingPlan(m windowsIISBindingModel) (protocol, ip, host string, port int64, diags diag.Diagnostics) {
	protocol, err := winclient.CanonicalizeIISBindingProtocol(m.Protocol.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root("protocol"), "Invalid protocol", err.Error())
		return "", "", "", 0, diags
	}
	ip, err = winclient.NormalizeIISBindingIPAddress(m.IPAddress.ValueString())
	if err != nil {
		diags.AddAttributeError(path.Root("ip_address"), "Invalid IP address", err.Error())
		return "", "", "", 0, diags
	}
	host = winclient.NormalizeIISBindingHostHeader(m.HostHeader.ValueString())
	if err := winclient.ValidateIISBindingHostHeader(m.HostHeader.ValueString()); err != nil {
		diags.AddAttributeError(path.Root("host_header"), "Invalid host header", err.Error())
		return "", "", "", 0, diags
	}
	port = m.Port.ValueInt64()
	if err := winclient.ValidateIISBindingPort(port); err != nil {
		diags.AddAttributeError(path.Root("port"), "Invalid port", err.Error())
		return "", "", "", 0, diags
	}
	return protocol, ip, host, port, diags
}

// modelToIISBindingCreateInput converts a Terraform plan model to an
// IISBindingInput for Create: null/unknown in-place attributes stay nil
// and are never sent to the host.
func modelToIISBindingCreateInput(m windowsIISBindingModel, protocol, ip, host string, port int64) winclient.IISBindingInput {
	in := winclient.IISBindingInput{
		SiteName:             m.SiteName.ValueString(),
		Protocol:             protocol,
		IPAddress:            ip,
		Port:                 port,
		HostHeader:           host,
		CertificateStoreName: winclient.IISBindingStoreMy,
	}
	if !m.RequireSNI.IsNull() && !m.RequireSNI.IsUnknown() {
		v := m.RequireSNI.ValueBool()
		in.RequireSNI = &v
	}
	if !m.CertificateThumbprint.IsNull() && !m.CertificateThumbprint.IsUnknown() &&
		strings.TrimSpace(m.CertificateThumbprint.ValueString()) != "" {
		if norm, err := winclient.NormalizeIISBindingThumbprint(m.CertificateThumbprint.ValueString()); err == nil {
			in.CertificateThumbprint = &norm
		} else {
			raw := strings.TrimSpace(m.CertificateThumbprint.ValueString())
			in.CertificateThumbprint = &raw
		}
		if !m.CertificateStoreName.IsNull() && !m.CertificateStoreName.IsUnknown() {
			if canon, err := winclient.CanonicalizeIISBindingStoreName(m.CertificateStoreName.ValueString()); err == nil {
				in.CertificateStoreName = canon
			}
		}
	}
	return in
}

// iisBindingEffectiveThumbprint resolves a thumbprint model value to its
// comparison form: the normalised canonical spelling (upper-case hex
// without spaces) when parseable, else the trimmed raw spelling, else "".
// Both sides of every comparison must go through this helper: since state
// preserves the configured spelling (which may be spaced or lower-case),
// comparing a normalised plan against a merely trimmed prior would report
// a spurious change for the same certificate (second-wave hardening,
// 2026-11-17).
func iisBindingEffectiveThumbprint(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	if norm, err := winclient.NormalizeIISBindingThumbprint(v.ValueString()); err == nil {
		return norm
	}
	return strings.TrimSpace(v.ValueString())
}

// iisBindingEffectiveStoreName resolves a store value to its canonical
// spelling for comparison (case-insensitive via
// winclient.CanonicalizeIISBindingStoreName); unparseable values fall back
// to the trimmed raw spelling so invalid input never compares equal.
func iisBindingEffectiveStoreName(v types.String) string {
	if v.IsNull() || v.IsUnknown() {
		return ""
	}
	if canon, err := winclient.CanonicalizeIISBindingStoreName(v.ValueString()); err == nil {
		return canon
	}
	return strings.TrimSpace(v.ValueString())
}

// iisBindingInPlaceChanged reports whether any in-place attribute
// (require_sni, certificate_thumbprint, certificate_store_name) differs
// between plan and prior state. The store compares canonically
// (case-insensitive): "webhosting" vs "WebHosting" is the same store, so
// it must not trigger an Update loop (F19).
func iisBindingInPlaceChanged(plan, prior windowsIISBindingModel) bool {
	if !plan.RequireSNI.Equal(prior.RequireSNI) {
		return true
	}
	planThumb := iisBindingEffectiveThumbprint(plan.CertificateThumbprint)
	priorThumb := iisBindingEffectiveThumbprint(prior.CertificateThumbprint)
	if planThumb != priorThumb {
		return true
	}
	// The store only matters while a certificate is bound: an empty
	// effective thumbprint on both sides means "no certificate", and a
	// store-only drift then carries no host meaning.
	if planThumb != "" && iisBindingEffectiveStoreName(plan.CertificateStoreName) != iisBindingEffectiveStoreName(prior.CertificateStoreName) {
		return true
	}
	return false
}

// iisBindingHostileReplacementNeeded reports whether an update would
// natively mutate a binding whose host header is hostile on either side
// (F12): the planned in-place attributes (require_sni, certificate pair)
// differ between plan and prior state while the plan or prior host header
// carries a backtick, '$()', '${}' or brackets sequence. Host-header
// renames are already ForceNew via the attribute modifier; this covers the
// remaining shape — same hostile header, in-place fields flipping — which
// the native remove plus re-add cannot survive. Unknown headers defer
// (fail-open to the existing script-side fallback, which stays loud); plain
// headers never trigger.
func iisBindingHostileReplacementNeeded(plan, prior windowsIISBindingModel) bool {
	if plan.HostHeader.IsUnknown() || prior.HostHeader.IsUnknown() {
		return false
	}
	if !winclient.IsIISBindingHostileHeader(plan.HostHeader.ValueString()) &&
		!winclient.IsIISBindingHostileHeader(prior.HostHeader.ValueString()) {
		return false
	}
	return iisBindingInPlaceChanged(plan, prior)
}

// modelToIISBindingUpdateInput builds the Update input from plan and prior
// state. Untouched in-place attributes inherit the observed prior values
// so the remove plus re-add round-trips the live certificate instead of
// dropping it; an explicit null thumbprint removes the certificate ("").
func modelToIISBindingUpdateInput(plan, prior windowsIISBindingModel, protocol, ip, host string, port int64) winclient.IISBindingInput {
	in := winclient.IISBindingInput{
		SiteName:             plan.SiteName.ValueString(),
		Protocol:             protocol,
		IPAddress:            ip,
		Port:                 port,
		HostHeader:           host,
		CertificateStoreName: winclient.IISBindingStoreMy,
	}
	if !plan.RequireSNI.IsUnknown() {
		if plan.RequireSNI.IsNull() {
			if !prior.RequireSNI.IsNull() && !prior.RequireSNI.IsUnknown() {
				v := prior.RequireSNI.ValueBool()
				in.RequireSNI = &v
			}
		} else {
			v := plan.RequireSNI.ValueBool()
			in.RequireSNI = &v
		}
	}
	switch {
	case plan.CertificateThumbprint.IsUnknown():
		if !prior.CertificateThumbprint.IsNull() {
			// Round-trip the canonical spelling: the host only ever
			// holds the normalised form. An empty effective prior stays
			// nil (#661): explicit "" means detach, and an unknown plan
			// must never manufacture a detach from an empty prior.
			if v := iisBindingEffectiveThumbprint(prior.CertificateThumbprint); v != "" {
				in.CertificateThumbprint = &v
			}
		}
	case plan.CertificateThumbprint.IsNull():
		if prior.CertificateThumbprint.IsNull() || strings.TrimSpace(prior.CertificateThumbprint.ValueString()) == "" {
			in.CertificateThumbprint = nil
		} else {
			empty := ""
			in.CertificateThumbprint = &empty
		}
	default:
		if norm, err := winclient.NormalizeIISBindingThumbprint(plan.CertificateThumbprint.ValueString()); err == nil {
			in.CertificateThumbprint = &norm
		} else {
			raw := strings.TrimSpace(plan.CertificateThumbprint.ValueString())
			in.CertificateThumbprint = &raw
		}
	}
	store := plan.CertificateStoreName
	if store.IsNull() || store.IsUnknown() {
		store = prior.CertificateStoreName
	}
	if !store.IsNull() && !store.IsUnknown() {
		if canon, err := winclient.CanonicalizeIISBindingStoreName(store.ValueString()); err == nil {
			in.CertificateStoreName = canon
		}
	}
	return in
}

// iisBindingTimeoutsOpts declares which per-operation timeouts the resource exposes.
var iisBindingTimeoutsOpts = timeouts.Opts{
	Create: true,
	Read:   true,
	Update: true,
	Delete: true,
}

// iisBindingNullTimeouts returns a null timeouts value carrying the
// schema's attribute types. The zero timeouts.Value wraps an object with NO
// attribute types, which the framework rejects on State.Set — the failure
// mode on import, where there is no prior state to copy the value from.
func iisBindingNullTimeouts() timeouts.Value {
	attrTypes := map[string]attr.Type{}
	if iisBindingTimeoutsOpts.Create {
		attrTypes["create"] = types.StringType
	}
	if iisBindingTimeoutsOpts.Read {
		attrTypes["read"] = types.StringType
	}
	if iisBindingTimeoutsOpts.Update {
		attrTypes["update"] = types.StringType
	}
	if iisBindingTimeoutsOpts.Delete {
		attrTypes["delete"] = types.StringType
	}
	return timeouts.Value{Object: types.ObjectNull(attrTypes)}
}

// iisBindingPreserveIPSpelling keeps the configured ip_address spelling in
// state while it denotes the observed listener (netip normalisation), and
// surfaces the observed canonical address otherwise. Identity attributes
// cannot drift in place: a host-side change is a different binding, the
// Read-by-ID lookup misses, and the resource is dropped from state.
func iisBindingPreserveIPSpelling(plan types.String, observed string) types.String {
	if plan.IsNull() || plan.IsUnknown() {
		return types.StringValue(observed)
	}
	if norm, err := winclient.NormalizeIISBindingIPAddress(plan.ValueString()); err == nil && norm == observed {
		return plan
	}
	return types.StringValue(observed)
}

// iisBindingPreserveHostSpelling keeps the configured host_header spelling
// in state while it lower-cases to the observed header, and surfaces the
// observed header otherwise (same identity reasoning as
// iisBindingPreserveIPSpelling).
func iisBindingPreserveHostSpelling(plan types.String, observed string) types.String {
	if plan.IsNull() || plan.IsUnknown() {
		return types.StringValue(observed)
	}
	if winclient.NormalizeIISBindingHostHeader(plan.ValueString()) == observed {
		return plan
	}
	return types.StringValue(observed)
}

// iisBindingProjectThumbprint resolves the in-place certificate_thumbprint
// for state: the configured spelling is kept while it matches the bound
// certificate (hex-normalised comparison, so case/spacing differences are
// not drift); a genuine out-of-band change surfaces the observed canonical
// thumbprint (upper-case without spaces) so the next plan reconciles it,
// and an empty host side projects to null ("no certificate") — except an
// explicitly configured empty string (detach via "") keeps its planned ""
// spelling so the planned-"" vs state round-trip stays consistent (F24).
// A null or empty plan with a bound certificate is itself drift (someone
// bound a certificate out-of-band) and surfaces the observed value.
//
// F632-4 (CCS arm): under the central certificate store bit (SslFlags
// bit 1) the host carries no per-binding certificate hash — IIS reports
// certificateHash as empty by design while the certificate resolves from
// the central store by hostname — so an empty observed thumbprint against
// a known non-empty configured thumbprint is unobservable-by-design, not
// "no certificate". Echo the plan value in that arm only (same precedent
// as the empty-host store preservation in iisBindingStateToModel): Read
// passes prior state as the plan model, so refresh becomes diff-free, and
// Update passes the real plan, so a rotated thumbprint sticks. Unknown-
// plan, null-plan and explicitly-empty-plan arms are unchanged.
func iisBindingProjectThumbprint(plan types.String, observed string, observedSslFlags int64) types.String {
	obsNorm, obsErr := winclient.NormalizeIISBindingThumbprint(observed)
	if plan.IsUnknown() {
		if obsErr != nil {
			return types.StringNull()
		}
		return types.StringValue(obsNorm)
	}
	if plan.IsNull() {
		if obsErr != nil {
			return types.StringNull()
		}
		return types.StringValue(obsNorm)
	}
	// Explicitly configured empty string (detach via ""): while nothing is
	// bound the planned spelling is preserved verbatim (mirroring
	// iisBindingPreserveIPSpelling/iisBindingPreserveHostSpelling), so
	// plan "" round-trips to state "" instead of null. A bound certificate
	// alongside an empty plan is drift and surfaces the observed value.
	if strings.TrimSpace(plan.ValueString()) == "" {
		if obsErr != nil {
			return plan
		}
		return types.StringValue(obsNorm)
	}
	planNorm, planErr := winclient.NormalizeIISBindingThumbprint(plan.ValueString())
	// F632-4 CCS arm: bit 1 set, empty observed hash, known non-empty plan
	// (planErr == nil here excludes the explicitly-empty arm above) —
	// echo the plan spelling verbatim.
	if planErr == nil && strings.TrimSpace(observed) == "" && observedSslFlags&2 != 0 {
		return plan
	}
	if planErr != nil || obsErr != nil || planNorm != obsNorm {
		if obsErr != nil {
			return types.StringNull()
		}
		return types.StringValue(obsNorm)
	}
	return plan
}

// iisBindingPreserveProtocolSpelling keeps the configured protocol spelling
// in state while it canonicalises to the observed protocol (lower-case),
// and surfaces the observed canonical protocol otherwise. Without this,
// a config of "HTTPS" would perpetually diff against the canonical "https"
// state despite RequiresReplace (F19).
func iisBindingPreserveProtocolSpelling(plan types.String, observed string) types.String {
	if plan.IsNull() || plan.IsUnknown() {
		return types.StringValue(observed)
	}
	if planCanon, planErr := winclient.CanonicalizeIISBindingProtocol(plan.ValueString()); planErr == nil {
		if obsCanon, obsErr := winclient.CanonicalizeIISBindingProtocol(observed); obsErr == nil && planCanon == obsCanon {
			return plan
		}
	}
	return types.StringValue(observed)
}

// iisBindingPreserveStoreSpelling keeps the configured store spelling in
// state while it canonicalises to the observed store (exact "My" /
// "WebHosting" spelling), and surfaces the observed store otherwise.
func iisBindingPreserveStoreSpelling(plan types.String, observed string) types.String {
	if plan.IsNull() || plan.IsUnknown() {
		return types.StringValue(observed)
	}
	if planCanon, planErr := winclient.CanonicalizeIISBindingStoreName(plan.ValueString()); planErr == nil {
		if obsCanon, obsErr := winclient.CanonicalizeIISBindingStoreName(observed); obsErr == nil && planCanon == obsCanon {
			return plan
		}
	}
	return types.StringValue(observed)
}

// iisBindingStateToModel projects an observed IISBindingState into a
// Terraform model. The ForceNew identity attributes keep the planned
// spelling (a known configured value can never be rewritten at plan time:
// the framework rejects a plan that disagrees with a non-null config when
// there is no prior state, so the canonical value-rewriting plan modifiers
// used to break every non-canonical create with "Provider produced invalid
// plan"). The host always stores the canonical form; it surfaces in the
// canonical `binding_information` and `id` either way, and every host call
// is built from the canonicalised input, so the spelling in state carries
// no host meaning. Identity attributes cannot drift in place (any
// host-side change is a different binding: the Read-by-ID lookup misses
// and the resource is dropped from state).
//
// The in-place certificate pair follows the windows_power_plan precedent
// (PreservePlanSpelling + genuine drift surfaces observed): while the
// configured spelling matches the bound certificate it is kept verbatim,
// and an out-of-band change surfaces the observed canonical thumbprint so
// the next plan reconciles it. An empty observed thumbprint is null; an
// empty observed store falls back to "My" so the default stays diff-free.
func iisBindingStateToModel(plan windowsIISBindingModel, s *winclient.IISBindingState) windowsIISBindingModel {
	m := windowsIISBindingModel{
		ID:                 types.StringValue(winclient.IISBindingID(s.SiteName, s.Protocol, s.BindingInformation)),
		SiteName:           plan.SiteName,
		Protocol:           iisBindingPreserveProtocolSpelling(plan.Protocol, s.Protocol),
		IPAddress:          iisBindingPreserveIPSpelling(plan.IPAddress, s.IPAddress),
		Port:               types.Int64Value(s.Port),
		HostHeader:         iisBindingPreserveHostSpelling(plan.HostHeader, s.HostHeader),
		RequireSNI:         types.BoolValue(s.RequireSNI),
		BindingInformation: types.StringValue(s.BindingInformation),
		Timeouts:           plan.Timeouts,
	}
	m.CertificateThumbprint = iisBindingProjectThumbprint(plan.CertificateThumbprint, s.CertificateThumbprint, s.SslFlags)
	// #760: certificate_hash is a Computed alias of certificate_thumbprint
	// under the twin data source's name — copy the projected value verbatim
	// (including null and the explicit-"" detach spelling) on every path
	// through this projection (Create/Read/Update/Import).
	m.CertificateHash = m.CertificateThumbprint
	if strings.TrimSpace(s.CertificateThumbprint) == "" {
		// No certificate is bound: the store carries no host meaning (the
		// config validator warns as much), so the planned spelling is
		// preserved instead of defaulting to "My" — otherwise a
		// warning-only plan (e.g. WebHosting with no thumbprint) fails
		// with "Provider produced inconsistent result after apply".
		if !plan.CertificateStoreName.IsNull() && !plan.CertificateStoreName.IsUnknown() {
			m.CertificateStoreName = plan.CertificateStoreName
		} else {
			m.CertificateStoreName = types.StringValue(winclient.IISBindingStoreMy)
		}
	} else if strings.TrimSpace(s.CertificateStoreName) == "" {
		m.CertificateStoreName = iisBindingPreserveStoreSpelling(plan.CertificateStoreName, winclient.IISBindingStoreMy)
	} else {
		m.CertificateStoreName = iisBindingPreserveStoreSpelling(plan.CertificateStoreName, strings.TrimSpace(s.CertificateStoreName))
	}
	return m
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

// Create adds the binding, binds the certificate when configured, and
// stores the resulting state. The SSH-port guard runs client-side before
// anything is applied.
func (r *windowsIISBindingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan windowsIISBindingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	createTimeout, diags := plan.Timeouts.Create(ctx, iisBindingDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()

	protocol, ip, host, port, diags := canonicalIISBindingPlan(plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	tflog.Debug(ctx, "Creating Windows IIS binding", map[string]any{
		"site_name": plan.SiteName.ValueString(),
		"protocol":  protocol,
		"port":      port,
	})

	state, err := r.binding.Create(ctx, modelToIISBindingCreateInput(plan, protocol, ip, host, port))
	if err != nil {
		addIISBindingDiag(&resp.Diagnostics, "Error creating Windows IIS binding", err)
		return
	}
	if state == nil {
		resp.Diagnostics.AddError(
			"Windows IIS binding not found",
			fmt.Sprintf("IIS binding %q was not found on site %q after creation.", winclient.BuildIISBindingInformation(ip, port, host), plan.SiteName.ValueString()),
		)
		return
	}

	m := iisBindingStateToModel(plan, state)
	m.Timeouts = plan.Timeouts
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)

	// #571/#661 taint contract (ADR-0012): the binding was created, but
	// the auto-start check/start of its site failed (serverAutoStart;
	// SiteStartFailed also covers a failed Get-ItemProperty probe, so the
	// diagnostic keeps the "check or start failed" wording rather than
	// claiming Start-Website specifically). The binding is persisted in
	// state above FIRST and only then reported as a hard error, so
	// Terraform records it tainted: the next apply replaces it, retrying
	// the create (and its auto-start) once the cause is fixed. There is
	// no tracked site_state attribute and no modify-plan retry.
	if state.SiteStartFailed {
		startCause := ""
		if state.SiteStartError != nil && strings.TrimSpace(*state.SiteStartError) != "" {
			startCause = ": " + strings.TrimSpace(*state.SiteStartError)
		}
		resp.Diagnostics.AddError("Site auto-start failed",
			fmt.Sprintf("IIS binding %q on site %q was created, but the site auto-start check or start failed%s. The binding is recorded in state (tainted) and creation has failed; fix the cause and re-apply (replace) to retry.", m.ID.ValueString(), plan.SiteName.ValueString(), startCause))
	}
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

// Read refreshes Terraform state from the live binding. A binding deleted
// out-of-band (or a site deleted out-of-band) removes the resource from
// state. The timeouts block is preserved from prior state (it is user
// configuration, not observed state).
func (r *windowsIISBindingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state windowsIISBindingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	readTimeout, diags := state.Timeouts.Read(ctx, iisBindingDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()

	site, protocol, bindingInfo, err := winclient.ParseIISBindingID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid resource ID", err.Error())
		return
	}

	tflog.Debug(ctx, "Reading Windows IIS binding", map[string]any{
		"site_name": site,
		"protocol":  protocol,
	})

	observed, err := r.binding.Read(ctx, site, protocol, bindingInfo)
	if err != nil {
		addIISBindingDiag(&resp.Diagnostics, "Error reading Windows IIS binding", err)
		return
	}
	if observed == nil {
		resp.State.RemoveResource(ctx)
		return
	}

	m := iisBindingStateToModel(state, observed)
	m.Timeouts = state.Timeouts
	m.SiteName = state.SiteName
	m.ID = state.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

// Update applies the in-place attributes (require_sni plus the certificate
// pair) by removing and re-adding the binding in one script. Identity
// attributes are ForceNew and never change here. When nothing in place
// changed, the host is simply re-read.
func (r *windowsIISBindingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, prior windowsIISBindingModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &prior)...)
	if resp.Diagnostics.HasError() {
		return
	}

	updateTimeout, diags := plan.Timeouts.Update(ctx, iisBindingDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, updateTimeout)
	defer cancel()

	protocol, ip, host, port, diags := canonicalIISBindingPlan(plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Identity attributes are ForceNew so they never change here.
	site := plan.SiteName.ValueString()
	tflog.Debug(ctx, "Updating Windows IIS binding", map[string]any{
		"site_name": site,
		"protocol":  protocol,
	})

	if !iisBindingInPlaceChanged(plan, prior) {
		// Nothing changed: refresh from the host instead of issuing a
		// no-op remove plus re-add.
		siteID, protoID, biID, err := winclient.ParseIISBindingID(prior.ID.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid resource ID", err.Error())
			return
		}
		observed, err := r.binding.Read(ctx, siteID, protoID, biID)
		if err != nil {
			addIISBindingDiag(&resp.Diagnostics, "Error updating Windows IIS binding", err)
			return
		}
		if observed == nil {
			resp.Diagnostics.AddError(
				"Windows IIS binding not found",
				fmt.Sprintf("IIS binding %q on site %q does not exist on the target host.", biID, siteID),
			)
			return
		}
		m := iisBindingStateToModel(plan, observed)
		m.Timeouts = plan.Timeouts
		m.SiteName = plan.SiteName
		m.ID = prior.ID
		resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
		return
	}

	updateIn := modelToIISBindingUpdateInput(plan, prior, protocol, ip, host, port)

	// #661 apply-side twin of the config validator's https-needs-a-certificate
	// rule: the validator defers unknown thumbprints, and a thumbprint that
	// resolves to a known null at apply (e.g. a certificate count toggling
	// to zero) would otherwise detach the last certificate from an https
	// binding. Unknown plan thumbprints never reject here (they inherit the
	// prior certificate in modelToIISBindingUpdateInput). The certless
	// hostile-SNI shape (effective SNI true with a hostile host header) is
	// the sole exception. Effective SNI is read purely from the built
	// input: a nil RequireSNI (unknown plan SNI) counts as not-SNI for the
	// guard, matching what winclient would dispatch (nil, not the prior
	// value), so the provider raises the attribute error itself instead of
	// deferring to a generic winclient rejection.
	effectiveSNI := updateIn.RequireSNI != nil && *updateIn.RequireSNI
	hostileSNI := effectiveSNI && winclient.IsIISBindingHostileHeader(host)
	if protocol == winclient.IISBindingProtocolHTTPS &&
		!plan.CertificateThumbprint.IsUnknown() &&
		iisBindingEffectiveThumbprint(plan.CertificateThumbprint) == "" &&
		iisBindingEffectiveThumbprint(prior.CertificateThumbprint) != "" &&
		!hostileSNI {
		resp.Diagnostics.AddAttributeError(path.Root("certificate_thumbprint"), "HTTPS needs a certificate",
			iisBindingHTTPSNeedsCertificateDetail)
		return
	}

	observed, err := r.binding.Update(ctx, updateIn)
	if err != nil {
		addIISBindingDiag(&resp.Diagnostics, "Error updating Windows IIS binding", err)
		return
	}
	if observed == nil {
		resp.Diagnostics.AddError(
			"Windows IIS binding not found",
			fmt.Sprintf("IIS binding %q on site %q does not exist on the target host.", winclient.BuildIISBindingInformation(ip, port, host), site),
		)
		return
	}

	m := iisBindingStateToModel(plan, observed)
	m.Timeouts = plan.Timeouts
	m.SiteName = plan.SiteName
	m.ID = prior.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

// Delete removes the SSL certificate binding (when https) and then the
// binding itself. A binding already gone out-of-band is already absent
// (no error).
func (r *windowsIISBindingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state windowsIISBindingModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	deleteTimeout, diags := state.Timeouts.Delete(ctx, iisBindingDefaultTimeout)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deleteTimeout)
	defer cancel()

	site, protocol, bindingInfo, err := winclient.ParseIISBindingID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid resource ID", err.Error())
		return
	}

	tflog.Debug(ctx, "Deleting Windows IIS binding", map[string]any{
		"site_name": site,
		"protocol":  protocol,
	})

	if err := r.binding.Delete(ctx, site, protocol, bindingInfo); err != nil {
		addIISBindingDiag(&resp.Diagnostics, "Error deleting Windows IIS binding", err)
	}
}

// ---------------------------------------------------------------------------
// ImportState
// ---------------------------------------------------------------------------

// ImportState adopts an existing binding by
// `<site>|<protocol>|<bindingInformation>`.
func (r *windowsIISBindingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	site, protocol, bindingInfo, err := winclient.ParseIISBindingID(strings.TrimSpace(req.ID))
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("Import ID must have the form <site>|<protocol>|<bindingInformation> (e.g. web|https|*:443:example.com); got %q: %s.", req.ID, err))
		return
	}

	tflog.Debug(ctx, "Importing Windows IIS binding", map[string]any{
		"site_name": site,
		"protocol":  protocol,
	})

	// No prior state exists at import time, so a configured timeouts.read
	// cannot be honoured; bound the remote call with the resource default.
	ctx, cancel := context.WithTimeout(ctx, iisBindingDefaultTimeout)
	defer cancel()

	observed, err := r.binding.Read(ctx, site, protocol, bindingInfo)
	if err != nil {
		addIISBindingDiag(&resp.Diagnostics, "Error importing Windows IIS binding", err)
		return
	}
	if observed == nil {
		resp.Diagnostics.AddError(
			"Windows IIS binding not found",
			fmt.Sprintf("IIS binding %q (%s) on site %q does not exist on the target host.", bindingInfo, protocol, site),
		)
		return
	}

	// Import starts from no prior state, so there are no user-configured
	// timeouts to preserve. The zero timeouts.Value carries no attribute
	// types and is rejected by State.Set — use a typed null instead (the
	// subsequent Read fills in the configured values).
	plan := windowsIISBindingModel{
		SiteName:   types.StringValue(observed.SiteName),
		Protocol:   types.StringValue(observed.Protocol),
		IPAddress:  types.StringValue(observed.IPAddress),
		Port:       types.Int64Value(observed.Port),
		HostHeader: types.StringValue(observed.HostHeader),
		RequireSNI: types.BoolValue(observed.RequireSNI),
		Timeouts:   iisBindingNullTimeouts(),
	}
	m := iisBindingStateToModel(plan, observed)
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

// ---------------------------------------------------------------------------
// Helper: addIISBindingDiag
// ---------------------------------------------------------------------------

// addIISBindingDiag appends a diagnostic from a binding client error.
// would_lock_out refusals keep their full guidance (naming the management
// port); other kinds are enriched with context fields when available.
func addIISBindingDiag(d *diag.Diagnostics, summary string, err error) {
	var be *winclient.IISBindingError
	if errors.As(err, &be) {
		detail := be.Message
		if len(be.Context) > 0 {
			var parts []string
			for k, v := range be.Context {
				parts = append(parts, fmt.Sprintf("%s=%s", k, v))
			}
			detail += "\n\nContext: " + strings.Join(parts, ", ")
		}
		if be.Cause != nil {
			detail += "\n\nCause: " + be.Cause.Error()
		}
		d.AddError(summary+" ["+be.Kind+"]", detail)
		return
	}
	d.AddError(summary, err.Error())
}

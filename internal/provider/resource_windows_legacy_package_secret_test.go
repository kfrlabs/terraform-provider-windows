// Unit tests for issue #346: MSI verbose log keeps secrets in clear text.
//
// Covers the provider-side contract:
//
//   - install_args_wo is Optional+Sensitive+WriteOnly with a RequiresReplace
//     plan modifier; install_args_wo_version is Optional with AtLeast(1).
//   - keep_log is Optional+Computed and defaults to false (secure default).
//   - effectiveLegacyPackageInstallArgsWO prefers the config model (WriteOnly
//     values are null in the plan handed to ApplyResourceChange).
//   - modelToInput forwards keep_log; Delete threads the uninstall settings
//     from state into the client input so the uninstall log honors keep_log.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/kfrlabs/terraform-provider-windows/internal/winclient"
)

func lpSchemaForSecretTest(t *testing.T) schema.Schema {
	t.Helper()
	r := &windowsLegacyPackageResource{}
	resp := &resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, resp)
	return resp.Schema
}

func TestLegacyPackageSecret_WriteOnlySchemaFlags(t *testing.T) {
	s := lpSchemaForSecretTest(t)

	wo, ok := s.Attributes["install_args_wo"].(schema.ListAttribute)
	if !ok {
		t.Fatal("install_args_wo must be a ListAttribute")
	}
	if !wo.Optional || !wo.Sensitive || !wo.WriteOnly {
		t.Errorf("install_args_wo must be Optional+Sensitive+WriteOnly, got optional=%v sensitive=%v writeOnly=%v",
			wo.Optional, wo.Sensitive, wo.WriteOnly)
	}
	if wo.Computed {
		t.Error("install_args_wo must not be Computed")
	}
	if len(wo.PlanModifiers) == 0 {
		t.Error("install_args_wo must carry a RequiresReplace plan modifier")
	}

	ver, ok := s.Attributes["install_args_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("install_args_wo_version must be an Int64Attribute")
	}
	if !ver.Optional {
		t.Error("install_args_wo_version must be Optional")
	}
	if len(ver.PlanModifiers) == 0 {
		t.Error("install_args_wo_version must carry a RequiresReplace plan modifier")
	}
}

func TestLegacyPackageSecret_KeepLogDefault(t *testing.T) {
	s := lpSchemaForSecretTest(t)

	keep, ok := s.Attributes["keep_log"].(schema.BoolAttribute)
	if !ok {
		t.Fatal("keep_log must be a BoolAttribute")
	}
	if !keep.Optional || !keep.Computed {
		t.Errorf("keep_log must be Optional+Computed, got optional=%v computed=%v", keep.Optional, keep.Computed)
	}
	if keep.Default == nil {
		t.Fatal("keep_log must have a default (secure default false)")
	}
}

func TestEffectiveLegacyPackageInstallArgsWO_ConfigPrecedence(t *testing.T) {
	ctx := context.Background()
	mkList := func(t *testing.T, vals ...string) types.List {
		t.Helper()
		v, diags := types.ListValueFrom(ctx, types.StringType, vals)
		if diags.HasError() {
			t.Fatalf("ListValueFrom: %v", diags)
		}
		return v
	}

	// Config wins when both are set (plan is null for WriteOnly at apply).
	got, diags := effectiveLegacyPackageInstallArgsWO(ctx,
		windowsLegacyPackageModel{InstallArgsWO: mkList(t, "PLAN=p")},
		windowsLegacyPackageModel{InstallArgsWO: mkList(t, "SERVICEPASSWORD=s3cret")},
	)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if len(got) != 1 || got[0] != "SERVICEPASSWORD=s3cret" {
		t.Errorf("config precedence: got %v", got)
	}

	// Plan fallback for callers bypassing Config (unit tests driving Plan).
	got, diags = effectiveLegacyPackageInstallArgsWO(ctx,
		windowsLegacyPackageModel{InstallArgsWO: mkList(t, "PLAN=p")},
		windowsLegacyPackageModel{},
	)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if len(got) != 1 || got[0] != "PLAN=p" {
		t.Errorf("plan fallback: got %v", got)
	}

	// Empty reports unset.
	got, diags = effectiveLegacyPackageInstallArgsWO(ctx, windowsLegacyPackageModel{}, windowsLegacyPackageModel{})
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if len(got) != 0 {
		t.Errorf("empty must report unset, got %v", got)
	}
}

func TestModelToInput_ForwardsKeepLog(t *testing.T) {
	r := &windowsLegacyPackageResource{}
	in, diags := r.modelToInput(context.Background(), windowsLegacyPackageModel{
		Name:          types.StringValue("pkg"),
		InstallerType: types.StringValue("msi"),
		KeepLog:       types.BoolValue(true),
	})
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if !in.KeepLog {
		t.Error("modelToInput must forward keep_log=true")
	}
	in, diags = r.modelToInput(context.Background(), windowsLegacyPackageModel{
		Name:          types.StringValue("pkg"),
		InstallerType: types.StringValue("msi"),
	})
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if in.KeepLog {
		t.Error("modelToInput must default keep_log to false when null")
	}
}

// captureLPClient records the Delete input so tests can assert the resource
// layer threads the uninstall settings from state.
type captureLPClient struct {
	fakeLPClient
	deleteInput winclient.LegacyPackageInput
	deleteID    string
}

func (f *captureLPClient) Delete(_ context.Context, id string, in winclient.LegacyPackageInput) error {
	f.deleteID = id
	f.deleteInput = in
	return nil
}

func TestLegacyPackageDelete_ThreadsUninstallSettings(t *testing.T) {
	ctx := context.Background()
	r := &windowsLegacyPackageResource{}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, schemaResp)

	str := tftypes.String
	b := tftypes.Bool
	num := tftypes.Number
	raw := lpStateWith(map[string]tftypes.Value{
		"id":             tftypes.NewValue(str, "{01234567-89AB-CDEF-0123-456789ABCDEF}"),
		"installer_type": tftypes.NewValue(str, "msi"),
		"uninstall_args": tftypes.NewValue(tftypes.List{ElementType: str},
			[]tftypes.Value{tftypes.NewValue(str, "/quiet")}),
		"keep_log":        tftypes.NewValue(b, true),
		"timeout_seconds": tftypes.NewValue(num, 60),
	})

	capClient := &captureLPClient{}
	r.lp = capClient
	resp := &resource.DeleteResponse{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: raw},
	}
	r.Delete(ctx, resource.DeleteRequest{
		State: tfsdk.State{Schema: schemaResp.Schema, Raw: raw},
	}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Delete diags: %v", resp.Diagnostics)
	}
	if capClient.deleteID != "{01234567-89AB-CDEF-0123-456789ABCDEF}" {
		t.Errorf("delete id = %q", capClient.deleteID)
	}
	if len(capClient.deleteInput.UninstallArgs) != 1 || capClient.deleteInput.UninstallArgs[0] != "/quiet" {
		t.Errorf("delete uninstall_args = %v, want [/quiet]", capClient.deleteInput.UninstallArgs)
	}
	if !capClient.deleteInput.KeepLog {
		t.Error("delete input must carry keep_log=true from state")
	}
	if capClient.deleteInput.TimeoutSeconds != 60 {
		t.Errorf("delete timeout_seconds = %d, want 60", capClient.deleteInput.TimeoutSeconds)
	}
}

// ---------------------------------------------------------------------------
// #634: environment_wo write-only companion
// ---------------------------------------------------------------------------

// Decision under test (#634): environment_wo_version is ForceNew, mirroring
// install_args_wo_version, NOT in-place like the plain environment map.
// The environment is only consumed while the installer process runs and
// Update never reruns the installer (it only refreshes registry state),
// so an in-place bump could not apply the rotated secret anywhere.
func TestLegacyPackageEnvironmentWO_SchemaFlags(t *testing.T) {
	s := lpSchemaForSecretTest(t)

	wo, ok := s.Attributes["environment_wo"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment_wo must be a MapAttribute")
	}
	if !wo.Optional || !wo.Sensitive || !wo.WriteOnly {
		t.Errorf("environment_wo must be Optional+Sensitive+WriteOnly, got optional=%v sensitive=%v writeOnly=%v",
			wo.Optional, wo.Sensitive, wo.WriteOnly)
	}
	if wo.Computed {
		t.Error("environment_wo must not be Computed")
	}
	if len(wo.PlanModifiers) == 0 {
		t.Error("environment_wo must carry a RequiresReplace plan modifier (ForceNew rotation)")
	}
	if len(wo.Validators) == 0 {
		t.Error("environment_wo must require environment_wo_version (AlsoRequires)")
	}
	if !strings.Contains(wo.GetMarkdownDescription(), "no-op") || !strings.Contains(wo.GetMarkdownDescription(), "replacement") {
		t.Errorf("environment_wo description must document ForceNew rotation + no-op without bump (#634 C4), got: %q", wo.GetMarkdownDescription())
	}

	ver, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	if !ver.Optional {
		t.Error("environment_wo_version must be Optional")
	}
	if len(ver.PlanModifiers) == 0 {
		t.Error("environment_wo_version must carry a RequiresReplace plan modifier (ForceNew, unlike plain environment)")
	}
	if len(ver.Validators) == 0 {
		t.Error("environment_wo_version must carry AtLeast(1)+AlsoRequires(environment_wo)")
	}

	// The plain environment description must no longer steer secrets to a
	// state-persisting surface: it states values persist in state and
	// points at environment_wo (C5).
	plain, ok := s.Attributes["environment"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment must be a MapAttribute")
	}
	desc := plain.GetDescription() + plain.GetMarkdownDescription()
	if !strings.Contains(desc, "persist in state") {
		t.Errorf("environment description must state values persist in state, got: %q", desc)
	}
	if !strings.Contains(desc, "environment_wo") {
		t.Errorf("environment description must point secrets to environment_wo, got: %q", desc)
	}
}

func TestEffectiveLegacyPackageEnvironmentWO_ConfigPrecedence(t *testing.T) {
	ctx := context.Background()
	mkMap := func(t *testing.T, kv map[string]string) types.Map {
		t.Helper()
		v, diags := types.MapValueFrom(ctx, types.StringType, kv)
		if diags.HasError() {
			t.Fatalf("MapValueFrom: %v", diags)
		}
		return v
	}

	got, diags := effectiveLegacyPackageEnvironmentWO(ctx,
		windowsLegacyPackageModel{EnvironmentWO: mkMap(t, map[string]string{"PLAN": "p"})},
		windowsLegacyPackageModel{EnvironmentWO: mkMap(t, map[string]string{"SECRET": "s3cret"})},
	)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if got["SECRET"] != "s3cret" {
		t.Errorf("config precedence: got %v", got)
	}

	got, diags = effectiveLegacyPackageEnvironmentWO(ctx,
		windowsLegacyPackageModel{EnvironmentWO: mkMap(t, map[string]string{"PLAN": "p"})},
		windowsLegacyPackageModel{},
	)
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if got["PLAN"] != "p" {
		t.Errorf("plan fallback: got %v", got)
	}

	got, diags = effectiveLegacyPackageEnvironmentWO(ctx, windowsLegacyPackageModel{}, windowsLegacyPackageModel{})
	if diags.HasError() {
		t.Fatalf("diags: %v", diags)
	}
	if got != nil {
		t.Errorf("empty must report unset (nil), got %v", got)
	}
}

// #634 C2: Create forwards environment_wo (config-sourced) and the plain
// environment separately to the winclient (which merges WO over plain at
// exec time); the secret never lands in the state model.
func TestLegacyPackageCreate_EnvironmentWOForwardedNotPersisted(t *testing.T) {
	ctx := context.Background()
	const secret = "canary-env-wo-634" // gitleaks:allow -- deliberate fake canary fixture, not a real credential
	str := tftypes.String
	num := tftypes.Number
	plainEnv := tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{
		"PLAINONLY": tftypes.NewValue(str, "plain-value"),
		"SHARED":    tftypes.NewValue(str, "plain-shared"),
	})
	woEnv := tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{
		"SECRET": tftypes.NewValue(str, secret),
		"SHARED": tftypes.NewValue(str, "wo-shared"),
	})

	fake := &lp623LogPathCaptureClient{}
	r := &windowsLegacyPackageResource{lp: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, schemaResp)

	plan := tfsdk.Plan{Schema: schemaResp.Schema, Raw: lpStateWith(map[string]tftypes.Value{
		"name":                   tftypes.NewValue(str, "pkg"),
		"installer_type":         tftypes.NewValue(str, "msi"),
		"source_path":            tftypes.NewValue(str, `C:\inst.msi`),
		"environment":            plainEnv,
		"environment_wo_version": tftypes.NewValue(num, 1),
	})}
	config := tfsdk.Config{Schema: schemaResp.Schema, Raw: lpStateWith(map[string]tftypes.Value{
		"name":                   tftypes.NewValue(str, "pkg"),
		"installer_type":         tftypes.NewValue(str, "msi"),
		"source_path":            tftypes.NewValue(str, `C:\inst.msi`),
		"environment":            plainEnv,
		"environment_wo":         woEnv,
		"environment_wo_version": tftypes.NewValue(num, 1),
	})}

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: lpNullRawState()}}
	r.Create(ctx, resource.CreateRequest{Plan: plan, Config: config}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create diags: %v", resp.Diagnostics)
	}
	if fake.createInput.EnvironmentWO["SECRET"] != secret || fake.createInput.EnvironmentWO["SHARED"] != "wo-shared" {
		t.Errorf("client input EnvironmentWO = %v, want the config-sourced write-only map", fake.createInput.EnvironmentWO)
	}
	if fake.createInput.Environment["SHARED"] != "plain-shared" || fake.createInput.Environment["PLAINONLY"] != "plain-value" {
		t.Errorf("client input Environment = %v, want the plain map forwarded separately (winclient merges WO over it)", fake.createInput.Environment)
	}

	var m windowsLegacyPackageModel
	if d := resp.State.Get(ctx, &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.EnvironmentWO.IsNull() {
		t.Errorf("environment_wo must be null in state, got %v", m.EnvironmentWO)
	}
	if m.EnvironmentWOVersion.IsNull() || m.EnvironmentWOVersion.ValueInt64() != 1 {
		t.Errorf("state must carry environment_wo_version=1, got %v", m.EnvironmentWOVersion)
	}
	var env map[string]string
	if d := m.Environment.ElementsAs(ctx, &env, false); d.HasError() {
		t.Fatalf("Environment ElementsAs: %v", d)
	}
	if _, leaked := env["SECRET"]; leaked {
		t.Errorf("write-only secret must not appear in the state environment map: %v", env)
	}
}

// #634 probe: environment_wo without environment_wo_version is rejected
// by the attribute-level AlsoRequires validator (behavioural, driven
// with a full tfsdk.Config), and the reverse direction (version without
// environment_wo) is rejected too.
func TestLegacyPackageEnvironmentWO_WithoutVersionRejected(t *testing.T) {
	ctx := context.Background()
	s := lpSchemaForSecretTest(t)
	str := tftypes.String
	num := tftypes.Number
	woEnv := tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{
		"SECRET": tftypes.NewValue(str, "canary-env-wo-634"),
	})
	cfgWith := func(version *tftypes.Value) tfsdk.Config {
		overrides := map[string]tftypes.Value{"environment_wo": woEnv}
		if version != nil {
			overrides["environment_wo_version"] = *version
		}
		return tfsdk.Config{Schema: s, Raw: lpStateWith(overrides)}
	}
	one := tftypes.NewValue(num, 1)

	woAttr, ok := s.Attributes["environment_wo"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment_wo must be a MapAttribute")
	}
	woVal, diags := types.MapValueFrom(ctx, types.StringType, map[string]string{"SECRET": "canary-env-wo-634"}) // gitleaks:allow -- deliberate fake canary fixture
	if diags.HasError() {
		t.Fatalf("MapValueFrom: %v", diags)
	}
	runMap := func(cfg tfsdk.Config) string {
		var b strings.Builder
		for _, v := range woAttr.Validators {
			resp := &validator.MapResponse{}
			v.ValidateMap(ctx, validator.MapRequest{
				Path:           path.Root("environment_wo"),
				PathExpression: path.MatchRoot("environment_wo"),
				ConfigValue:    woVal,
				Config:         cfg,
			}, resp)
			for _, d := range resp.Diagnostics {
				b.WriteString(d.Summary() + ": " + d.Detail() + "\n")
			}
			if resp.Diagnostics.HasError() {
				b.WriteString("HASERROR\n")
			}
		}
		return b.String()
	}
	if out := runMap(cfgWith(nil)); !strings.Contains(out, "HASERROR") || !strings.Contains(out, "environment_wo_version") {
		t.Errorf("environment_wo without environment_wo_version must be rejected naming the version, got: %q", out)
	}
	if out := runMap(cfgWith(&one)); strings.Contains(out, "HASERROR") {
		t.Errorf("environment_wo with environment_wo_version=1 must pass, got: %q", out)
	}

	// Reverse direction: version without environment_wo.
	verAttr, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	cfgNoWO := tfsdk.Config{Schema: s, Raw: lpStateWith(map[string]tftypes.Value{
		"environment_wo_version": one,
	})}
	var b strings.Builder
	for _, v := range verAttr.Validators {
		resp := &validator.Int64Response{}
		v.ValidateInt64(ctx, validator.Int64Request{
			Path:           path.Root("environment_wo_version"),
			PathExpression: path.MatchRoot("environment_wo_version"),
			ConfigValue:    types.Int64Value(1),
			Config:         cfgNoWO,
		}, resp)
		for _, d := range resp.Diagnostics {
			b.WriteString(d.Summary() + ": " + d.Detail() + "\n")
		}
		if resp.Diagnostics.HasError() {
			b.WriteString("HASERROR\n")
		}
	}
	if out := b.String(); !strings.Contains(out, "HASERROR") || !strings.Contains(out, "environment_wo") {
		t.Errorf("environment_wo_version without environment_wo must be rejected naming environment_wo, got: %q", out)
	}
}

// #634 probe (C4): rotation is ForceNew on the version bump ONLY.
// Behavioural plan-modifier check: a changed environment_wo_version
// requests replacement, an unchanged one does not, and the WO attribute
// itself (null in both plan and state under framework WriteOnly
// semantics, whatever the new secret in config) never requests
// replacement on its own. The plain environment carries no replacement
// modifier (updatable in place, recorded for the next installer run).
func TestLegacyPackageEnvironmentWOVersion_ForceNewOnBumpOnly(t *testing.T) {
	ctx := context.Background()
	s := lpSchemaForSecretTest(t)

	verAttr, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	if len(verAttr.PlanModifiers) == 0 {
		t.Fatal("environment_wo_version must carry a plan modifier")
	}
	// RequiresReplace early-returns on null State/Plan raws, so supply
	// real full objects (powershell_profile ForceNewModifiers precedent).
	rawVer := func(version int64) tftypes.Value {
		return lpStateWith(map[string]tftypes.Value{
			"environment_wo_version": tftypes.NewValue(tftypes.Number, version),
		})
	}
	for _, m := range verAttr.PlanModifiers {
		bump := &planmodifier.Int64Response{PlanValue: types.Int64Value(2)}
		m.PlanModifyInt64(ctx, planmodifier.Int64Request{
			Path:        path.Root("environment_wo_version"),
			ConfigValue: types.Int64Value(2),
			PlanValue:   types.Int64Value(2),
			StateValue:  types.Int64Value(1),
			Config:      tfsdk.Config{Schema: s, Raw: rawVer(2)},
			Plan:        tfsdk.Plan{Schema: s, Raw: rawVer(2)},
			State:       tfsdk.State{Schema: s, Raw: rawVer(1)},
		}, bump)
		if bump.Diagnostics.HasError() {
			t.Fatalf("bump modifier diags: %v", bump.Diagnostics)
		}
		if !bump.RequiresReplace {
			t.Error("environment_wo_version bump 1->2 must request replacement (ForceNew rotation)")
		}
		same := &planmodifier.Int64Response{PlanValue: types.Int64Value(1)}
		m.PlanModifyInt64(ctx, planmodifier.Int64Request{
			Path:        path.Root("environment_wo_version"),
			ConfigValue: types.Int64Value(1),
			PlanValue:   types.Int64Value(1),
			StateValue:  types.Int64Value(1),
			Config:      tfsdk.Config{Schema: s, Raw: rawVer(1)},
			Plan:        tfsdk.Plan{Schema: s, Raw: rawVer(1)},
			State:       tfsdk.State{Schema: s, Raw: rawVer(1)},
		}, same)
		if same.RequiresReplace {
			t.Error("unchanged environment_wo_version must not request replacement")
		}
	}

	woVal, diags := types.MapValueFrom(ctx, types.StringType, map[string]string{"SECRET": "rotated-canary-634"}) // gitleaks:allow -- deliberate fake canary fixture
	if diags.HasError() {
		t.Fatalf("MapValueFrom: %v", diags)
	}
	woAttr, ok := s.Attributes["environment_wo"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment_wo must be a MapAttribute")
	}
	for _, m := range woAttr.PlanModifiers {
		resp := &planmodifier.MapResponse{PlanValue: types.MapNull(types.StringType)}
		woCfgRaw := lpStateWith(map[string]tftypes.Value{
			"environment_wo": tftypes.NewValue(tftypes.Map{ElementType: tftypes.String}, map[string]tftypes.Value{
				"SECRET": tftypes.NewValue(tftypes.String, "rotated-canary-634"),
			}),
			"environment_wo_version": tftypes.NewValue(tftypes.Number, 1),
		})
		// WO-only change without a bump: the new secret exists only in
		// config; plan and state both carry null for the attribute at
		// the same version.
		m.PlanModifyMap(ctx, planmodifier.MapRequest{
			Path:        path.Root("environment_wo"),
			ConfigValue: woVal,
			PlanValue:   types.MapNull(types.StringType),
			StateValue:  types.MapNull(types.StringType),
			Config:      tfsdk.Config{Schema: s, Raw: woCfgRaw},
			Plan:        tfsdk.Plan{Schema: s, Raw: rawVer(1)},
			State:       tfsdk.State{Schema: s, Raw: rawVer(1)},
		}, resp)
		if resp.Diagnostics.HasError() {
			t.Fatalf("WO-only modifier diags: %v", resp.Diagnostics)
		}
		if resp.RequiresReplace {
			t.Error("a _wo-only change without a version bump must not request replacement (documented no-op)")
		}
	}

	plain, ok := s.Attributes["environment"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment must be a MapAttribute")
	}
	if len(plain.PlanModifiers) != 0 {
		t.Error("plain environment must stay updatable in place (no RequiresReplace modifier)")
	}
}

// #634 review (Medium): environment/environment_wo keys that are empty or
// contain '=' are rejected at config validation (the host script also
// guards with snapshot restore, so this is the fail-fast provider side).
func TestLegacyPackageEnvironmentKeyValidator(t *testing.T) {
	ctx := context.Background()
	s := lpSchemaForSecretTest(t)
	r := &windowsLegacyPackageResource{}
	var val legacyPackageEnvironmentKeyValidator
	found := false
	for _, v := range r.ConfigValidators(ctx) {
		if ev, ok := v.(legacyPackageEnvironmentKeyValidator); ok {
			val = ev
			found = true
		}
	}
	if !found {
		t.Fatal("legacyPackageEnvironmentKeyValidator missing from ConfigValidators")
	}
	str := tftypes.String
	mkMap := func(kv map[string]tftypes.Value) tftypes.Value {
		return tftypes.NewValue(tftypes.Map{ElementType: str}, kv)
	}
	run := func(overrides map[string]tftypes.Value) string {
		cfg := tfsdk.Config{Schema: s, Raw: lpStateWith(overrides)}
		resp := &resource.ValidateConfigResponse{}
		val.ValidateResource(ctx, resource.ValidateConfigRequest{Config: cfg}, resp)
		var b strings.Builder
		for _, d := range resp.Diagnostics {
			b.WriteString(d.Summary() + ": " + d.Detail() + "\n")
		}
		if resp.Diagnostics.HasError() {
			b.WriteString("HASERROR\n")
		}
		return b.String()
	}
	v := func(s string) tftypes.Value { return tftypes.NewValue(str, s) }

	if out := run(map[string]tftypes.Value{"environment": mkMap(map[string]tftypes.Value{"": v("x")})}); !strings.Contains(out, "HASERROR") || !strings.Contains(out, "must not be empty") {
		t.Errorf("environment with empty key must be rejected, got: %q", out)
	}
	if out := run(map[string]tftypes.Value{"environment": mkMap(map[string]tftypes.Value{"BAD=KEY": v("x")})}); !strings.Contains(out, "HASERROR") || !strings.Contains(out, "BAD=KEY") || !strings.Contains(out, "must not contain '='") {
		t.Errorf("environment with '=' key must be rejected naming the key, got: %q", out)
	}
	if out := run(map[string]tftypes.Value{"environment_wo": mkMap(map[string]tftypes.Value{"BAD=KEY": v("x")})}); !strings.Contains(out, "HASERROR") {
		t.Errorf("environment_wo with '=' key must be rejected, got: %q", out)
	}
	if out := run(map[string]tftypes.Value{"environment": mkMap(map[string]tftypes.Value{"GOOD": v("x"), "ALSO_GOOD": v("y")})}); strings.Contains(out, "HASERROR") {
		t.Errorf("valid environment keys must pass, got: %q", out)
	}
	if out := run(nil); strings.Contains(out, "HASERROR") {
		t.Errorf("null environment maps must pass, got: %q", out)
	}
	unknownMap := tftypes.NewValue(tftypes.Map{ElementType: str}, tftypes.UnknownValue)
	if out := run(map[string]tftypes.Value{"environment": unknownMap}); strings.Contains(out, "HASERROR") {
		t.Errorf("unknown environment map must pass (undecidable), got: %q", out)
	}
}

// #634 review (Low3/Low4): environment_wo documents installer-log exposure;
// environment_wo_version documents first-set/import/removal replacement.
func TestLegacyPackageEnvironmentWO_DescriptionsDocumentExposureAndFirstSet(t *testing.T) {
	s := lpSchemaForSecretTest(t)
	wo, ok := s.Attributes["environment_wo"].(schema.MapAttribute)
	if !ok {
		t.Fatal("environment_wo must be a MapAttribute")
	}
	woText := wo.GetDescription() + "\n" + wo.GetMarkdownDescription()
	for _, want := range []string{"installer", "log", "keep_log", "may expose"} {
		if !strings.Contains(woText, want) {
			t.Errorf("environment_wo description must document installer-log exposure (%q missing), got: %q", want, woText)
		}
	}
	ver, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	verText := ver.GetDescription() + "\n" + ver.GetMarkdownDescription()
	for _, want := range []string{"first", "import", "remov"} {
		if !strings.Contains(verText, want) {
			t.Errorf("environment_wo_version description must document first-set/import/removal replacement (%q missing), got: %q", want, verText)
		}
	}
}

// #634 C4 probe: the documented first-set and removal ForceNew semantics
// are behavioural, not just description text. Setting
// environment_wo_version for the first time (null state -> 1, which is
// also the first apply after import, since import seeds no version) and
// removing it (1 -> null) must both request replacement through the
// version attribute's plan modifiers, with non-null plan/state raws
// (RequiresReplace early-returns only on null raws).
func TestLegacyPackageEnvironmentWOVersion_FirstSetAndRemovalForceNew(t *testing.T) {
	ctx := context.Background()
	s := lpSchemaForSecretTest(t)

	verAttr, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	if len(verAttr.PlanModifiers) == 0 {
		t.Fatal("environment_wo_version must carry a plan modifier")
	}
	rawVer := func(version *int64) tftypes.Value {
		overrides := map[string]tftypes.Value{}
		if version != nil {
			overrides["environment_wo_version"] = tftypes.NewValue(tftypes.Number, *version)
		}
		return lpStateWith(overrides)
	}
	one, two := int64(1), int64(2)
	for _, tc := range []struct {
		name        string
		state, plan *int64
		wantRR      bool
	}{
		{"first set null->1", nil, &one, true},
		{"removal 1->null", &one, nil, true},
		{"unchanged null->null", nil, nil, false},
		{"bump 1->2", &one, &two, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateVal, planVal := types.Int64Null(), types.Int64Null()
			if tc.state != nil {
				stateVal = types.Int64Value(*tc.state)
			}
			if tc.plan != nil {
				planVal = types.Int64Value(*tc.plan)
			}
			for _, m := range verAttr.PlanModifiers {
				resp := &planmodifier.Int64Response{PlanValue: planVal}
				m.PlanModifyInt64(ctx, planmodifier.Int64Request{
					Path:        path.Root("environment_wo_version"),
					ConfigValue: planVal,
					PlanValue:   planVal,
					StateValue:  stateVal,
					Config:      tfsdk.Config{Schema: s, Raw: rawVer(tc.plan)},
					Plan:        tfsdk.Plan{Schema: s, Raw: rawVer(tc.plan)},
					State:       tfsdk.State{Schema: s, Raw: rawVer(tc.state)},
				}, resp)
				if resp.Diagnostics.HasError() {
					t.Fatalf("modifier diags: %v", resp.Diagnostics)
				}
				if resp.RequiresReplace != tc.wantRR {
					t.Errorf("state=%v plan=%v RequiresReplace=%v, want %v", stateVal, planVal, resp.RequiresReplace, tc.wantRR)
				}
			}
		})
	}
}

// #634 C2 probe: environment_wo_version AtLeast(1) is behavioural — 0
// and negatives are rejected even when environment_wo is present (so
// the AlsoRequires companion passes and only the floor can fire).
func TestLegacyPackageEnvironmentWOVersion_AtLeastOneBehavioural(t *testing.T) {
	ctx := context.Background()
	s := lpSchemaForSecretTest(t)
	str := tftypes.String
	woEnv := tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{
		"SECRET": tftypes.NewValue(str, "canary-env-wo-634"),
	})
	cfg := tfsdk.Config{Schema: s, Raw: lpStateWith(map[string]tftypes.Value{
		"environment_wo": woEnv,
	})}
	verAttr, ok := s.Attributes["environment_wo_version"].(schema.Int64Attribute)
	if !ok {
		t.Fatal("environment_wo_version must be an Int64Attribute")
	}
	run := func(v int64) bool {
		err := false
		for _, val := range verAttr.Validators {
			resp := &validator.Int64Response{}
			val.ValidateInt64(ctx, validator.Int64Request{
				Path:           path.Root("environment_wo_version"),
				PathExpression: path.MatchRoot("environment_wo_version"),
				ConfigValue:    types.Int64Value(v),
				Config:         cfg,
			}, resp)
			if resp.Diagnostics.HasError() {
				err = true
			}
		}
		return err
	}
	if !run(0) {
		t.Error("environment_wo_version=0 must be rejected (AtLeast(1))")
	}
	if !run(-2) {
		t.Error("environment_wo_version=-2 must be rejected (AtLeast(1))")
	}
	if run(1) {
		t.Error("environment_wo_version=1 with environment_wo present must pass")
	}
}

// lpReadWOClient returns a fixed installed state from Read so the
// handler-level Read test can assert the #634 state gate. fakeLPClient
// returns (nil, nil), which Read treats as out-of-band removal.
type lpReadWOClient struct {
	fakeLPClient
	readOut *winclient.LegacyPackageState
}

func (f *lpReadWOClient) Read(_ context.Context, _ string) (*winclient.LegacyPackageState, error) {
	return f.readOut, nil
}

// #634 C2: Read never resurrects environment_wo into state — even a
// (poisoned) state that somehow carried the write-only map has it
// nulled on refresh, while environment_wo_version and the plain
// environment survive untouched.
func TestLegacyPackageRead_EnvironmentWONulled(t *testing.T) {
	ctx := context.Background()
	str := tftypes.String
	num := tftypes.Number
	fake := &lpReadWOClient{readOut: &winclient.LegacyPackageState{
		ID:               "{01234567-89AB-CDEF-0123-456789ABCDEF}",
		ProductID:        "{01234567-89AB-CDEF-0123-456789ABCDEF}",
		InstalledVersion: "1.0.0",
		Installed:        true,
		InstallDate:      "2026-01-15",
	}}
	r := &windowsLegacyPackageResource{lp: fake}
	schemaResp := &resource.SchemaResponse{}
	r.Schema(ctx, resource.SchemaRequest{}, schemaResp)

	raw := lpStateWith(map[string]tftypes.Value{
		"id":                     tftypes.NewValue(str, "{01234567-89AB-CDEF-0123-456789ABCDEF}"),
		"name":                   tftypes.NewValue(str, "pkg"),
		"installer_type":         tftypes.NewValue(str, "msi"),
		"source_path":            tftypes.NewValue(str, `C:\inst.msi`),
		"environment":            tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{"PLAINONLY": tftypes.NewValue(str, "plain-value")}),
		"environment_wo":         tftypes.NewValue(tftypes.Map{ElementType: str}, map[string]tftypes.Value{"SECRET": tftypes.NewValue(str, "canary-env-wo-634")}),
		"environment_wo_version": tftypes.NewValue(num, 1),
	})
	resp := &resource.ReadResponse{State: tfsdk.State{Schema: schemaResp.Schema, Raw: raw.Copy()}}
	r.Read(ctx, resource.ReadRequest{State: tfsdk.State{Schema: schemaResp.Schema, Raw: raw}}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read diags: %v", resp.Diagnostics)
	}
	var m windowsLegacyPackageModel
	if d := resp.State.Get(ctx, &m); d.HasError() {
		t.Fatalf("State.Get: %v", d)
	}
	if !m.EnvironmentWO.IsNull() {
		t.Errorf("Read must null environment_wo in state, got %v", m.EnvironmentWO)
	}
	if m.EnvironmentWOVersion.IsNull() || m.EnvironmentWOVersion.ValueInt64() != 1 {
		t.Errorf("Read must preserve environment_wo_version=1, got %v", m.EnvironmentWOVersion)
	}
	var env map[string]string
	if d := m.Environment.ElementsAs(ctx, &env, false); d.HasError() {
		t.Fatalf("Environment ElementsAs: %v", d)
	}
	if env["PLAINONLY"] != "plain-value" {
		t.Errorf("Read must preserve the plain environment, got %v", env)
	}
	if _, leaked := env["SECRET"]; leaked {
		t.Errorf("write-only secret must not appear in the plain environment after Read: %v", env)
	}
}

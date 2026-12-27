// Unit tests for the shared restore_on_destroy snapshot bookkeeping
// (restore_snapshot.go, issue #658): the missing/captured predicates,
// capture-origin classification, provenance meta encode/decode and
// carry-forward, ModifyPlan planned values, and Delete origin messages.
package provider

import (
	"context"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestRestoreSnapshotMissingPredicateMatrix(t *testing.T) {
	flags := map[string]types.Bool{
		"true":    types.BoolValue(true),
		"false":   types.BoolValue(false),
		"null":    types.BoolNull(),
		"unknown": types.BoolUnknown(),
	}
	// usable stands for "a usable snapshot is present" (per-resource
	// predicate snap != nil && ok, plus PlanGUID != "" for power_plan).
	cases := []struct {
		flag   string
		usable bool
		want   bool
	}{
		{"true", false, true},
		{"true", true, false},
		{"false", false, false},
		{"false", true, false},
		{"null", false, false},
		{"null", true, false},
		{"unknown", false, false},
		{"unknown", true, false},
	}
	for _, tc := range cases {
		if got := restoreSnapshotMissing(flags[tc.flag], tc.usable); got != tc.want {
			t.Errorf("restoreSnapshotMissing(%s, usable=%v) = %v, want %v", tc.flag, tc.usable, got, tc.want)
		}
		wantCaptured := flags[tc.flag].ValueBool() && tc.usable && !flags[tc.flag].IsNull() && !flags[tc.flag].IsUnknown()
		if got := restoreSnapshotCapturedValue(flags[tc.flag], tc.usable); got.ValueBool() != wantCaptured {
			t.Errorf("restoreSnapshotCapturedValue(%s, usable=%v) = %v, want %v", tc.flag, tc.usable, got.ValueBool(), wantCaptured)
		}
	}
}

func TestRestoreSnapshotCaptureOriginClassification(t *testing.T) {
	cases := []struct {
		name         string
		priorFlag    types.Bool
		usableBefore bool
		want         string
	}{
		{"prior true, no usable snapshot", types.BoolValue(true), false, restoreOriginRebaseline},
		{"prior true, usable snapshot (not a capture)", types.BoolValue(true), true, restoreOriginLateEnable},
		{"prior false", types.BoolValue(false), false, restoreOriginLateEnable},
		{"prior null", types.BoolNull(), false, restoreOriginLateEnable},
		{"prior unknown", types.BoolUnknown(), false, restoreOriginLateEnable},
	}
	for _, tc := range cases {
		if got := restoreSnapshotCaptureOrigin(tc.priorFlag, tc.usableBefore); got != tc.want {
			t.Errorf("%s: restoreSnapshotCaptureOrigin = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRestoreSnapshotMetaRoundTrip(t *testing.T) {
	for _, origin := range []string{
		restoreOriginCreate, restoreOriginImport, restoreOriginLateEnable,
		restoreOriginRebaseline, restoreOriginUnknown,
	} {
		raw, err := encodeRestoreSnapshotMeta(restoreSnapshotMeta{Origin: origin, CapturedAt: "2026-12-27T00:00:00Z"})
		if err != nil {
			t.Fatalf("encode %s: %v", origin, err)
		}
		got := decodeRestoreSnapshotMeta(raw)
		if got.Origin != origin || got.CapturedAt != "2026-12-27T00:00:00Z" {
			t.Errorf("round-trip %s = %+v", origin, got)
		}
	}
	// Legacy payloads (no meta key ever written) and corrupt/invalid
	// payloads classify as unknown, never as a recognised origin.
	for name, raw := range map[string][]byte{
		"absent":         nil,
		"empty":          {},
		"corrupt":        []byte(`"not json"`),
		"wrong shape":    []byte(`{"nope":1}`),
		"invalid origin": []byte(`{"origin":"bogus","captured_at":"2026-12-27T00:00:00Z"}`),
	} {
		if got := decodeRestoreSnapshotMeta(raw); got.Origin != restoreOriginUnknown {
			t.Errorf("%s: decode = %q, want unknown", name, got.Origin)
		}
	}
}

func TestRestoreSnapshotMetaSetGetCarry(t *testing.T) {
	ctx := context.Background()
	store := map[string][]byte{}
	getKey := func(_ context.Context, key string) ([]byte, diag.Diagnostics) {
		return store[key], nil
	}
	setKey := func(_ context.Context, key string, val []byte) diag.Diagnostics {
		store[key] = append([]byte(nil), val...)
		return nil
	}
	// Absent meta reads as unknown.
	if got := getRestoreSnapshotMeta(ctx, getKey); got.Origin != restoreOriginUnknown {
		t.Fatalf("absent meta = %q, want unknown", got.Origin)
	}
	if err := setRestoreSnapshotMeta(ctx, setKey, restoreOriginRebaseline); err != nil {
		t.Fatalf("set meta: %v", err)
	}
	got := getRestoreSnapshotMeta(ctx, getKey)
	if got.Origin != restoreOriginRebaseline || !strings.Contains(got.CapturedAt, "T") {
		t.Fatalf("meta after set = %+v, want rebaseline with RFC3339 timestamp", got)
	}
	// Carry copies verbatim (same timestamp) into a fresh store.
	dst := map[string][]byte{}
	dstSet := func(_ context.Context, key string, val []byte) diag.Diagnostics {
		dst[key] = append([]byte(nil), val...)
		return nil
	}
	if err := carryRestoreSnapshotMeta(ctx, getKey, dstSet); err != nil {
		t.Fatalf("carry meta: %v", err)
	}
	if carried := getRestoreSnapshotMeta(ctx, func(_ context.Context, key string) ([]byte, diag.Diagnostics) {
		return dst[key], nil
	}); carried != got {
		t.Errorf("carried meta = %+v, want verbatim %+v", carried, got)
	}
	// Legacy store (no meta): carry is a no-op leaving the key absent.
	legacyDst := map[string][]byte{}
	legacySet := func(_ context.Context, key string, val []byte) diag.Diagnostics {
		legacyDst[key] = val
		return nil
	}
	emptyGet := func(_ context.Context, _ string) ([]byte, diag.Diagnostics) { return nil, nil }
	if err := carryRestoreSnapshotMeta(ctx, emptyGet, legacySet); err != nil {
		t.Fatalf("carry legacy meta: %v", err)
	}
	if _, ok := legacyDst[restoreSnapshotMetaPrivateKey]; ok {
		t.Error("legacy meta must stay absent after carry (classifies unknown on read)")
	}
}

func TestRestoreSnapshotOriginMessage(t *testing.T) {
	cases := []struct {
		meta restoreSnapshotMeta
		want []string // required substrings; empty means no message
	}{
		{restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"},
			[]string{"re-baselined at 2026-12-27T01:02:03Z", "pre-Terraform values were never captured"}},
		{restoreSnapshotMeta{Origin: restoreOriginCreate, CapturedAt: "2026-12-27T01:02:03Z"},
			[]string{"Restoring values captured at 2026-12-27T01:02:03Z (create)"}},
		{restoreSnapshotMeta{Origin: restoreOriginImport, CapturedAt: "2026-12-27T01:02:03Z"},
			[]string{"captured at 2026-12-27T01:02:03Z (import)"}},
		{restoreSnapshotMeta{Origin: restoreOriginLateEnable, CapturedAt: "2026-12-27T01:02:03Z"},
			[]string{"captured at 2026-12-27T01:02:03Z (late_enable)"}},
		{restoreSnapshotMeta{Origin: restoreOriginUnknown, CapturedAt: "2026-12-27T01:02:03Z"}, nil},
		{unknownRestoreSnapshotMeta(), nil},
	}
	for i, tc := range cases {
		msg := restoreSnapshotOriginMessage(tc.meta)
		if len(tc.want) == 0 {
			if msg != "" {
				t.Errorf("case %d (%s): message = %q, want empty", i, tc.meta.Origin, msg)
			}
			continue
		}
		for _, sub := range tc.want {
			if !strings.Contains(msg, sub) {
				t.Errorf("case %d (%s): message %q must contain %q", i, tc.meta.Origin, msg, sub)
			}
		}
	}
	// Warning emission is a no-op for unknown provenance.
	var diags diag.Diagnostics
	addRestoreSnapshotOriginWarning(&diags, unknownRestoreSnapshotMeta())
	if len(diags) != 0 {
		t.Errorf("unknown provenance must not warn, got %v", diags)
	}
	addRestoreSnapshotOriginWarning(&diags, restoreSnapshotMeta{Origin: restoreOriginRebaseline, CapturedAt: "2026-12-27T01:02:03Z"})
	if len(diags) != 1 || !strings.Contains(diags[0].Detail(), "re-baselined at 2026-12-27T01:02:03Z") {
		t.Errorf("rebaseline provenance warning = %v", diags)
	}
}

// TestRestoreSnapshotPlanValue drives the shared ModifyPlan decision
// against the windows_eventlog schema as a representative carrier.
func TestRestoreSnapshotPlanValue(t *testing.T) {
	ctx := context.Background()
	s := windowsEventLogSchemaDefinition(ctx)
	planRaw := elObj(nil) // restore flag base false; restore_snapshot_captured base false

	run := func(flag types.Bool, usable bool) (*resource.ModifyPlanResponse, bool) {
		resp := &resource.ModifyPlanResponse{Plan: tfsdk.Plan{Schema: s, Raw: planRaw.Copy()}}
		// Seed the planned flag through the raw value when known.
		_ = flag
		handled := applyRestoreSnapshotPlanValue(ctx, resp, flag, usable)
		return resp, handled
	}
	plannedCaptured := func(resp *resource.ModifyPlanResponse) types.Bool {
		var v types.Bool
		if d := resp.Plan.GetAttribute(ctx, path.Root("restore_snapshot_captured"), &v); d.HasError() {
			t.Fatalf("GetAttribute restore_snapshot_captured: %v", d)
		}
		return v
	}

	// true + usable -> planned true, no warning.
	resp, handled := run(types.BoolValue(true), true)
	if handled || !plannedCaptured(resp).ValueBool() {
		t.Errorf("true+usable: handled=%v captured=%v, want false/true", handled, plannedCaptured(resp))
	}
	if diagText(resp.Diagnostics) != "" {
		t.Errorf("true+usable must not warn, got %s", diagText(resp.Diagnostics))
	}
	// true + missing -> planned unknown + warning, detection handled.
	resp, handled = run(types.BoolValue(true), false)
	if !handled || !plannedCaptured(resp).IsUnknown() {
		t.Errorf("true+missing: handled=%v captured unknown=%v, want true/true", handled, plannedCaptured(resp).IsUnknown())
	}
	if !strings.Contains(diagText(resp.Diagnostics), "Destroy will not restore") ||
		!strings.Contains(diagText(resp.Diagnostics), "re-baseline") ||
		!strings.Contains(diagText(resp.Diagnostics), "pre-Terraform values cannot be recovered") {
		t.Errorf("true+missing warning = %q", diagText(resp.Diagnostics))
	}
	// false -> planned false regardless of usable, no warning.
	for _, usable := range []bool{false, true} {
		resp, handled = run(types.BoolValue(false), usable)
		if handled || plannedCaptured(resp).ValueBool() {
			t.Errorf("false usable=%v: handled=%v captured=%v, want false/false", usable, handled, plannedCaptured(resp))
		}
	}
	// unknown/null flag -> no-op (base planned value untouched).
	for _, flag := range []types.Bool{types.BoolUnknown(), types.BoolNull()} {
		resp, handled = run(flag, false)
		if handled {
			t.Errorf("undecidable flag must not fire detection")
		}
		if got := plannedCaptured(resp); got.IsUnknown() || got.IsNull() || got.ValueBool() {
			t.Errorf("undecidable flag must leave planned untouched (base false), got %v", got)
		}
	}
	_ = tftypes.NewValue // keep tftypes import anchored for obj helpers parity
}

func diagText(d diag.Diagnostics) string {
	var sb strings.Builder
	for _, x := range d {
		sb.WriteString(x.Summary())
		sb.WriteString(": ")
		sb.WriteString(x.Detail())
		sb.WriteString("\n")
	}
	return sb.String()
}

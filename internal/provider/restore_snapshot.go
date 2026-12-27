// restore_snapshot.go holds the shared restore_on_destroy snapshot
// bookkeeping used by the resources that capture a pre-existing host
// configuration into private state and re-apply it on destroy
// (windows_eventlog, windows_timezone, windows_ntp,
// windows_firewall_profile, windows_power_plan, windows_pagefile).
//
// Two pieces of private state are involved:
//
//   - the per-resource snapshot itself (key "original_state", owned by
//     each resource's set*Snapshot/get*Snapshot helpers), and
//   - provenance metadata (key "original_state_meta", JSON
//     {"origin": ..., "captured_at": ...}) recording how the snapshot
//     came to exist so Delete can tell the operator what is being
//     restored. Legacy snapshots captured before provenance existed
//     carry no meta key and classify as origin "unknown"; they still
//     restore exactly as before.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// restoreSnapshotMetaPrivateKey is the private-state key holding the JSON
// provenance metadata for the restore snapshot.
const restoreSnapshotMetaPrivateKey = "original_state_meta"

// Snapshot provenance origins.
const (
	restoreOriginCreate     = "create"
	restoreOriginImport     = "import"
	restoreOriginLateEnable = "late_enable"
	restoreOriginRebaseline = "rebaseline"
	restoreOriginUnknown    = "unknown"
)

// restoreSnapshotMeta is the provenance record stored under
// restoreSnapshotMetaPrivateKey alongside a captured snapshot.
type restoreSnapshotMeta struct {
	Origin     string `json:"origin"`
	CapturedAt string `json:"captured_at"`
}

// unknownRestoreSnapshotMeta is the provenance classification for legacy
// snapshots (no meta key, or an unreadable/invalid one).
func unknownRestoreSnapshotMeta() restoreSnapshotMeta {
	return restoreSnapshotMeta{Origin: restoreOriginUnknown}
}

// restoreSnapshotMissing reports whether the planned/state flag requests a
// restore (known true) but no usable snapshot is present.
func restoreSnapshotMissing(flag types.Bool, usable bool) bool {
	return !flag.IsNull() && !flag.IsUnknown() && flag.ValueBool() && !usable
}

// restoreSnapshotCapturedValue computes the restore_snapshot_captured
// attribute: true only when the flag is set and a usable snapshot is
// present ("destroy will restore").
func restoreSnapshotCapturedValue(flag types.Bool, usable bool) types.Bool {
	return types.BoolValue(!flag.IsNull() && !flag.IsUnknown() && flag.ValueBool() && usable)
}

// restoreSnapshotCaptureOrigin classifies a capture that happens in Update
// because no usable snapshot existed: a prior known-true flag means the
// snapshot should have been captured earlier but was not (pre-upgrade
// state, lost snapshot) — the capture is a re-baseline of the current
// values. Any other prior flag (false, null, unknown) is a deliberate
// late enablement.
func restoreSnapshotCaptureOrigin(priorFlag types.Bool, usableBefore bool) string {
	if !priorFlag.IsNull() && !priorFlag.IsUnknown() && priorFlag.ValueBool() && !usableBefore {
		return restoreOriginRebaseline
	}
	return restoreOriginLateEnable
}

// validRestoreSnapshotOrigin reports whether origin is a recognised
// provenance value.
func validRestoreSnapshotOrigin(origin string) bool {
	switch origin {
	case restoreOriginCreate, restoreOriginImport, restoreOriginLateEnable,
		restoreOriginRebaseline, restoreOriginUnknown:
		return true
	}
	return false
}

// encodeRestoreSnapshotMeta serialises provenance metadata.
func encodeRestoreSnapshotMeta(meta restoreSnapshotMeta) ([]byte, error) {
	if !validRestoreSnapshotOrigin(meta.Origin) {
		meta.Origin = restoreOriginUnknown
	}
	return json.Marshal(meta)
}

// decodeRestoreSnapshotMeta deserialises provenance metadata. Empty,
// corrupt or unrecognised payloads classify as origin "unknown" (legacy
// snapshots predate the meta key).
func decodeRestoreSnapshotMeta(raw []byte) restoreSnapshotMeta {
	if len(raw) == 0 {
		return unknownRestoreSnapshotMeta()
	}
	var meta restoreSnapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return unknownRestoreSnapshotMeta()
	}
	if !validRestoreSnapshotOrigin(meta.Origin) {
		return unknownRestoreSnapshotMeta()
	}
	return meta
}

// setRestoreSnapshotMeta records provenance for a snapshot captured now.
func setRestoreSnapshotMeta(ctx context.Context, setKey func(context.Context, string, []byte) diag.Diagnostics, origin string) error {
	raw, err := encodeRestoreSnapshotMeta(restoreSnapshotMeta{
		Origin:     origin,
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	diags := setKey(ctx, restoreSnapshotMetaPrivateKey, raw)
	if diags.HasError() {
		return errors.New(diagsToString(diags))
	}
	return nil
}

// getRestoreSnapshotMeta reads provenance back. An absent, corrupt or
// legacy payload yields origin "unknown".
func getRestoreSnapshotMeta(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics)) restoreSnapshotMeta {
	if getKey == nil {
		return unknownRestoreSnapshotMeta()
	}
	raw, diags := getKey(ctx, restoreSnapshotMetaPrivateKey)
	if diags.HasError() {
		return unknownRestoreSnapshotMeta()
	}
	return decodeRestoreSnapshotMeta(raw)
}

// carryRestoreSnapshotMeta copies provenance verbatim from the request
// private state to the response private state, preserving the original
// capture timestamp. Absent/legacy provenance stays absent (and therefore
// classifies as "unknown" on later reads). It mirrors the snapshot
// carry-forward in Update: when the snapshot is dropped (flag false) the
// caller simply does not call it, so the meta is dropped with it.
func carryRestoreSnapshotMeta(ctx context.Context, getKey func(context.Context, string) ([]byte, diag.Diagnostics), setKey func(context.Context, string, []byte) diag.Diagnostics) error {
	if getKey == nil || setKey == nil {
		return nil
	}
	raw, diags := getKey(ctx, restoreSnapshotMetaPrivateKey)
	if diags.HasError() || len(raw) == 0 {
		return nil
	}
	if decodeRestoreSnapshotMeta(raw).Origin == restoreOriginUnknown {
		// Legacy/corrupt meta: leave absent rather than persisting an
		// explicit unknown record.
		return nil
	}
	diags = setKey(ctx, restoreSnapshotMetaPrivateKey, raw)
	if diags.HasError() {
		return errors.New(diagsToString(diags))
	}
	return nil
}

// addRestoreSnapshotMissingWarning surfaces the shared diagnostic for a
// known-true restore flag with no usable snapshot: destroy will not
// restore, and the next apply re-baselines from the current values.
func addRestoreSnapshotMissingWarning(d *diag.Diagnostics) {
	d.AddAttributeWarning(
		path.Root("restore_on_destroy"),
		"Restore snapshot missing",
		"restore_on_destroy is set, but no usable restore snapshot is present (the resource may "+
			"predate snapshot capture or the snapshot was lost). Destroy will not restore the "+
			"pre-existing values. The next apply captures the current values as a re-baseline; "+
			"pre-Terraform values cannot be recovered.",
	)
}

// addRestoreSnapshotRebaselineWarning surfaces the diagnostic emitted when
// Update captures a re-baseline snapshot because the flag was already true
// but no usable snapshot existed.
func addRestoreSnapshotRebaselineWarning(d *diag.Diagnostics) {
	d.AddAttributeWarning(
		path.Root("restore_on_destroy"),
		"Restore snapshot re-baselined",
		"Re-baseline: the restore snapshot captures current managed values; pre-Terraform "+
			"values were never captured and cannot be recovered. A later destroy will restore "+
			"these re-baselined values.",
	)
}

// restoreSnapshotOriginMessage renders the provenance line for Delete.
// Unknown/legacy provenance yields "" (no extra line: the existing
// restore wording stands alone).
func restoreSnapshotOriginMessage(meta restoreSnapshotMeta) string {
	switch meta.Origin {
	case restoreOriginRebaseline:
		if meta.CapturedAt != "" {
			return fmt.Sprintf("Restoring values re-baselined at %s; pre-Terraform values were never captured.", meta.CapturedAt)
		}
		return "Restoring values re-baselined during this resource's lifetime; pre-Terraform values were never captured."
	case restoreOriginCreate, restoreOriginImport, restoreOriginLateEnable:
		if meta.CapturedAt != "" {
			return fmt.Sprintf("Restoring values captured at %s (%s).", meta.CapturedAt, meta.Origin)
		}
		return fmt.Sprintf("Restoring values captured (%s).", meta.Origin)
	}
	return ""
}

// addRestoreSnapshotOriginWarning emits the provenance line on Delete when
// provenance is known.
func addRestoreSnapshotOriginWarning(d *diag.Diagnostics, meta restoreSnapshotMeta) {
	if msg := restoreSnapshotOriginMessage(meta); msg != "" {
		d.AddAttributeWarning(
			path.Root("restore_on_destroy"),
			"Restore snapshot provenance",
			msg,
		)
	}
}

// plannedRestoreOnDestroyFlag resolves the effective planned
// restore_on_destroy flag for ModifyPlan: the config value when it is
// known, otherwise the planned value (which carries the schema default).
// Bare requests without a readable config/plan report undecided.
func plannedRestoreOnDestroyFlag(ctx context.Context, config tfsdk.Config, plan tfsdk.Plan) (types.Bool, bool) {
	if config.Schema != nil {
		var flag types.Bool
		if diags := config.GetAttribute(ctx, path.Root("restore_on_destroy"), &flag); !diags.HasError() &&
			!flag.IsNull() && !flag.IsUnknown() {
			return flag, true
		}
	}
	if plan.Schema != nil {
		var flag types.Bool
		if diags := plan.GetAttribute(ctx, path.Root("restore_on_destroy"), &flag); !diags.HasError() {
			return flag, true
		}
	}
	return types.BoolUnknown(), false
}

// applyRestoreSnapshotPlanValue applies the ModifyPlan decision for
// restore_snapshot_captured and reports whether the missing-snapshot
// detection fired (callers with additional plan-rescue logic must let the
// detection win and skip the rescue).
//
//   - known flag true + no usable snapshot: missing warning + planned
//     unknown (forces the one-time Update that re-baselines).
//   - known flag true + usable snapshot: planned true.
//   - known flag false: planned false.
//   - null/unknown/undecidable flag: no-op (planned value left alone).
func applyRestoreSnapshotPlanValue(ctx context.Context, resp *resource.ModifyPlanResponse, flag types.Bool, usable bool) bool {
	if flag.IsNull() || flag.IsUnknown() {
		return false
	}
	if restoreSnapshotMissing(flag, usable) {
		addRestoreSnapshotMissingWarning(&resp.Diagnostics)
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("restore_snapshot_captured"), types.BoolUnknown())...)
		return true
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("restore_snapshot_captured"), restoreSnapshotCapturedValue(flag, usable))...)
	return false
}

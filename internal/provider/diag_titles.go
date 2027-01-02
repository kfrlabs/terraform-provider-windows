// Shared diagnostic title convention (#764).
//
// Every diagnostic Summary (title) emitted by a resource or data source
// must conform to the single convention documented here, so users and
// support tooling can reliably pattern-match titles:
//
//  1. Capitalisation: a title starts with an uppercase letter. No title
//     starts with a lowercase letter (attribute names in sentence-start
//     position are capitalised too: "Source_url_sha256 is required …").
//  2. Operation failures: when an operation against the host fails and
//     the title names the Terraform type, the title is exactly
//     "<Operation> windows_<resource> failed" — e.g.
//     "Read windows_feature failed", "Create windows_file failed".
//     The operation is a capitalised verb (Create, Read, Update, Delete,
//     Import, Rename, SetPassword, Enable/Disable, …). There is no
//     "data source" qualifier (a data source read is just "Read …"),
//     no quoted target in the title (the target belongs in the Detail),
//     and no noun-first form ("File <op> failed", "Registry key <op>
//     failed"). A classified failure may add ": <reason>"
//     ("Create windows_file failed: permission denied") or a trailing
//     " [<kind>]" suffix appended by a per-resource helper.
//  3. Not configured: when no provider client is available, the title
//     is always the canonical "Provider not configured" (see
//     addProviderNotConfiguredDiag), never a per-resource variant such
//     as "windows_capability client is not configured".
//
// Descriptive titles that do not report an operation failure against a
// named type ("Invalid import ID", "Data source not found: windows_x
// %q", "windows_x not found", warnings, validator messages) keep their
// specific wording but must still satisfy rule 1 (and rule 3 when they
// report a missing provider client). ImportState diagnostics are the
// deliberate exception to rule 2's template: "Cannot import windows_x
// …" and "Import failed: …" titles keep the import target in the
// title, where it is the point of the message. Sub-operation verbs
// (Rename, SetPassword, Enable/Disable, …) build their rule-2 titles
// through operationFailedTitle rather than as literals.
//
// TestDiagTitles764_ConventionEnforced (diag_titles_test.go) scans the
// provider package and fails when a title breaks these rules; keep it
// green when adding diagnostics.
package provider

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

// providerNotConfiguredTitle is the canonical Summary for every
// "no provider client" diagnostic (convention rule 3).
const providerNotConfiguredTitle = "Provider not configured"

// providerNotConfiguredDetail is the canonical Detail paired with
// providerNotConfiguredTitle when the shared helper emits it.
const providerNotConfiguredDetail = "The provider is not configured; check the provider configuration (host, username and credentials) and retry."

// operationFailedTitle builds the canonical operation-failure title
// (convention rule 2): "<Operation> windows_<resource> failed".
//
// The operation is normalised defensively: surrounding space is
// trimmed, a legacy multi-word label keeps only its last word
// ("data source Read" → "Read"; the reverse legacy order is the
// caller's responsibility), and its first letter is capitalised, so an
// operation variable can never produce a lowercase-start title.
func operationFailedTitle(operation, resourceType string) string {
	op := strings.TrimSpace(operation)
	if fields := strings.Fields(op); len(fields) > 0 {
		op = fields[len(fields)-1]
	}
	op = capitaliseDiagTitle(op)
	return fmt.Sprintf("%s %s failed", op, resourceType)
}

// operationFailedTitleWithReason is operationFailedTitle with a
// classified reason suffix: "<Operation> windows_<resource> failed:
// <reason>". An empty reason yields the plain canonical title.
func operationFailedTitleWithReason(operation, resourceType, reason string) string {
	title := operationFailedTitle(operation, resourceType)
	if reason = strings.TrimSpace(reason); reason != "" {
		title += ": " + reason
	}
	return title
}

// capitaliseDiagTitle uppercases the first rune of s (no-op for an
// empty string or a non-letter first rune).
func capitaliseDiagTitle(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

// addProviderNotConfiguredDiag appends the canonical not-configured
// diagnostic (convention rule 3) used by resources and data sources
// that require a configured provider client.
func addProviderNotConfiguredDiag(diags *diag.Diagnostics) {
	diags.AddError(providerNotConfiguredTitle, providerNotConfiguredDetail)
}

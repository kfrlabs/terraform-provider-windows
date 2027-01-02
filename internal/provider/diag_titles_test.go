// Package provider — consistency test for the diagnostic title
// convention defined in diag_titles.go (#764).
//
// TestDiagTitles764_ConventionEnforced parses every non-test file in
// this package and fails when a diagnostic Summary (title) breaks the
// convention:
//
//  1. capitalisation — every literal title starts with an uppercase
//     letter (no lowercase-start titles anywhere in the provider);
//  2. operation failures naming a Terraform type use the canonical
//     template "<Operation> windows_<resource> failed" (optional
//     ": <reason>" or " [<kind>]" suffix) — the legacy divergent forms
//     ("Read windows_X data source failed", "Read windows_X %q failed",
//     noun-first "File <op> failed" / "Registry key <op> failed" / …,
//     lowercase "windows_X …" titles) are rejected explicitly;
//  3. not-configured — any title mentioning "not configured" must be
//     exactly the canonical "Provider not configured";
//  4. operation labels passed to op-style helpers (addFileDiag,
//     addRKDiag, scheduledTaskErrDiag, …) must be one of the allowed
//     capitalised operations, so a legacy "data source Read" /
//     "Read data source" label cannot reappear.
//
// Titles built by the shared helpers (operationFailedTitle /
// operationFailedTitleWithReason / addProviderNotConfiguredDiag) and
// the per-resource "summary" pass-through variables (validated at
// their call sites) are accepted by construction.
package provider

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/hashicorp/terraform-plugin-framework/diag"
)

func TestOperationFailedTitle764_Helpers(t *testing.T) {
	cases := []struct {
		op, resource, want string
	}{
		{"Read", "windows_feature", "Read windows_feature failed"},
		{"Create", "windows_file", "Create windows_file failed"},
		{"create", "windows_file", "Create windows_file failed"},
		{"data source Read", "windows_feature", "Read windows_feature failed"},
		{"ImportState", "windows_local_group_member", "ImportState windows_local_group_member failed"},
		{"Enable/Disable", "windows_local_user", "Enable/Disable windows_local_user failed"},
	}
	for _, tc := range cases {
		if got := operationFailedTitle(tc.op, tc.resource); got != tc.want {
			t.Errorf("operationFailedTitle(%q, %q) = %q, want %q (#764)", tc.op, tc.resource, got, tc.want)
		}
	}
	if got := operationFailedTitleWithReason("Create", "windows_file", "permission denied"); got != "Create windows_file failed: permission denied" {
		t.Errorf("with-reason title = %q (#764)", got)
	}
	if got := operationFailedTitleWithReason("Read", "windows_feature", ""); got != "Read windows_feature failed" {
		t.Errorf("empty-reason title = %q (#764)", got)
	}
	if title := operationFailedTitle("Read", "windows_feature"); !unicode.IsUpper([]rune(title)[0]) {
		t.Errorf("operation title %q must start uppercase (#764)", title)
	}
}

func TestAddProviderNotConfiguredDiag764_Canonical(t *testing.T) {
	var diags diag.Diagnostics
	addProviderNotConfiguredDiag(&diags)
	if len(diags) != 1 {
		t.Fatalf("expected exactly one diagnostic, got %d (#764)", len(diags))
	}
	if diags[0].Summary() != "Provider not configured" {
		t.Errorf("summary = %q, want canonical %q (#764)", diags[0].Summary(), providerNotConfiguredTitle)
	}
	if diags[0].Detail() != providerNotConfiguredDetail || providerNotConfiguredDetail == "" {
		t.Errorf("detail = %q, want the canonical detail (#764)", diags[0].Detail())
	}
}

var (
	// Literal operation-failure titles must use a CRUD/Import verb;
	// sub-operation verbs (Rename, SetPassword, Enable/Disable, …)
	// go through operationFailedTitle so they stay deliberate.
	reDiag764CanonicalLiteral = regexp.MustCompile(`^(Create|Read|Update|Delete|Import|ImportState) windows_[a-z_]+ failed(?:: .+| \[[^\]]+\])?$`)
	reDiag764CanonicalSprintf = regexp.MustCompile(`^%s windows_[a-z_]+ failed(?:: .+| \[[^\]]+\])?$`)
	reDiag764LegacyNounFirst  = regexp.MustCompile(`^(File|Registry key|Registry value|ACL|SMB share) (%s|[A-Z][A-Za-z]*(/[A-Z][A-Za-z]*)?) failed\b`)
	reDiag764LegacyWindowsDet = regexp.MustCompile(`^windows_[a-z_]+ `)
	reDiag764ResourceType     = regexp.MustCompile(`^windows_[a-z_]+$`)
	// Literal suffixes allowed after a variable/helper-built title
	// prefix in a concatenation: a " [<kind>]" bracket suffix or pure
	// punctuation. Wording after a variable ("…"+target+" failed")
	// is rejected — it must go through the canonical template.
	reDiag764ConcatSuffix = regexp.MustCompile(`^(\s*\[[^\]]*\]\s*|[^\p{L}\p{N}]*)$`)
)

var diag764AllowedOps = map[string]bool{
	"Create": true, "Read": true, "Update": true, "Delete": true,
	"Import": true, "ImportState": true,
}

// diag764AllowedHelperOps additionally permits the sub-operation
// verbs used through operationFailedTitle (windows_local_user).
var diag764AllowedHelperOps = map[string]bool{
	"Create": true, "Read": true, "Update": true, "Delete": true,
	"Import": true, "ImportState": true,
	"Rename": true, "SetPassword": true, "Enable/Disable": true,
}

func TestDiagTitles764_ConventionEnforced(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read provider package dir: %v", err)
	}
	fset := token.NewFileSet()
	type diagFile struct {
		name string
		file *ast.File
		src  string
	}
	var files []diagFile
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, perr := parser.ParseFile(fset, name, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", name, perr)
		}
		raw, rerr := os.ReadFile(name)
		if rerr != nil {
			t.Fatalf("read %s: %v", name, rerr)
		}
		files = append(files, diagFile{name, parsed, string(raw)})
	}
	if len(files) == 0 {
		t.Fatal("no provider source files found to scan (#764)")
	}

	// Classify per-resource diag helpers by their string parameter
	// name: "summary" helpers take the title verbatim, "op" helpers
	// take an operation label and build the title internally.
	summaryArg := map[string]int{}
	opArg := map[string]int{}
	for _, f := range files {
		for _, decl := range f.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || !strings.Contains(fn.Name.Name, "Diag") {
				continue
			}
			idx := 0
			for _, field := range fn.Type.Params.List {
				names := field.Names
				if len(names) == 0 {
					names = []*ast.Ident{{Name: ""}}
				}
				for _, n := range names {
					switch n.Name {
					case "summary":
						summaryArg[fn.Name.Name] = idx
					case "op":
						opArg[fn.Name.Name] = idx
					}
					idx++
				}
			}
		}
	}
	if len(summaryArg) == 0 || len(opArg) == 0 {
		t.Fatalf("helper classification failed: summary helpers=%d op helpers=%d (#764)", len(summaryArg), len(opArg))
	}

	// The shared helper must be used by both resources and data
	// sources (convention rule: one helper for both sides).
	var resourceUsers, dataSourceUsers int
	for _, f := range files {
		if !strings.Contains(f.src, "operationFailedTitle(") && !strings.Contains(f.src, "operationFailedTitleWithReason(") &&
			!strings.Contains(f.src, "addProviderNotConfiguredDiag(") {
			continue
		}
		switch {
		case strings.HasPrefix(f.name, "resource_"):
			resourceUsers++
		case strings.HasPrefix(f.name, "datasource_"):
			dataSourceUsers++
		}
	}
	if resourceUsers == 0 || dataSourceUsers == 0 {
		t.Errorf("shared diag title helper must be used by resources (%d files) and data sources (%d files) (#764)", resourceUsers, dataSourceUsers)
	}

	var failures []string
	fail := func(pos token.Position, format string, args ...any) {
		failures = append(failures, fmt.Sprintf("%s:%d: %s", pos.Filename, pos.Line, fmt.Sprintf(format, args...)))
	}

	var checkString func(s string, sprintf bool, pos token.Position)
	checkString = func(s string, sprintf bool, pos token.Position) {
		if strings.Contains(s, " data source failed") || strings.HasPrefix(s, "Read data source windows_") {
			fail(pos, "legacy divergent title %q: drop the \"data source\" qualifier, use \"<Op> windows_<resource> failed\" (#764)", s)
			return
		}
		if reDiag764LegacyNounFirst.MatchString(s) {
			fail(pos, "legacy noun-first title %q: use operationFailedTitle[WithReason] (#764)", s)
			return
		}
		if reDiag764LegacyWindowsDet.MatchString(s) {
			fail(pos, "title %q starts with a lowercase Terraform type name (#764)", s)
			return
		}
		if strings.Contains(strings.ToLower(s), "not configured") && s != providerNotConfiguredTitle {
			fail(pos, "not-configured title %q must be the canonical %q (#764)", s, providerNotConfiguredTitle)
			return
		}
		if strings.Contains(s, "windows_") && strings.Contains(s, " failed") {
			if sprintf {
				if !reDiag764CanonicalSprintf.MatchString(s) {
					fail(pos, "operation-failure template %q must match \"%%s windows_<resource> failed[|: <reason>]\" (#764)", s)
				}
			} else if !reDiag764CanonicalLiteral.MatchString(s) {
				fail(pos, "operation-failure title %q must match \"<Op> windows_<resource> failed\" with optional \": <reason>\" or \" [<kind>]\" suffix (#764)", s)
			}
			return
		}
		if s == "" {
			fail(pos, "empty diagnostic title (#764)")
			return
		}
		first := []rune(s)[0]
		if sprintf && first == '%' {
			// An op-first Sprintf that is not a canonical operation
			// template ("%s windows_<resource> failed…") was already
			// handled above when it mentions a type; anything else
			// starting with a verb placeholder is non-conforming
			// unless built from operationFailedTitle (skipped by
			// the caller).
			fail(pos, "placeholder-first title template %q is not the canonical operation template (#764)", s)
			return
		}
		if !unicode.IsUpper(first) {
			fail(pos, "diagnostic title %q must start with an uppercase letter (#764)", s)
		}
	}

	litString := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		v, uerr := strconv.Unquote(lit.Value)
		return v, uerr == nil
	}

	// validateHelperCall checks the literal arguments of an
	// operationFailedTitle[WithReason] call: the operation must be an
	// allowed verb, the resource argument a windows_<type> name, and
	// a reason must not smuggle in a not-configured message. Variable
	// arguments (the op threaded through op-style helpers) are
	// validated at that helper's call sites instead.
	validateHelperCall := func(call *ast.CallExpr, pos token.Position) {
		if len(call.Args) > 0 {
			if v, ok := litString(call.Args[0]); ok && !diag764AllowedHelperOps[v] {
				fail(pos, "operationFailedTitle operation %q is not an allowed verb (Create/Read/Update/Delete/Import/ImportState/Rename/SetPassword/Enable/Disable) (#764)", v)
			}
		}
		if len(call.Args) > 1 {
			if v, ok := litString(call.Args[1]); ok && !reDiag764ResourceType.MatchString(v) {
				fail(pos, "operationFailedTitle resource %q must be a windows_<resource> type name (#764)", v)
			}
		}
		if len(call.Args) > 2 {
			if v, ok := litString(call.Args[2]); ok {
				if strings.Contains(strings.ToLower(v), "not configured") {
					fail(pos, "operationFailedTitleWithReason reason %q must not carry a not-configured message; use addProviderNotConfiguredDiag (#764)", v)
				}
				if strings.Contains(v, " data source failed") {
					fail(pos, "operationFailedTitleWithReason reason %q uses the legacy data-source qualifier (#764)", v)
				}
			}
		}
	}

	var validateExpr func(e ast.Expr, pos token.Position)
	validateExpr = func(e ast.Expr, pos token.Position) {
		switch x := e.(type) {
		case *ast.ParenExpr:
			validateExpr(x.X, pos)
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				v, uerr := strconv.Unquote(x.Value)
				if uerr != nil {
					fail(pos, "unquotable title %s (#764)", x.Value)
					return
				}
				checkString(v, false, pos)
			}
		case *ast.Ident:
			// Pass-through variables are validated at their call
			// sites (summary helpers) or are canonical constants.
			if x.Name == "summary" || x.Name == "providerNotConfiguredTitle" {
				return
			}
			fail(pos, "non-constant diagnostic title (variable %q): titles must be literals or built by operationFailedTitle/addProviderNotConfiguredDiag (#764)", x.Name)
		case *ast.CallExpr:
			if isDiag764HelperCall(x) {
				validateHelperCall(x, pos)
				return
			}
			if isDiag764Sprintf(x) {
				// Helper-built prefix: Sprintf("%s [%s]", operationFailedTitle(...), kind).
				// The format must be exactly the kind-bracket template;
				// any other wording around a helper-built prefix is a
				// non-canonical title shape.
				hasHelper := false
				for _, a := range x.Args[1:] {
					if isDiag764HelperCall(a) {
						hasHelper = true
						validateHelperCall(a.(*ast.CallExpr), pos)
					}
				}
				if hasHelper {
					if len(x.Args) == 0 {
						fail(pos, "diagnostic title Sprintf without a literal format (#764)")
						return
					}
					if v, ok := litString(x.Args[0]); !ok || v != "%s [%s]" {
						fail(pos, "helper-built title Sprintf format must be exactly \"%%s [%%s]\" (kind bracket suffix only) (#764)")
					}
					return
				}
				if len(x.Args) > 0 {
					if lit, ok := x.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v, _ := strconv.Unquote(lit.Value)
						checkString(v, true, pos)
						return
					}
				}
				fail(pos, "diagnostic title Sprintf without a literal format (#764)")
				return
			}
			fail(pos, "diagnostic title built by an unsupported call: use a literal or operationFailedTitle[WithReason] (#764)")
		case *ast.BinaryExpr:
			// Flatten the concatenation. A fully literal title is
			// checked as the joined string. Otherwise the first
			// operand sets the title start (literal prefix must be
			// capitalised; summary/helper prefixes are validated at
			// their call sites / by validateHelperCall) and every
			// later literal must be a kind-bracket suffix or pure
			// punctuation — wording after a variable (the migrated
			// `"Read windows_file "+target+" failed"` shape) fails.
			var operands []ast.Expr
			var flatten func(e ast.Expr)
			flatten = func(e ast.Expr) {
				if b, ok := e.(*ast.BinaryExpr); ok {
					flatten(b.X)
					flatten(b.Y)
					return
				}
				operands = append(operands, e)
			}
			flatten(x)
			allLiteral := true
			joined := ""
			for _, op := range operands {
				v, ok := litString(op)
				if !ok {
					allLiteral = false
					break
				}
				joined += v
			}
			if allLiteral {
				checkString(joined, false, pos)
				return
			}
			for i, op := range operands {
				if v, ok := litString(op); ok {
					if i == 0 {
						if v != "" {
							first := []rune(v)[0]
							if !unicode.IsUpper(first) && first != '%' {
								fail(pos, "diagnostic title %q must start with an uppercase letter (#764)", v)
							}
							if strings.Contains(v, "windows_") && strings.Contains(v, " failed") &&
								!reDiag764CanonicalLiteral.MatchString(v) {
								fail(pos, "operation-failure title prefix %q must match \"<Op> windows_<resource> failed\" (#764)", v)
							}
						}
						continue
					}
					if !reDiag764ConcatSuffix.MatchString(v) {
						fail(pos, "concatenated diagnostic title suffix %q after a variable must be only a \" [<kind>]\" bracket or punctuation (#764)", v)
					}
					continue
				}
				if i == 0 {
					switch l := op.(type) {
					case *ast.Ident:
						if l.Name != "summary" && l.Name != "providerNotConfiguredTitle" {
							fail(pos, "diagnostic title starts with variable %q: titles must start uppercase (#764)", l.Name)
						}
					default:
						if isDiag764HelperCall(op) {
							validateHelperCall(op.(*ast.CallExpr), pos)
						} else {
							validateExpr(op, pos)
						}
					}
				}
			}
		default:
			fail(pos, "unsupported diagnostic title expression %T (#764)", e)
		}
	}

	for _, f := range files {
		ast.Inspect(f.file, func(n ast.Node) bool {
			// summary := <title expr> assignments inside helpers.
			if assign, ok := n.(*ast.AssignStmt); ok {
				for i, lhs := range assign.Lhs {
					if id, ok := lhs.(*ast.Ident); ok && id.Name == "summary" && i < len(assign.Rhs) {
						validateExpr(assign.Rhs[i], fset.Position(assign.Pos()))
					}
				}
				return true
			}
			// var summary = <title expr> declarations inside helpers.
			if spec, ok := n.(*ast.ValueSpec); ok {
				for i, name := range spec.Names {
					if name.Name == "summary" && i < len(spec.Values) {
						validateExpr(spec.Values[i], fset.Position(spec.Pos()))
					}
				}
				return true
			}
			// diag.Diagnostic{Summary: <title expr>} literals.
			if lit, ok := n.(*ast.CompositeLit); ok {
				if sel, isSel := lit.Type.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Diagnostic" {
					for _, elt := range lit.Elts {
						if kv, isKV := elt.(*ast.KeyValueExpr); isKV {
							if key, isIdent := kv.Key.(*ast.Ident); isIdent && key.Name == "Summary" {
								validateExpr(kv.Value, fset.Position(lit.Pos()))
							}
						}
					}
				}
				return true
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			pos := fset.Position(call.Pos())
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr:
				switch fun.Sel.Name {
				case "AddError", "AddWarning", "NewErrorDiagnostic", "NewWarningDiagnostic":
					if len(call.Args) > 0 {
						validateExpr(call.Args[0], pos)
					}
				case "AddAttributeError", "AddAttributeWarning":
					if len(call.Args) > 1 {
						validateExpr(call.Args[1], pos)
					}
				default:
					// Method-style helper calls (summary/op params).
					if idx, isSummary := summaryArg[fun.Sel.Name]; isSummary && len(call.Args) > idx {
						validateExpr(call.Args[idx], pos)
					}
					if idx, isOp := opArg[fun.Sel.Name]; isOp && len(call.Args) > idx {
						if v, ok := litString(call.Args[idx]); ok && !diag764AllowedOps[v] {
							fail(pos, "operation label %q passed to %s must be one of Create/Read/Update/Delete/Import/ImportState (#764)", v, fun.Sel.Name)
						}
					}
				}
			case *ast.Ident:
				if idx, isSummary := summaryArg[fun.Name]; isSummary && len(call.Args) > idx {
					validateExpr(call.Args[idx], pos)
				}
				if idx, isOp := opArg[fun.Name]; isOp && len(call.Args) > idx {
					if lit, ok := call.Args[idx].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v, _ := strconv.Unquote(lit.Value)
						if !diag764AllowedOps[v] {
							fail(pos, "operation label %q passed to %s must be one of Create/Read/Update/Delete/Import/ImportState (#764)", v, fun.Name)
						}
					}
				}
			}
			return true
		})
	}

	if len(failures) > 0 {
		t.Errorf("diagnostic title convention violations (#764) — see diag_titles.go:\n%s", strings.Join(failures, "\n"))
	}
}

func isDiag764HelperCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return false
	}
	switch id.Name {
	case "operationFailedTitle", "operationFailedTitleWithReason":
		return true
	}
	return false
}

func isDiag764Sprintf(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Sprintf"
}

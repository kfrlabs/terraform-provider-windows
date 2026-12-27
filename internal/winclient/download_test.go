package winclient

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Structural coverage for the shared target-side download fragment
// (issue #174): correct per-edition TLS handling and no process-global
// state leaks.
func TestPsInvokeDownloadCoreBranch(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "", "$true", "$out", 1048576)
	// PowerShell 7 downloads through HttpClient: validation is skipped
	// via the native DangerousAcceptAnyServerCertificateValidator
	// delegate (a scriptblock callback does not take effect inside the
	// persistent REPL session — CI SelfSignedTLS failure, #572 review).
	for _, want := range []string{
		"$PSVersionTable.PSEdition -eq 'Core'",
		"ServerCertificateCustomValidationCallback = [System.Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator }",
		"System.Net.Http.HttpClientHandler",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment missing %q:\n%s", want, out)
		}
	}
}

func TestPsInvokeDownloadDesktopBranch(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "", "$false", "$out", 1048576)
	// Windows PowerShell 5.1 downloads through System.Net: TLS 1.2 is added
	// to the existing protocol set (never replacing it), and the callback
	// honours the opt-out.
	if !strings.Contains(out, "SecurityProtocol = $__wcPrevProto -bor [System.Net.SecurityProtocolType]::Tls12") {
		t.Errorf("fragment must add Tls12 to the saved protocols:\n%s", out)
	}
	if !strings.Contains(out, "ServerCertificateValidationCallback = { $true }") {
		t.Errorf("fragment must honour the opt-out on Desktop:\n%s", out)
	}
}

func TestPsInvokeDownloadRestoresGlobalState(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "@{}", "$false", "$out", 1048576)
	// The persistent REPL shares one process across calls: both globals are
	// saved up front and restored in finally.
	for _, want := range []string{
		"finally {",
		"SecurityProtocol = $__wcPrevProto",
		"ServerCertificateValidationCallback = $__wcPrevCB",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment missing restore %q:\n%s", want, out)
		}
	}
}

func TestPsInvokeDownloadNeverEnablesLegacyTLS(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "@{A = 'b'}", "$true", "$out", 1048576)
	if strings.Contains(out, "Tls11") {
		t.Errorf("fragment must not reference TLS 1.1:\n%s", out)
	}
	if strings.Count(out, "SecurityProtocolType]::Tls12") != 1 {
		t.Errorf("fragment must reference exactly the Tls12 enum value once:\n%s", out)
	}
}

func TestPsInvokeDownloadHeaders(t *testing.T) {
	withHeaders := psInvokeDownload("'https://example.invalid/x.msi'", "@{A = 'b'}", "$false", "$out", 1048576)
	if !strings.Contains(withHeaders, "$__wcHeaders = @{A = 'b'}") ||
		!strings.Contains(withHeaders, "TryAddWithoutValidation") ||
		!strings.Contains(withHeaders, "throw ('invalid HTTP header: ' + $__wcKey)") {
		t.Errorf("headers expression not wired (add-or-throw):\n%s", withHeaders)
	}
	// A default User-Agent is sent unless the caller supplied one
	// (#572 review: Invoke-WebRequest sent a PowerShell UA).
	if !strings.Contains(withHeaders, "if (-not $__wcHasUA)") ||
		!strings.Contains(withHeaders, "TryAddWithoutValidation('User-Agent', 'PowerShell')") {
		t.Errorf("default User-Agent wiring missing:\n%s", withHeaders)
	}
	withoutHeaders := psInvokeDownload("'https://example.invalid/x.msi'", "", "$false", "$out", 1048576)
	if strings.Contains(withoutHeaders, "$__wcHeaders") {
		t.Errorf("headers must be omitted when empty:\n%s", withoutHeaders)
	}
	if !strings.Contains(withoutHeaders, "TryAddWithoutValidation('User-Agent', 'PowerShell')") {
		t.Errorf("default User-Agent must be sent even without caller headers:\n%s", withoutHeaders)
	}
}

// #572: the download streams chunk-by-chunk with a byte counter and
// aborts (removing the partial file) past maxBytes, instead of
// Invoke-WebRequest -OutFile filling the target volume unbounded.
func TestPsInvokeDownloadStreamingCap(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "", "$false", "$out", 1048576)
	for _, want := range []string{
		"ResponseHeadersRead",
		"ReadAsStreamAsync",
		"$__wcTotal -gt 1048576",
		"download exceeded maximum size of 1048576 bytes",
		"Remove-Item -LiteralPath $out -Force",
		"IsSuccessStatusCode",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Invoke-WebRequest") {
		t.Error("fragment must stream via HttpClient, not Invoke-WebRequest -OutFile")
	}
	// The cap check must precede the write of the chunk that crossed it.
	if strings.Index(out, "$__wcTotal -gt 1048576") > strings.Index(out, "$__wcFs.Write") {
		t.Error("size cap must be enforced before writing the chunk")
	}
}

func TestPsInvokeDownloadSubstitutesExpressions(t *testing.T) {
	out := psInvokeDownload("([string]$cfg.source_url)", "", "([bool]$cfg.insecure_skip_verify)", "$installerPath", 1073741824)
	for _, want := range []string{
		"([string]$cfg.source_url)", "([bool]$cfg.insecure_skip_verify)", "$installerPath",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expression %q not embedded:\n%s", want, out)
		}
	}
	if strings.Contains(out, "@@") {
		t.Errorf("unsubstituted placeholder remains:\n%s", out)
	}
}

// Both call sites must render the shared fragment with no placeholders
// left and no legacy-TLS references.
func TestDownloadCallSitesUseSharedFragment(t *testing.T) {
	script, _, err := buildFileSetScript(FileInput{
		Path:             `C:\f.txt`,
		DownloadOnTarget: true,
		SourceURL:        "https://example.invalid/f.txt",
		SourceURLSHA256:  "sha256:deadbeef",
	})
	if err != nil {
		t.Fatalf("buildFileSetScript: %v", err)
	}
	lp := lpCreateScript()

	for name, rendered := range map[string]string{"windows_file": script, "windows_legacy_package": lp} {
		if strings.Contains(rendered, "@@") {
			t.Errorf("%s: unsubstituted placeholder remains", name)
		}
		for _, want := range []string{"DangerousAcceptAnyServerCertificateValidator", "PSEdition", "finally {"} {
			if !strings.Contains(rendered, want) {
				t.Errorf("%s: rendered script missing %q", name, want)
			}
		}
		if strings.Contains(rendered, "Tls11") {
			t.Errorf("%s: rendered script still enables TLS 1.1", name)
		}
	}
	if !strings.Contains(lp, "download_failed") {
		t.Error("windows_legacy_package: download_failed envelope lost in rewrite")
	}
	if !strings.Contains(script, "download_failed") {
		t.Error("windows_file: download_failed envelope lost in rewrite")
	}
}

// #662: the shared free-disk guard fragment must use DriveInfo on the system
// drive, fail closed with 'insufficient_disk_space', and pin its threshold
// literal to targetFreeSpaceMinBytes.
func TestDownloadFreeSpaceGuardFragment(t *testing.T) {
	if targetFreeSpaceMinBytes != 1<<30 {
		t.Fatalf("targetFreeSpaceMinBytes = %d, want 1 GiB (1073741824)", targetFreeSpaceMinBytes)
	}
	lit := strconv.FormatInt(targetFreeSpaceMinBytes, 10)
	for _, want := range []string{
		"function Assert-WCFreeDiskSpace",
		"[System.IO.DriveInfo]::new($env:SystemDrive).AvailableFreeSpace",
		fmt.Sprintf("$requiredBytes = [int64]%s", lit),
		"$freeBytes -lt $requiredBytes",
		"'insufficient_disk_space'",
		"Could not determine free disk space on system drive",
		"Insufficient free disk space on system drive",
		"drive = [string]$env:SystemDrive",
		"free_bytes = [string]$freeBytes",
		"required_bytes = [string]$requiredBytes",
		"return $false",
		"return $true",
	} {
		if !strings.Contains(psWinclientFreeDiskGuard, want) {
			t.Errorf("free-disk guard fragment missing %q:\n%s", want, psWinclientFreeDiskGuard)
		}
	}
	if strings.Contains(psWinclientFreeDiskGuard, "@@") {
		t.Errorf("free-disk guard fragment has an unsubstituted placeholder:\n%s", psWinclientFreeDiskGuard)
	}
	// The threshold literal in the fragment is exactly the formatted Go const.
	if !strings.Contains(psWinclientFreeDiskGuard, lit) {
		t.Errorf("free-disk guard must contain the formatted targetFreeSpaceMinBytes %q", lit)
	}
}

// #662: every install path of the five tool-managed resources must call the
// free-disk guard before invoking its tool, and no read/delete/uninstall
// body may call it.
func TestDownloadFreeSpaceGuardCallSites(t *testing.T) {
	assertGuardBetween := func(name, script, anchor, tool string) {
		t.Helper()
		anchorIdx := strings.Index(script, anchor)
		if anchorIdx < 0 {
			t.Errorf("%s: anchor %q not found", name, anchor)
			return
		}
		rest := script[anchorIdx:]
		guardIdx := strings.Index(rest, "(Assert-WCFreeDiskSpace)")
		if guardIdx < 0 {
			t.Errorf("%s: no Assert-WCFreeDiskSpace call after %q", name, anchor)
			return
		}
		toolIdx := strings.Index(rest, tool)
		if toolIdx < 0 {
			t.Errorf("%s: tool invocation %q not found after %q", name, tool, anchor)
			return
		}
		if guardIdx > toolIdx {
			t.Errorf("%s: Assert-WCFreeDiskSpace call must precede %q invocation", name, tool)
		}
	}

	// The guard definition is composed into exactly the five headers, once each.
	for name, header := range map[string]string{
		"winget_package":    wpHeader,
		"powershell_module": psPowershellModuleHeader,
		"capability":        psCapabilityHeader,
		"language_pack":     psLanguagePackHeader,
		"feature":           psFeatureHeader,
	} {
		if n := strings.Count(header, "function Assert-WCFreeDiskSpace"); n != 1 {
			t.Errorf("%s header must define Assert-WCFreeDiskSpace exactly once, got %d", name, n)
		}
	}

	// Winget: install (after EC-2) and upgrade (after not-installed check).
	assertGuardBetween("winget install", wpInstallBody, "'already_installed'", "$r = Invoke-Winget")
	assertGuardBetween("winget upgrade", wpUpdateBody, "package is not currently installed", "$r = Invoke-Winget")

	// PowerShell module: guard is the first statement of Invoke-PSMInstall,
	// and both Create and Update abort on its $false before post-install.
	if !strings.Contains(psPowershellModuleRemainder, "if (-not (Assert-WCFreeDiskSpace)) { return $false }") {
		t.Error("Invoke-PSMInstall must return $false when the free-disk guard fails")
	}
	guardIdx := strings.Index(psPowershellModuleHeader, "(Assert-WCFreeDiskSpace)")
	toolIdx := strings.Index(psPowershellModuleHeader, "Install-PSResource @params")
	if guardIdx < 0 || toolIdx < 0 || guardIdx > toolIdx {
		t.Errorf("powershell_module: Assert-WCFreeDiskSpace must precede Install-PSResource (guard=%d tool=%d)", guardIdx, toolIdx)
	}
	for name, body := range map[string]string{
		"powershell_module create": psPowershellModuleCreateBody,
		"powershell_module update": psPowershellModuleUpdateBody,
	} {
		if !strings.Contains(body, "if (-not (Invoke-PSMInstall") {
			t.Errorf("%s: call site must abort when Invoke-PSMInstall returns $false (guard emitted the envelope)", name)
		}
	}

	// Capability: after the limit_access/source guards, before Add.
	assertGuardBetween("capability apply", psCapabilityApplyBody, "'source_missing'", "Add-WindowsCapability @params")

	// Language pack: Basic capability, DISM .cab package, and each optional.
	assertGuardBetween("language_pack basic", psLanguagePackApplyBody, "# --- Install phase", "Add-WindowsCapability -Online -Name $capName")
	assertGuardBetween("language_pack cab", psLanguagePackApplyBody, "install_via_capability=false requires", "Add-WindowsPackage -Online")
	assertGuardBetween("language_pack optional", psLanguagePackApplyBody, "foreach ($row in $optMap)", "Add-WindowsCapability -Online -Name $optName")
	if n := strings.Count(psLanguagePackApplyBody, "(Assert-WCFreeDiskSpace)"); n != 3 {
		t.Errorf("language_pack apply body must guard all three Add paths, got %d guard calls", n)
	}

	// Feature: the free-disk guard is gated on pending install work, so an
	// already-installed parent with no pending subfeatures (the adopt /
	// idempotent-Update path) does not fail insufficient_disk_space when
	// Install-WindowsFeature would no-op. Ordering is pinned:
	// Removed/source_missing guard -> $needsWork predicate -> disk guard ->
	// Install-WindowsFeature. Management tools are not distinguishable from
	// $cur alone, so $IncludeMgmt with an Installed parent conservatively
	// counts as pending work (see the Run-Install comment). SubFeatures are
	// a string[] of NAMES (LAB 203, Server 2025), so the predicate resolves
	// each name via Get-WindowsFeature and enqueues nested names; the old
	// direct-object foreach form must not return.
	assertGuardBetween("feature install", psFeatureInstallBody, "has install_state=Removed", "Install-WindowsFeature @params")
	for _, want := range []string{
		"$needsWork = ($cur.InstallState -ne 'Installed')",
		"if ($IncludeSub -and $cur.SubFeatures)",
		"$pendingNames = @($cur.SubFeatures)",
		"$seenNames = @{}",
		"$pendingNames = @($pendingNames | Select-Object -Skip 1)",
		"if ($seenNames.Contains($sfName)) { continue }",
		"$seenNames[$sfName] = $true",
		"$sf = Get-WindowsFeature -Name $sfName -ErrorAction Stop",
		"if ([string]$sf.InstallState -ne 'Installed') { $needsWork = $true }",
		"if ($sf.SubFeatures) { $pendingNames += @($sf.SubFeatures) }",
		"if ($IncludeMgmt -and ($cur.InstallState -eq 'Installed')) { $needsWork = $true }",
		"if ($needsWork -and -not (Assert-WCFreeDiskSpace)) { return }",
	} {
		if !strings.Contains(psFeatureInstallBody, want) {
			t.Errorf("feature install: pending-work predicate fragment %q missing", want)
		}
	}
	removedIdx := strings.Index(psFeatureInstallBody, "has install_state=Removed")
	needsIdx := strings.Index(psFeatureInstallBody, "$needsWork = ($cur.InstallState -ne 'Installed')")
	guardGateIdx := strings.Index(psFeatureInstallBody, "if ($needsWork -and -not (Assert-WCFreeDiskSpace))")
	featureToolIdx := strings.Index(psFeatureInstallBody, "Install-WindowsFeature @params")
	if removedIdx < 0 || removedIdx >= needsIdx || needsIdx >= guardGateIdx || guardGateIdx >= featureToolIdx {
		t.Errorf("feature install: ordering must be Removed guard (%d) < $needsWork predicate (%d) < disk guard (%d) < Install-WindowsFeature (%d)",
			removedIdx, needsIdx, guardGateIdx, featureToolIdx)
	}
	if strings.Contains(psFeatureInstallBody, "if (-not (Assert-WCFreeDiskSpace)) { return }") {
		t.Error("feature install: disk guard must stay conditional on $needsWork, not unconditional")
	}
	if strings.Contains(psFeatureInstallBody, "foreach ($sf in $cur.SubFeatures)") {
		t.Error("feature install: SubFeatures are names, not objects; resolve each via Get-WindowsFeature instead of a direct-object foreach")
	}
	resolveIdx := strings.Index(psFeatureInstallBody, "$sf = Get-WindowsFeature -Name $sfName -ErrorAction Stop")
	sfStateIdx := strings.Index(psFeatureInstallBody, "[string]$sf.InstallState")
	if resolveIdx < 0 || sfStateIdx < 0 || resolveIdx >= sfStateIdx {
		t.Errorf("feature install: $sf must be resolved via Get-WindowsFeature (%d) before $sf.InstallState is read (%d)", resolveIdx, sfStateIdx)
	}

	// No guard call in any read/delete/uninstall body (definitions live in
	// the shared headers; bodies are asserted per body string).
	for name, body := range map[string]string{
		"winget read":              wpReadBody,
		"winget uninstall":         wpUninstallBody,
		"powershell_module read":   psPowershellModuleReadBody,
		"powershell_module delete": psPowershellModuleDeleteBody,
		"capability read":          psCapabilityReadBody,
		"capability delete":        psCapabilityDeleteBody,
		"language_pack read":       psLanguagePackReadBody,
		"language_pack delete":     psLanguagePackDeleteBody,
		"feature read":             psFeatureReadBody,
		"feature uninstall":        psFeatureUninstallBody,
	} {
		if strings.Contains(body, "Assert-WCFreeDiskSpace") {
			t.Errorf("%s body must not call Assert-WCFreeDiskSpace", name)
		}
	}
}

// #662: 'insufficient_disk_space' maps to the new typed kind in all five
// resources and matches each resource's sentinel via errors.Is.
func TestDownloadFreeSpaceGuardKinds(t *testing.T) {
	if got := wpMapKind("insufficient_disk_space"); got != WingetPackageErrorInsufficientDiskSpace {
		t.Errorf("wpMapKind(insufficient_disk_space) = %q, want %q", got, WingetPackageErrorInsufficientDiskSpace)
	}
	if got := mapPowershellModuleKind("insufficient_disk_space"); got != PowershellModuleErrorInsufficientDiskSpace {
		t.Errorf("mapPowershellModuleKind(insufficient_disk_space) = %q, want %q", got, PowershellModuleErrorInsufficientDiskSpace)
	}
	if got := mapCapabilityKind("insufficient_disk_space"); got != CapabilityErrorInsufficientDiskSpace {
		t.Errorf("mapCapabilityKind(insufficient_disk_space) = %q, want %q", got, CapabilityErrorInsufficientDiskSpace)
	}
	if got := mapLanguagePackKind("insufficient_disk_space"); got != LanguagePackErrorInsufficientDiskSpace {
		t.Errorf("mapLanguagePackKind(insufficient_disk_space) = %q, want %q", got, LanguagePackErrorInsufficientDiskSpace)
	}
	if got := mapFeatureKind("insufficient_disk_space"); got != FeatureErrorInsufficientDiskSpace {
		t.Errorf("mapFeatureKind(insufficient_disk_space) = %q, want %q", got, FeatureErrorInsufficientDiskSpace)
	}

	sentinelCases := []struct {
		name string
		err  error
		sent error
	}{
		{"winget", NewWingetPackageError(WingetPackageErrorInsufficientDiskSpace, "low disk", nil, nil), ErrWingetPackageInsufficientDiskSpace},
		{"powershell_module", NewPowershellModuleError(PowershellModuleErrorInsufficientDiskSpace, "low disk", nil, nil), ErrPowershellModuleInsufficientDiskSpace},
		{"capability", NewCapabilityError(CapabilityErrorInsufficientDiskSpace, "low disk", nil, nil), ErrCapabilityInsufficientDiskSpace},
		{"language_pack", NewLanguagePackError(LanguagePackErrorInsufficientDiskSpace, "low disk", nil, nil), ErrLanguagePackInsufficientDiskSpace},
		{"feature", NewFeatureError(FeatureErrorInsufficientDiskSpace, "low disk", nil, nil), ErrFeatureInsufficientDiskSpace},
	}
	for _, tc := range sentinelCases {
		if !errors.Is(tc.err, tc.sent) {
			t.Errorf("%s: errors.Is(%v, sentinel) must be true", tc.name, tc.err)
		}
	}
}

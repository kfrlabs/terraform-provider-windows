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
	// #617: $__wcHeaders is now ALWAYS emitted, as a $null reset when the
	// caller supplies no headers: the persistent REPL would otherwise leak
	// the previous call's hashtable into this download. The reset must
	// precede any caller assignment and no DefaultRequestHeaders may be used.
	if !strings.Contains(withoutHeaders, "$__wcHeaders = $null") {
		t.Errorf("empty headersExpr must emit the $__wcHeaders = $null reset:\n%s", withoutHeaders)
	}
	if strings.Contains(withoutHeaders, "$__wcHeaders = @{") {
		t.Errorf("empty headersExpr must not assign a hashtable literal:\n%s", withoutHeaders)
	}
	if strings.Contains(withoutHeaders, "DefaultRequestHeaders") {
		t.Errorf("headers must never be replayed via DefaultRequestHeaders:\n%s", withoutHeaders)
	}
	if !strings.Contains(withoutHeaders, "TryAddWithoutValidation('User-Agent', 'PowerShell')") {
		t.Errorf("default User-Agent must be sent even without caller headers:\n%s", withoutHeaders)
	}
	// The $null reset must come before the caller hashtable assignment so
	// a stale REPL hashtable cannot survive into this call.
	if nullIdx, assignIdx := strings.Index(withHeaders, "$__wcHeaders = $null"), strings.Index(withHeaders, "$__wcHeaders = @{A = 'b'}"); nullIdx < 0 || assignIdx < 0 || nullIdx > assignIdx {
		t.Errorf("withHeaders: $null reset (%d) must precede assignment (%d):\n%s", nullIdx, assignIdx, withHeaders)
	}
	// headersExpr == $__wcHeaders (windows_file stdin hashtable): NO
	// null-reset may be emitted, it would wipe the just-materialised
	// hashtable the self-assignment then tries to keep (#617).
	stdinHeaders := psInvokeDownload("'https://example.invalid/x.msi'", "$__wcHeaders", "$false", "$out", 1048576)
	if strings.Contains(stdinHeaders, "$__wcHeaders = $null") {
		t.Errorf("$__wcHeaders expr must not emit a null reset (would wipe stdin hashtable):\n%s", stdinHeaders)
	}
	if !strings.Contains(stdinHeaders, "$__wcHeaders = $__wcHeaders") {
		t.Errorf("$__wcHeaders expr must keep the self-assignment:\n%s", stdinHeaders)
	}
	if strings.Contains(stdinHeaders, "DefaultRequestHeaders") {
		t.Errorf("stdin headers must never go through DefaultRequestHeaders:\n%s", stdinHeaders)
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

// #617 C2 (winclient half): RedactSourceURL strips userinfo, query and
// fragment, keeps scheme/host (incl. port, bracketed IPv6) and escaped
// path, and never echoes an unparseable input.
func TestRedactSourceURL617(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"userinfo+query+fragment+port", "https://user:s3cret617@downloads.example:8443/pub/file.bin?sig=zzz617#frag", "https://downloads.example:8443/pub/file.bin"},
		{"token-only userinfo", "https://token617@host.example/x", "https://host.example/x"},
		{"ordinary https unchanged", "https://host.example/a/b.txt", "https://host.example/a/b.txt"},
		{"ordinary http unchanged", "http://host.example/a/b.bin", "http://host.example/a/b.bin"},
		{"signed query without userinfo", "https://cdn.example/f?sig=zzz617&exp=1", "https://cdn.example/f"},
		{"fragment stripped", "https://host.example/f#frag617", "https://host.example/f"},
		{"host only no path", "https://user:s3cret617@host.example", "https://host.example"},
		{"escaped path preserved", "https://user:s3cret617@host.example/a%20b/c%2Fd?sig=zzz617", "https://host.example/a%20b/c%2Fd"},
		{"ipv6 with port", "https://user:s3cret617@[2001:db8::1]:8443/f?sig=zzz617", "https://[2001:db8::1]:8443/f"},
		{"ipv6 loopback no port", "http://user:s3cret617@[::1]/f", "http://[::1]/f"},
		{"empty", "", "[invalid source_url]"},
		{"invalid escape in path", "https://user:s3cret617@host.example/%zz?token=token617", "[invalid source_url]"},
		{"unterminated ipv6", "http://[::1", "[invalid source_url]"},
		{"relative path only", "/only/path?sig=zzz617", "[invalid source_url]"},
		{"scheme but no host", "https:///path?sig=zzz617", "[invalid source_url]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactSourceURL(tc.raw)
			if got != tc.want {
				t.Errorf("RedactSourceURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			for _, secret := range []string{"s3cret617", "zzz617", "token617", "sig=", "frag617"} {
				if strings.Contains(got, secret) {
					t.Errorf("RedactSourceURL(%q) = %q leaks %q", tc.raw, got, secret)
				}
			}
		})
	}
}

// #617 C4 script pins (regression guards ONLY — these substrings prove the
// generated PowerShell text, never Windows-host behaviour; the behavioural
// proof for target mode is the LAB campaign listed in proof_gaps):
// manual redirects, per-request headers, no DefaultRequestHeaders replay,
// hostname-change / https->http strip condition, max-redirection throw.
func TestPsInvokeDownload617ManualRedirectPins(t *testing.T) {
	out := psInvokeDownload("'https://example.invalid/x.msi'", "@{A = 'b'}", "$false", "$out", 1048576)
	for _, want := range []string{
		"$__wcHandler.AllowAutoRedirect = $false",
		"$__wcHandler.MaxAutomaticRedirections = 5",
		"$__wcReq = New-Object System.Net.Http.HttpRequestMessage",
		"$__wcReq.Headers.TryAddWithoutValidation([string]$__wcKey, [string]$__wcHeaders[$__wcKey])",
		"if (-not $__wcStripHeaders -and $null -ne $__wcHeaders)",
		"$__wcStripHeaders = $true",
		"$__wcNextUrl.Host -ne $__wcCurrentUrl.Host -or ($__wcCurrentUrl.Scheme -eq 'https' -and $__wcNextUrl.Scheme -eq 'http')",
		"if ($__wcCode -in 301,302,303,307,308)",
		"throw 'download exceeded maximum redirections (5)'",
		"$__wcClient.SendAsync($__wcReq",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fragment missing %q:\n%s", want, out)
		}
	}
	for _, notWant := range []string{
		"DefaultRequestHeaders.TryAdd",
		"$__wcClient.DefaultRequestHeaders",
		"AllowAutoRedirect = $true",
		"GetAsync",
	} {
		if strings.Contains(out, notWant) {
			t.Errorf("fragment must not contain %q:\n%s", notWant, out)
		}
	}
}

// #617: both rendered call sites (windows_file target mode and
// windows_legacy_package) must carry the manual-redirect fragment, and
// their Emit-Err url context must be the redacted rendering only. Script
// pins only — lab proof is tracked separately (C4 proof_gap).
func TestDownloadCallSites617RedactedContextAndManualRedirects(t *testing.T) {
	secretURL := "https://user:s3cret617@dl.example:8443/pub/f.bin?sig=zzz617#frag"
	fileScript, _, err := buildFileSetScript(FileInput{
		Path:             `C:\f.bin`,
		DownloadOnTarget: true,
		SourceURL:        secretURL,
		SourceURLSHA256:  "sha256:deadbeef",
	})
	if err != nil {
		t.Fatalf("buildFileSetScript: %v", err)
	}
	lpScript := lpCreateScript()

	for name, rendered := range map[string]string{"windows_file": fileScript, "windows_legacy_package": lpScript} {
		for _, want := range []string{
			"$__wcHandler.AllowAutoRedirect = $false",
			"$__wcReq.Headers.TryAddWithoutValidation",
			"$__wcNextUrl.Host -ne $__wcCurrentUrl.Host",
			"throw 'download exceeded maximum redirections (5)'",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("%s: rendered script missing %q", name, want)
			}
		}
		if strings.Contains(rendered, "DefaultRequestHeaders.TryAdd") {
			t.Errorf("%s: rendered script must not replay headers via DefaultRequestHeaders", name)
		}
	}

	// windows_file Emit-Err context: redacted URL literal only. (The raw
	// URL necessarily still appears in the download expression itself, so
	// this pin targets the Emit-Err snippet, not the whole script.)
	wantCtx := "Emit-Err 'download_failed' $_.Exception.Message @{ url = 'https://dl.example:8443/pub/f.bin' }"
	if !strings.Contains(fileScript, wantCtx) {
		t.Errorf("windows_file Emit-Err context must be the redacted URL %q:\n%s", wantCtx, fileScript)
	}
	// windows_legacy_package: context uses $__lpRedacted built from
	// Authority (no userinfo) + AbsolutePath (no query/fragment).
	for _, want := range []string{
		"$__lpU.Authority",
		"$__lpU.AbsolutePath",
		"@{ url = $__lpRedacted }",
		"'[invalid source_url]'",
	} {
		if !strings.Contains(lpScript, want) {
			t.Errorf("windows_legacy_package: missing redacted-context pin %q", want)
		}
	}
	if strings.Contains(lpScript, "@{ url = ([string]$cfg.source_url) }") {
		t.Error("windows_legacy_package: Emit-Err context must not interpolate the raw source_url")
	}
}

// #617 attempt 3 regression pin (script text ONLY — proves the generated
// fragment, never PowerShell's runtime conversion behaviour on a Windows
// host; that behavioural proof remains the C4 lab/CI-parse-corpus domain
// in proof_gaps): the initial [System.Uri](...) cast in psInvokeDownload
// is guarded by try/catch rethrowing the fixed 'invalid source_url'
// literal, for both headersExpr variants, and it is the ONLY
// [System.Uri]( cast in the fragment (the redirect hop uses ::new).
func TestPsInvokeDownload617GuardedInitialUriCast(t *testing.T) {
	for _, tc := range []struct {
		name        string
		headersExpr string
	}{
		{name: "empty_headers", headersExpr: ""},
		{name: "stdin_wc_headers", headersExpr: "$__wcHeaders"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := psInvokeDownload("'https://example.invalid/x.msi'", tc.headersExpr, "$false", "$out", 1048576)
			guarded := "try { $__wcCurrentUrl = [System.Uri]('https://example.invalid/x.msi') } catch { throw 'invalid source_url' }"
			if !strings.Contains(out, guarded) {
				t.Errorf("fragment must contain the guarded initial Uri cast %q:\n%s", guarded, out)
			}
			if n := strings.Count(out, "[System.Uri]("); n != 1 {
				t.Errorf("fragment must contain exactly one [System.Uri]( cast (the guarded one), got %d:\n%s", n, out)
			}
			if rest := strings.Replace(out, guarded, "", 1); strings.Contains(rest, "[System.Uri](") {
				t.Errorf("fragment must contain no unguarded [System.Uri]( cast outside the guarded try:\n%s", out)
			}
		})
	}
}

// Package winclient: persistent PowerShell session over a single SSH
// connection (issue #81).
//
// The remote side runs one long-lived pwsh.exe that reads successive
// requests from stdin and frames each response with a sentinel line, instead
// of one connection + one process per call. This amortises costly module
// imports (e.g. ServerManager for windows_feature, ~18s cold) across every
// call in a Terraform run instead of paying them on every single call.
package winclient

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// REPL wire protocol framing. These prefixes are chosen to be vanishingly
// unlikely to collide with real script output: legitimate JSON envelopes and
// PowerShell error text never start with "##WINCLIENT-".
const (
	replReadyPrefix     = "##WINCLIENT-READY:"
	replReadySuffix     = "##"
	replLangPrefix      = "##WINCLIENT-LANG:"
	replLangSuffix      = "##"
	replEndStdoutPrefix = "##WINCLIENT-END:"
	replEndStdoutSuffix = "##"
)

// psReplBootstrap is the fixed script passed via -EncodedCommand. Unlike the
// historical one-shot bootstrap, it never returns on its own: it loops,
// reading one request (two base64 lines: script, then secret input) at a
// time, and frames each response so the client can tell where one call's
// output ends and the next begins.
//
// The secret is redirected onto [Console]::In for the duration of the call
// via [Console]::SetIn, bounded to exactly the decoded secret bytes. This
// means existing scripts' [Console]::In.ReadLine() / ReadToEnd() calls work
// unmodified: ReadToEnd() hits the end of the secret's own MemoryStream, not
// the outer pipe, so it never blocks waiting for the next request.
//
// The first statement announces the session language mode
// ($ExecutionContext.SessionState.LanguageMode) on its own LANG line, using
// only CLM-permitted syntax (a plain Write-Output of a string concatenation)
// before any New-Object / [Console] / [ScriptBlock] use, so a constrained
// host still reports its mode instead of failing the handshake silently.
//
// Console encoding is forced to UTF-8 once, before the handshake marker, so
// it covers every write for the whole session rather than being re-applied per
// call (#102): with a redirected stdout [Console]::OutputEncoding is the
// OEM/ANSI code page rather than UTF-8, and every response byte reaches Go
// through [Console]::Out.WriteLine, so non-ASCII text was destroyed on that
// hop before encoding/json ever saw it. Both knobs are set:
// [Console]::OutputEncoding for what PowerShell writes to the console
// (and the decoding of native exes' stdout),
// $OutputEncoding for the outbound pipe. New-Object Text.UTF8Encoding $false
// is the BOM-less encoder — NOT the [Text.Encoding]::UTF8 static property,
// which emits a BOM that would prefix the handshake marker. Both assignments are
// guarded because $ErrorActionPreference is 'Stop': a host that refuses them
// must degrade to the previous behaviour instead of failing the handshake.
const psReplBootstrap = `$ErrorActionPreference = 'Stop'
Write-Output ('` + replLangPrefix + `' + $ExecutionContext.SessionState.LanguageMode + '` + replLangSuffix + `')
$__wcUtf8NoBom = New-Object Text.UTF8Encoding $false
try { [Console]::OutputEncoding = $__wcUtf8NoBom } catch { }
try { $OutputEncoding = $__wcUtf8NoBom } catch { }
$__wcMarker = [guid]::NewGuid().ToString('N')
[Console]::Out.WriteLine('` + replReadyPrefix + `' + $__wcMarker + '` + replReadySuffix + `')
[Console]::Out.Flush()
while ($true) {
  $__b64Script = [Console]::In.ReadLine()
  if ($null -eq $__b64Script) { break }
  $__b64Secret = [Console]::In.ReadLine()
  if ($null -eq $__b64Secret) { $__b64Secret = '' }
  $__scriptBytes = [Convert]::FromBase64String($__b64Script)
  $__script = [Text.Encoding]::Unicode.GetString($__scriptBytes)
  if ($__b64Secret.Length -gt 0) {
    $__secretBytes = [Convert]::FromBase64String($__b64Secret)
  } else {
    $__secretBytes = [byte[]]::new(0)
  }
  $__secretReader = New-Object IO.StreamReader(New-Object IO.MemoryStream(,$__secretBytes))
  $__prevIn = [Console]::In
  $__status = 0
  [Console]::SetIn($__secretReader)
  try {
    & ([ScriptBlock]::Create($__script))
  } catch {
    $__status = 1
    [Console]::Error.WriteLine(($_ | Out-String))
  } finally {
    [Console]::SetIn($__prevIn)
  }
  [Console]::Out.WriteLine('` + replEndStdoutPrefix + `' + $__wcMarker + ':' + $__status + '` + replEndStdoutSuffix + `')
  [Console]::Out.Flush()
  [Console]::Error.WriteLine('` + replEndStdoutPrefix + `' + $__wcMarker + '` + replEndStdoutSuffix + `')
  [Console]::Error.Flush()
}
`

// replBootstrapCommand builds the fixed shell invocation for the
// persistent REPL. Its length does not depend on any script sent later,
// matching the constant-command-line guarantee from #39.
//
// The host is pwsh.exe (PowerShell 7), never powershell.exe (5.1): repeated
// stdin writes to a reused 5.1 session stall server-side in Win32-OpenSSH
// (see ADR-0010), while pwsh sessions serve arbitrarily many sequential
// requests. Hosts without pwsh.exe never reach this command — Client.run
// falls back to the one-shot powershell.exe transport instead.
func replBootstrapCommand() string {
	return fmt.Sprintf("pwsh.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand %s", encodePowerShell(psReplBootstrap))
}

// encodeReplRequest lays out one request: the base64 (UTF-16LE) script on
// its own line, then the base64 (raw bytes) secret on its own line. Both
// sides are base64 specifically so either can contain arbitrary bytes,
// including newlines, without ambiguity about where one field ends and the
// next begins — unlike the old one-shot layout, where the secret could
// safely be the raw remainder of stdin because the process exited right
// after reading it.
func encodeReplRequest(script, secret string) string {
	return encodePowerShell(script) + "\n" + encodeReplSecret(secret) + "\n"
}

// encodeReplSecret base64-encodes the raw secret bytes (no UTF-16LE
// transform: the secret travels as opaque bytes and existing scripts read it
// back with [Console]::In, exactly as before).
func encodeReplSecret(secret string) string {
	return base64.StdEncoding.EncodeToString([]byte(secret))
}

// readReplResponse reads one framed response from the REPL: stdout lines up
// to the nonce-qualified "##WINCLIENT-END:<nonce>:<status>##" marker, and
// stderr lines up to "##WINCLIENT-END:<nonce>##", where nonce is the
// per-session marker announced by the bootstrap handshake. status is 0 when
// the script ran to completion, 1 when it raised an uncaught error (the
// persistent-session analogue of the old non-zero process exit).
//
// The nonce qualifies every marker so a stale or replayed framing line can
// never terminate the wrong call: lines carrying a bare legacy marker or a
// foreign nonce pass through as ordinary script output, and only the exact
// nonce announced for this session ends the response (fail closed).
//
// The two streams are drained by concurrent goroutines rather than one after
// the other. A script that writes enough combined stdout+stderr to fill the
// SSH channel's flow-control window before its own end marker (routine for a
// "cold" CIM/CDXML module like NetSecurity or LocalAccounts, which can be
// chatty on the error/warning stream) would otherwise deadlock: the remote
// side blocks trying to write the full stream, while a sequential reader is
// still waiting on the other one. The pre-#81 one-process-per-call transport
// avoided this by handing Stdout/Stderr to ssh.Session as io.Writers, which
// Session.Start drains with its own concurrent copies; this restores that
// property for the persistent REPL.
//
// Markers are recognised as a line SUFFIX, not a whole line: redirected
// PowerShell streams may emit output that does not end with a newline (e.g.
// a CLIXML warning blob), so the bootstrap's WriteLine(marker) lands glued
// to that output on the same line. Requiring an exact whole-line match
// misses the marker and hangs forever on a persistent session (no EOF ever
// arrives, unlike the old one-process-per-call transport). Anything
// preceding the marker on its line is kept verbatim as script output. The
// marker is always the last thing written on its stream for the call, so a
// suffix match cannot misfire on script output.
func readReplResponse(stdout, stderr *bufio.Reader, nonce string) (out, errOut string, status int, err error) { //nolint:unparam // test helper keeps the nonce parameter; production calls readReplResponseWithProbe directly
	return readReplResponseWithProbe(stdout, stderr, nonce, nil)
}

// readReplResponseWithProbe is readReplResponse with F14 transport timing
// (2026-12-12, campagne acc-cycles 2612120347, CYCLE=5): every line chunk
// observed on either stream stamps the probe's first-byte transition and
// accumulates bytes_before_stall, at the byte-read level -- below the
// ps.run cancel that discards the strings (cf. reviewer reserve cycle 4:
// measuring above the cancel would always read ~= timeout on this path).
// When the cancel abandons the readers before any line completes, the probe
// keeps no first byte and runEnvelope honestly reports
// "unknown (repl-discard)". Framing, nonce rules and return values are
// unchanged; a nil probe disables the stamps.
func readReplResponseWithProbe(stdout, stderr *bufio.Reader, nonce string, probe *timingProbe) (out, errOut string, status int, err error) {
	type stdoutResult struct {
		out    string
		status int
		err    error
	}
	type stderrResult struct {
		out string
		err error
	}

	// Nonce-qualified framing: only markers carrying this session's nonce
	// terminate the response. Bare legacy markers and foreign nonces are
	// ordinary data and pass through silently.
	stdoutPrefix := replEndStdoutPrefix + nonce + ":"
	stderrMarker := replEndStdoutPrefix + nonce + replEndStdoutSuffix

	stdoutDone := make(chan stdoutResult, 1)
	go func() {
		var outBuf strings.Builder
		for {
			line, rerr := stdout.ReadString('\n')
			if len(line) > 0 && probe != nil {
				probe.markBytes(len(line))
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if idx := strings.LastIndex(trimmed, stdoutPrefix); idx >= 0 && strings.HasSuffix(trimmed, replEndStdoutSuffix) {
				code := strings.TrimSuffix(trimmed[idx+len(stdoutPrefix):], replEndStdoutSuffix)
				if st, atoiErr := strconv.Atoi(code); atoiErr == nil {
					outBuf.WriteString(trimmed[:idx])
					stdoutDone <- stdoutResult{outBuf.String(), st, nil}
					return
				}
			}
			outBuf.WriteString(line)
			if rerr != nil {
				stdoutDone <- stdoutResult{outBuf.String(), 0, fmt.Errorf("winclient: REPL session ended before stdout end marker: %w", rerr)}
				return
			}
		}
	}()

	stderrDone := make(chan stderrResult, 1)
	go func() {
		var errBuf strings.Builder
		for {
			line, rerr := stderr.ReadString('\n')
			if len(line) > 0 && probe != nil {
				probe.markBytes(len(line))
			}
			if trimmed := strings.TrimRight(line, "\r\n"); strings.HasSuffix(trimmed, stderrMarker) {
				errBuf.WriteString(strings.TrimSuffix(trimmed, stderrMarker))
				stderrDone <- stderrResult{errBuf.String(), nil}
				return
			}
			errBuf.WriteString(line)
			if rerr != nil {
				stderrDone <- stderrResult{errBuf.String(), fmt.Errorf("winclient: REPL session ended before stderr end marker: %w", rerr)}
				return
			}
		}
	}()

	so := <-stdoutDone
	se := <-stderrDone
	if so.err != nil {
		return so.out, se.out, 0, so.err
	}
	if se.err != nil {
		return so.out, se.out, so.status, se.err
	}
	return so.out, se.out, so.status, nil
}

// readReplReady blocks for the REPL's startup handshake lines and returns
// the per-session marker they announce. The bootstrap first emits its
// PowerShell language mode (##WINCLIENT-LANG:<mode>##) using
// CLM-permitted syntax, then the ready marker (##WINCLIENT-READY:<nonce>##).
// Any other first lines (or a closed pipe) mean the remote side is not our
// bootstrap — surfaced as an error rather than silently treated as script
// output.
//
// A non-FullLanguage mode (ConstrainedLanguage, RestrictedLanguage,
// NoLanguage — WDAC/AppLocker CLM or a JEA restricted endpoint) fails closed
// with a *replLanguageModeError: the provider requires FullLanguage, and the
// one-shot transport requires it too, so there is no fallback.
func readReplReady(stdout *bufio.Reader) (marker string, err error) {
	langLine, err := stdout.ReadString('\n')
	trimmedLang := strings.TrimRight(langLine, "\r\n")
	// Belt-and-braces for #102: a BOM-emitting encoder would prefix the
	// handshake marker with U+FEFF and break the HasPrefix match.
	trimmedLang = strings.TrimPrefix(trimmedLang, "\uFEFF")
	if !strings.HasPrefix(trimmedLang, replLangPrefix) || !strings.HasSuffix(trimmedLang, replLangSuffix) {
		if err == nil {
			err = fmt.Errorf("unexpected handshake line %q", trimmedLang)
		}
		return "", &replHandshakeError{err: err}
	}
	mode := strings.TrimSuffix(strings.TrimPrefix(trimmedLang, replLangPrefix), replLangSuffix)
	if mode != "FullLanguage" {
		return "", &replLanguageModeError{mode: mode}
	}
	line, err := stdout.ReadString('\n')
	trimmed := strings.TrimRight(line, "\r\n")
	trimmed = strings.TrimPrefix(trimmed, "\uFEFF")
	if !strings.HasPrefix(trimmed, replReadyPrefix) || !strings.HasSuffix(trimmed, replReadySuffix) {
		if err == nil {
			err = fmt.Errorf("unexpected handshake line %q", trimmed)
		}
		return "", &replHandshakeError{err: err}
	}
	return strings.TrimSuffix(strings.TrimPrefix(trimmed, replReadyPrefix), replReadySuffix), nil
}

// replLanguageModeError reports that the remote PowerShell runs in a
// non-FullLanguage mode (ConstrainedLanguage, RestrictedLanguage, NoLanguage
// — WDAC/AppLocker CLM or a JEA restricted endpoint). It is distinct from
// replHandshakeError so Client.run can fail closed without pinning the
// one-shot fallback: the one-shot transport requires FullLanguage too.
type replLanguageModeError struct {
	mode string
}

func (e *replLanguageModeError) Error() string {
	return fmt.Sprintf("winclient: PowerShell language mode %s requires FullLanguage (WDAC/AppLocker CLM or JEA restricted endpoint unsupported); refusing to run in %s mode with no fallback: the one-shot transport requires FullLanguage too", e.mode, e.mode)
}

# ADR-0015 — Active Directory execution model and second-hop credentials

- Status: Accepted
- Date: 2026-12-26
- Supersedes: none
- Relates to: issue #531 (foundation); #532 (OU), #533 (group), #534 (user), #535 (group membership); ADR-0010 (SSH transport), ADR-0013 (shared envelope prelude and stdin secrets)

## Context

The provider already manages local users/groups and domain join
(`windows_domain_membership`), but no Active Directory objects. The
planned `windows_ad_*` resources (#532–#535) share three problems
that must be solved once, in the foundation (#531):

1. **The AD module is Windows PowerShell 5.1 only.** The
   `ActiveDirectory` module ships with RSAT (`RSAT-AD-PowerShell`)
   for Windows PowerShell 5.1. The default transport prefers a
   persistent PowerShell 7 session; on the verification domain
   controller (LAB-AD-01, Windows Server 2025) `pwsh.exe` is absent
   entirely, and on hosts that have both, the 5.1 module is the one
   that reliably loads.
2. **The second hop has no credentials.** An SSH session opened
   with a public key carries no network credentials
   (Win32-OpenSSH#1264, #1881): AD cmdlets running on a member
   server under the SSH identity cannot reach a domain controller.
   Every AD cmdlet accepts `-Server` and `-Credential`, so an
   explicit service credential mapped from provider configuration
   solves this without delegation/Kerberos constraints.
3. **Replication lag.** Operations of one resource against
   different DCs can observe stale replicas and produce false
   drifts, so one resource's operations must be pinned to one DC.

## Decision

1. **One-shot Windows PowerShell 5.1 execution.** All AD scripts run
   through `RunPowerShell5WithInput` (the existing one-shot 5.1
   transport built for the DSC engine), bypassing the persistent
   pwsh session. Each call checks
   `Get-Module -ListAvailable -Name ActiveDirectory` first and
   imports the module; a missing module fails with the typed
   `module_missing` kind (below), never an opaque command error.
2. **Optional provider configuration, explicit over environment.**
   An `active_directory` provider block carries `server`,
   `username` and `password`, with `WINDOWS_AD_SERVER`,
   `WINDOWS_AD_USERNAME` and `WINDOWS_AD_PASSWORD` fallbacks.
   Precedence mirrors the SSH attributes (issue #552): an attribute
   set in HCL — including to an empty string — blocks its
   environment fallback, so an aliased provider cannot silently
   gain another block's DC pin or credential. `server` is
   independent; `username` and `password` must be set together and
   are validated in provider `Configure` and again in
   `winclient.New`. Provider configuration is available during
   destroy and is never written to state.
3. **Password on stdin only.** When a username is configured, the
   password is streamed via `RunPowerShellWithInput`, read with
   `[Console]::In.ReadLine()`, converted to a `PSCredential` and
   the plaintext variable removed. It never appears in a script,
   the encoded command, a log line or an error message. (Passwords
   containing a newline are therefore unsupported, matching every
   other stdin secret in the provider.)
4. **One splat for every cmdlet.** The shared prelude
   (`buildActiveDirectoryScript` in
   `internal/winclient/active_directory.go`) exposes `$__AdCommon`,
   a hashtable carrying `Server` and/or `Credential` when
   configured. Every AD cmdlet in every `windows_ad_*` resource is
   invoked as `Cmdlet @__AdCommon ...`, pinning the whole resource
   to one DC. Object lookups use `-Identity` or an escaped
   `-LDAPFilter` — never user input interpolated into `-Filter` —
   and user-supplied scalars reach scripts only through `psQuote`.
5. **Shared error taxonomy.** `Classify-ActiveDirectory` (backed by
   the ADR-0013 `Classify-ByPatterns` matcher) maps cmdlet messages
   to `not_found`, `already_exists`, `permission_denied`,
   `server_unreachable`, `authentication_failed`, `invalid_input`
   and `unknown`, plus `module_missing` — an addition to the #531
   list, chosen because a missing RSAT module is an
   operator-actionable host defect, not invalid input. Row order
   is load-bearing (module marker first; authentication and
   server-unreachable before `not_found`, whose wording they can
   shadow). SSH transport failures stay `unknown`: they say
   nothing about the domain controller. The Go side is
   `ActiveDirectoryError` (a `ResourceError` alias, resource key
   `active_directory`); concrete resources map wire kinds onto
   their own typed kinds.
6. **Conventions for the AD resources (#532–#535).** Terraform
   `id` is the object's `objectGUID` (stable across rename/move);
   `distinguished_name` and `sid` (when present) are computed.
   Clearing an optional attribute uses `-Clear <ldapDisplayName>`
   (or the cmdlet equivalent) and is covered by that resource's
   tests.
7. **The foundation ships no resource.** It provides the provider
   block, the shared winclient prelude/client and a `Ping` probe
   (`Get-ADDomain` under the common splat) exercised by a tagged
   acceptance test. The first concrete resource is #532.

## Consequences

- AD calls pay a cold `powershell.exe` start plus module import
  per operation. Accepted for correctness (5.1 module, no pwsh
  assumption); the persistent-session transport cannot be used
  without an AD module that loads in PowerShell 7.
- Operators must install RSAT-AD-PowerShell on member servers (or
  target a DC, where the module is inbox) and either target a DC
  directly or configure the second-hop credential; failures are
  typed (`module_missing`, `server_unreachable`,
  `authentication_failed`) instead of hangs or generic errors.
- The design composes with ADR-0013: AD scripts reuse the shared
  envelope prelude and classifier matcher, and the stdin-secret
  convention is the one already proven by local-user and domain
  membership passwords.
- Verification uses a dedicated domain controller (LAB-AD-01 /
  `lab.priv`, documented in `.opencode/docs/acc-lab.md` since
  #540); AD acceptance runs skip when no domain is configured.

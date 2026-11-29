# STEWARD — C4-ISO-2 Isolation Candidate Re-Assessment

- **Batch:** C4-ISO-2 — isolation candidate re-assessment (research only)
- **Date:** 2026-11-29
- **Status:** Phase 1 complete; AppContainer feasibility probe pending
- **Binding review:** `docs/self_healing_review.md` §11 (20 criteria)
- **Decision:** Pending the Phase 2 bounded probe and Phase 3 comparative assessment.

This batch corrects the first C4-ISO study's conflation of edition support with a
host-state query blocked by elevation. It adds no executor, dependency, schema,
GUI wiring, or C4-I2 implementation, and does not alter `ROADMAP.md`.

## Problem

The prior study concluded that WSL2 was unavailable on Windows 11 Home and treated
an elevation-refused optional-feature query as if it established a disabled state.
WSL2 is supported on Home when Virtual Machine Platform and WSL are enabled;
Virtual Machine Platform is a subset of Hyper-V, not the full Hyper-V role.
Windows Sandbox and the full Hyper-V role remain Pro/Enterprise-gated.
AppContainer is edition-independent, requires no installation, is process-sized,
and has no network capability unless explicitly granted. Docker Desktop's WSL2
backend and Sandboxie-Plus run on Home.

## Design

Phase 1 resolves elevation, administrator availability, authoritative optional-
feature state, edition, memory, firewall defaults, and App Control enforcement
before assessing candidate feasibility. Phase 2 performs only the permitted
AppContainer boundary self-test with OS-supplied binaries. Phase 3 maps every
candidate to all 20 criteria and issues exactly one decision.

## Fix

### Phase 1 — elevation and host capability resolution

#### Elevation

The current session is **not elevated**. Actual check and output:

```text
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($id)
'IsAdmin=' + $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
whoami /groups | Select-String 'S-1-16-'
'IsAdmin=False'
ElevationType=Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
```

The token is medium integrity (`S-1-16-8192`). Separately, the account's
membership in the local Administrators group could not be determined from the
non-elevated check above: `WindowsPrincipal.IsInRole(Administrator)` returns
false for a filtered token even when the account is an administrator. Therefore
**operator elevation availability is UNDETERMINED**; this report does not assume
that elevation is impossible or available.

#### Optional-feature states

Actual command:

```text
foreach($f in @('VirtualMachinePlatform','Microsoft-Windows-Subsystem-Linux','Containers-DisposableClientVM')) {
  try { $s=(Get-WindowsOptionalFeature -Online -FeatureName $f -ErrorAction Stop).State
        Write-Output ($f + '=' + $s) }
  catch { Write-Output ($f + '=UNDETERMINED(query refused): ' + $_.Exception.Message) }
}
```

Verbatim results:

```text
VirtualMachinePlatform=UNDETERMINED(query refused): The requested operation requires elevation.
Microsoft-Windows-Subsystem-Linux=UNDETERMINED(query refused): The requested operation requires elevation.
Containers-DisposableClientVM=UNDETERMINED(query refused): The requested operation requires elevation.
```

None of these states is collapsed into `DISABLED`.

#### Host facts

```text
Caption                : Microsoft Windows 11 Home Single Language
Version                : 10.0.26300
BuildNumber            : 26300
OSArchitecture         : 64-bit
TotalVisibleMemorySize : 8146232 KB
FreePhysicalMemory     : 953188 KB
WindowsEditionId       : CoreSingleLanguage
```

Available physical memory at the observation was **953188 KB** (about 931 MiB).
This is a point-in-time observation, not a capacity guarantee.

Firewall profiles:

```text
Name    Enabled DefaultInboundAction DefaultOutboundAction
----    ------- --------------------- --------------------
Domain     True        NotConfigured         NotConfigured
Private    True        NotConfigured         NotConfigured
Public     True        NotConfigured         NotConfigured
```

The profile defaults are **NotConfigured** (effective policy is not established
by these profile values); the earlier study's `BlockInbound,AllowOutbound` netsh
output is not treated here as an AppContainer network result.

App Control for Business:

```text
CodeIntegrityPolicyEnforcementStatus         : 2
UsermodeCodeIntegrityPolicyEnforcementStatus : 0
VirtualizationBasedSecurityStatus             : 2
```

Enforcement status `2` means **Enforced**; user-mode enforcement is off.

#### Candidate status after Phase 1

| Candidate | Status | Distinct blocking cause / live evidence |
|---|---|---|
| AppContainer + Job Object | **LIVE for probe** | Edition-independent, no install, process-sized; App Control compatibility still to be probed. |
| Hardened WSL2 | **LIVE to query, not yet configured** | Home-supported when VMP + WSL are enabled; feature state UNDETERMINED(query refused), not DISABLED. |
| Docker WSL2 | **LIVE** | Docker Desktop WSL2 backend runs on Home; a `docker-desktop` WSL registration exists. |
| Sandboxie-Plus | **LIVE in principle** | Third-party product runs on Home; installation, pinned identity, and behavior remain unprobed. |
| Windows Sandbox | **BLOCKED** | Edition: Windows Home is not supported for Windows Sandbox. |
| Full Hyper-V role | **BLOCKED** | Edition: the full Hyper-V role is Pro/Enterprise-gated on Windows client. |
| Remote disposable host | **LIVE in principle** | Not edition-bound locally; provider, identity, network, and lifecycle are unprobed. |
| No-execution | **LIVE fallback only** | No isolation boundary; fails the binding isolation requirement. |

RAM and elevation costs are assessed comparatively in Phase 3.

### Phase 2 — AppContainer feasibility probe

The probe used an external temporary Python/`ctypes` helper and only the
OS-supplied `where.exe`, `ping.exe`, and `cmd.exe`. No repository code, model
output, patch target, or generated content was executed. The helper was outside
the repository and was removed after the run.

The host allowed the native create call to report success, but the same profile
name could not be SID-derived or deleted by the native API, with no OS error
reported. Exact generated-name checks of the canonical AppContainer mapping and
package-profile locations found no residue. Because a complete profile
lifecycle could not be established, the boundary self-test stopped before any
AppContainer child launch.

| Probe | Result | Pasted evidence |
|---|---|---|
| 1. Profile create and SID derive | **FAIL** | `P1_RESULT=PASS created=True error=0`; `P1_SID=FAIL derive error=0`; `PROBE_DELETE=FAIL error=0`. The create half succeeded, but the required SID derivation did not. |
| 2. Restricted child launch, zero capabilities | **UNDETERMINED** | `PROBE_STOPPED=21` before `CreateProcessW`; no AppContainer child was launched. |
| 3. No network, behavioral proof | **UNDETERMINED** | No `ping.exe` AppContainer child was launched because P1/P2 did not complete. |
| 4. Refusal of write outside grants | **UNDETERMINED** | No `cmd.exe` AppContainer child was launched; `TEMP_DELETE=PASS absent`. |
| 5. Job memory/process count/kill-on-close | **UNDETERMINED** | The Job Object was prepared in the helper but no AppContainer child was assigned; no behavioral result is claimed. |
| 6. Deny child spawning beyond bound | **UNDETERMINED** | No AppContainer child was launched, so the active-process bound was not behaviorally exercised. |

Verbatim terminal evidence from the final bounded attempt:

```text
PROFILE_NAME=STEWARD.C4ISO2.c186826922c84f008fc97710b6ca42a8
P1_RESULT=PASS created=True error=0
P1_SID=FAIL derive error=0
PROBE_STOPPED=21
PROFILE_DELETE=FAIL error=0 name=STEWARD.C4ISO2.c186826922c84f008fc97710b6ca42a8
TEMP_DELETE=PASS absent
```

Exact post-run checks:

```text
--- profile residue check ---
HELPER_EXISTS=False
```

No generated name was found under the canonical AppContainer mapping key or
package-profile directory. The native delete call nevertheless returned
failure; therefore this report does **not** claim deletion was proven. The
probe stopped rather than trying to launch without a derivable SID or working
around the failed native lifecycle. These results establish neither safety nor
infeasibility of a corrected AppContainer implementation.

## Impact

C4 remains **BACKLOG**, and `ROADMAP.md` is unchanged. The prior study's
conclusion that WSL2 is unsupported on Home is withdrawn. The current evidence
identifies AppContainer as the lead candidate for a bounded feasibility probe,
not as a proven-safe boundary.

## Tests

Preflight authority gates, run before research changes:

```text
python -m unittest discover -v
Ran 703 tests in 85.252s
OK (skipped=1)

python test_validator.py
============================================================
  Results: 5 passed, 0 failed
============================================================
```

## Gates

- `HEAD` before work: `7c1f98ad621ccf1b9e71faff27c831656fa8d565` — matches the required SHA.
- `origin/main` before work: `7c1f98ad621ccf1b9e71faff27c831656fa8d565` — matches the required SHA.
- Worktree before work: clean.
- `python -m unittest discover -v`: **PASS** — 703 tests, OK (skipped=1).
- `python test_validator.py`: **PASS** — 5 passed, 0 failed.
- Elevation: current token **not elevated**; operator elevation availability **UNDETERMINED**.
- Feature states: all three **UNDETERMINED(query refused)**.
- Phase 2 boundary self-test: **STOPPED** — P1 FAIL (create succeeded but SID derivation failed); P2–P6 UNDETERMINED because no AppContainer child was launched. Exact mapping/profile residue checks were empty; native delete failure is not claimed as successful cleanup.


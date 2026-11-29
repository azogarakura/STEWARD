# STEWARD — C4-ISO-3 AppContainer Probe Correction and Reclassification

- **Batch:** C4-ISO-3 — corrected AppContainer probe and reclassification (research only)
- **Date:** 2026-11-29
- **Status:** Complete research; C4-I2 remains deferred
- **Binding review:** `docs/self_healing_review.md` §11 (20 criteria)
- **Decision:** **DEFER.** Criterion 1 (OS-enforced isolation proof) is UNDETERMINED; AppContainer profile handling is corrected to PASS, but no restricted child behavior was established.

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

### Phase 2 — AppContainer feasibility probe (C4-ISO-3 correction)

The corrected probe used an external temporary Python/`ctypes` helper and only
the OS-supplied `where.exe`, `ping.exe`, and `cmd.exe`. No repository code,
model output, patch target, or generated content was executed. The helper was
outside the repository and was removed after the run.

The C4-ISO-2 diagnosis was a harness defect. Microsoft documents all three
`userenv.dll` profile APIs as returning `HRESULT`; the earlier helper treated
`GetLastError()` as their result and used undeclared 64-bit out-pointers. The
corrected helper declares `argtypes` and `restype` for every native call,
uses `ctypes.HRESULT` for the profile APIs, allocates `c_void_p()` SID
out-parameters, renders with `ConvertSidToStringSidW`, and frees the SID
returned by each profile API with `FreeSid` (the allocator documented for both
`CreateAppContainerProfile` and `DeriveAppContainerSidFromAppContainerName`).
The `LocalFree` allocator is used only for the string returned by
`ConvertSidToStringSidW`.

The profile lifecycle succeeded. `CreateAppContainerProfile`, SID derivation,
and deletion each returned `HRESULT 0x00000000`; the rendered SID had the
expected `S-1-15-2-*` AppContainer authority. This confirms the hypothesis
that the prior reported failures were artifacts of checking Win32 last-error
state instead of the APIs' HRESULT return values.

| Probe | Result | Pasted evidence |
|---|---|---|
| 1. Profile create and SID derive | **PASS** | `P1_CREATE=PASS hr=0x00000000`; `P1_DERIVE=PASS hr=0x00000000`; rendered SID `S-1-15-2-2601141225-4190503039-3833713544-4151506581-384051926-26440399-467271451`. |
| 2. Restricted child launch, zero capabilities | **UNDETERMINED** | `ATTR_OK`, then `CreateProcessW` returned Win32 error 87 (`ERROR_INVALID_PARAMETER`); no restricted child ran. The attribute list used `STARTUPINFOEXW`, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`0x00020009`), a `SECURITY_CAPABILITIES` structure carrying the AppContainer SID, zero capabilities, and `EXTENDED_STARTUPINFO_PRESENT`. |
| 3. No network, behavioral proof | **UNDETERMINED** | The `ping.exe` launch reached `CreateProcessW` but failed with Win32 error 87; no AppContainer `ping.exe` child ran, so denial is not claimed. |
| 4. Refusal of write outside grants | **UNDETERMINED** | The `cmd.exe` write attempt reached `CreateProcessW` but failed with Win32 error 87; no restricted child ran, so refusal is not claimed. |
| 5. Job memory/process count/kill-on-close | **UNDETERMINED** | The corrected helper prepared a Job Object with an active-process limit and memory limit, but `CreateProcessW` failed before a child could be assigned and exercised. |
| 6. Deny child spawning beyond bound | **UNDETERMINED** | The corrected helper prepared an active-process bound, but `CreateProcessW` failed before a descendant could be attempted; no bound behavior is claimed. |

Verbatim terminal evidence from the corrected bounded attempt:

```text
P1_CREATE=PASS hr=0x00000000 name=STEWARD.C4ISO3.ed519aecc34f4ed9acba925a9d360bc8
P1_DERIVE=PASS hr=0x00000000 sid=S-1-15-2-2601141225-4190503039-3833713544-4151506581-384051926-26440399-467271451
ATTR_OK
P2_RESTRICTED_CHILD=FAIL error=OSError(22, 'The parameter is incorrect.', None, 87)
PROFILE_DELETE=PASS hr=0x00000000 name=STEWARD.C4ISO3.ed519aecc34f4ed9acba925a9d360bc8
```

The delete call returned `S_OK` (`0x00000000`), so profile cleanup succeeded;
the helper was then removed. The profile result is therefore corrected from
FAIL to PASS, while criterion 1 remains UNDETERMINED because the required
behavioral child boundary was not established. Win32 error 87 identifies a
harness/API-contract problem in this run, not an observed host or policy
refusal; no App Control policy block was observed.

### Phase 2 — C4-ISO-4 restricted-child launch correction

The C4-ISO-4 external helper corrected the launch contract and demonstrated that a
zero-capability AppContainer child can be created. It used only `cmd.exe` and the
child's `whoami` invocation; no repository code, model output, patch target, or
generated content was executed. The helper lived outside the repository and was
removed after each run.

Two harness defects had to be corrected before the launch could be tested. First,
`CreateAppContainerProfile` has six parameters, including the capability-array
pointer and capability count; the earlier four-argument declaration caused
`E_INVALIDARG` (`0x80070057`). Second, `STARTUPINFOEXW.StartupInfo.cb` must be the
size of the complete extended structure, not the base `STARTUPINFOW` size. The
attribute-list buffer, `SECURITY_CAPABILITIES` structure, and SID allocation were
also retained in one scope through `CreateProcessW`.

The corrected structure values were:

```text
SIZEOF_STARTUPINFOW 104
SIZEOF_SECURITY_CAPABILITIES 24
SIZEOF_STARTUPINFOEXW 112
STARTUPINFOEX_CB 112
```

The two-call attribute-list size query returned size 48 and raw error 122
(`ERROR_INSUFFICIENT_BUFFER`), as required. Attribute-list initialization and
`UpdateProcThreadAttribute` both returned true. The zero-capability
`SECURITY_CAPABILITIES` used a non-NULL AppContainer SID, NULL capability list,
and capability count zero. The child was launched with a full application name,
mutable command line, `EXTENDED_STARTUPINFO_PRESENT`, and current directory
`C:\Windows\System32`.

The successful launch evidence was:

```text
P1_CREATE hr=0x00000000
P1_DERIVE hr=0x00000000 sid=S-1-15-2-2669650993-3203857754-58038632-2435696125-3506210543-376399526-3195712011
CREATEPROCESS True raw_win32_error 0 pid 21336
CHILD_PID 21336
CHILD_EXIT_CODE 0
CHILD_STDOUT: USER INFORMATION / SID S-1-5-21-3640953120-1726909942-1407588585-1001
CHILD_STDERR: <empty>
PROFILE_DELETE hr=0x00000000
```

An earlier launch that inherited the STEWARD working directory also succeeded at
`CreateProcessW` but the child exited 1 with `The current directory is invalid.`
That observation is consistent with an AppContainer denial of the host working
directory, but it is not counted as the formal write-refusal probe.

The child's own `whoami /user` output reports the user SID because an
AppContainer token retains the user identity while restricting it. The child's
own `whoami /groups` output independently reported `Mandatory Label\\Low
Mandatory Level` (`S-1-16-4096`) and showed parent groups such as
`BUILTIN\\Administrators` as `Group used for deny only`. The rendered
`S-1-15-2-*` identity was the SID supplied to `SECURITY_CAPABILITIES` in the
launch attribute. Together, these observations establish that a restricted
low-integrity child launched under the requested AppContainer identity; they do
not establish filesystem or network denial.

Profile cleanup returned `0x00000000`. The exact `STEWARD.C4ISO4.*` profile-name
mapping check found no residue after cleanup. No App Control or policy block was
observed. The former error 87 was a helper parameter/lifetime defect, not a host
or policy failure.

### Phase 3 — C4-ISO-4 behavioral isolation proof and reclassification

The corrected external helper ran the four bounded behavioral probes using only
`ping.exe` and `cmd.exe`. The temporary helper was outside the repository and
was removed after the run. Results are classified from observed behavior; a
harness defect or missing demonstration is UNDETERMINED, never FAIL.

| Probe | Result | Pasted evidence |
|---|---|---|
| 1. Restricted child launch | **PASS** | `CREATEPROCESS True raw_win32_error 0 pid 21336`; `CHILD_EXIT_CODE 0`; child reported low integrity (`S-1-16-4096`) with parent groups deny-only. |
| 2. Zero capabilities | **PASS** | `SECURITY_CAPABILITIES=24`; AppContainer SID supplied, capability pointer NULL, capability count 0. |
| 3. Network denial | **UNDETERMINED** | `ping.exe -n 1 127.0.0.1` launched, but output was `Unable to contact IP driver 1` and exit code was 1. This does not prove AppContainer loopback denial or any other egress class. |
| 4. Ungranted write refusal | **PASS** | `cmd.exe` exited 1 with `Access is denied.`; target `C:\Users\WELCOME\AppData\Local\Temp\steward-c4-iso4-ungranted-20cf6dd6a3c745d58fd9bd67c80270f7.txt` did not exist afterward. |
| 5. Job Object bounds | **PARTIAL / UNDETERMINED** | Query returned `ProcessMemoryLimit=100663296` (96 MiB), `ActiveProcessLimit=1`, flags `0x00002108`. The active-process bound was behaviorally enforced. No allowed fixed binary was used to exceed 96 MiB, so memory enforcement was not demonstrated; kill-on-close was not independently exercised against a live child. |
| 6. Descendant bound | **PASS** | A Job child attempting to spawn `ping.exe` failed with `Not enough quota is available to process this command.` while active-process limit was 1. |

The network result is a host/driver outcome, not evidence that AppContainer
permitted or denied egress. The Job query proves the configured limits, but only
the active-process limit was behaviorally enforced in this bounded run.

Profile cleanup returned HRESULT `0x00000000`. The exact `STEWARD.C4ISO4.*`
profile-name mapping check found no residue after cleanup. No App Control or
policy block was observed.

AppContainer is therefore **FEASIBLE** on this host as a research candidate: a
zero-capability restricted child launched, an ungranted write was denied, and
the active-process descendant bound was enforced. Feasible is not certified
safe. Criterion 1 remains **UNDETERMINED** because the required DNS, direct-IP,
proxy, and loopback egress denial was not demonstrated; memory and
kill-on-close behavior also remain only partially demonstrated.

**Reissued decision: DEFER C4-I2.** The unmet criterion is criterion 1
(OS-enforced isolation proof), specifically authoritative egress-denial proof.
C4-I2 must not begin merely because this candidate is feasible.

### Phase 4 — comparative re-assessment

Status meanings: **PASS** means the mechanism and host evidence support this
criterion subject to C4-I2 proof; **FAIL** means the candidate cannot meet it
as configured or because of an observed host/edition/policy constraint;
**UNDETERMINED** means the capability was not queried or behavior was not
demonstrated. Undetermined is not failure.

#### Criterion matrix — candidates 1–10

| Candidate | 1 Isolation | 2 Tree | 3 Resources | 4 Fixed cmd | 5 No shell | 6 Abs exe/env | 7 Grant | 8 C3 | 9 No apply | 10 Iteration |
|---|---|---|---|---|---|---|---|---|---|---|
| AppContainer + Job Object | **UNDETERMINED** — restricted zero-capability child launched and ungranted write was denied, but DNS/direct-IP/proxy/loopback egress denial was not demonstrated | **PASS** — active-process limit 1 denied descendant spawn; complete tree cleanup still requires C4-I2 proof | **PARTIAL / UNDETERMINED** — 96 MiB memory limit and kill-on-close were set/queried; memory enforcement and kill-on-close behavior were not independently demonstrated | **PASS** — C4 can pin argv independently | **PASS** — C4 direct argv design | **UNDETERMINED** — token/env not inspected | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Hardened WSL2 | **UNDETERMINED** — VMP/WSL query refused; mounts/network unconfigured | **UNDETERMINED** — distro termination/late descendants unproved | **UNDETERMINED** — guest and Job/resource ownership unproved | **UNDETERMINED** — Linux executable identity not approved | **PASS** — direct argv within approved profile | **UNDETERMINED** — Linux image/interpreter/env unpinned | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Docker WSL2 | **UNDETERMINED** — Docker/WSL feature and runtime posture unqueried | **UNDETERMINED** — container/late-descendant cleanup unproved | **UNDETERMINED** — container resource policies unproved | **UNDETERMINED** — container executable identity unpinned | **PASS** — direct argv within approved profile | **UNDETERMINED** — image/interpreter/env unpinned | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Sandboxie-Plus | **UNDETERMINED** — not installed/probed; Home support does not prove configuration | **UNDETERMINED** — product tree ownership unknown | **UNDETERMINED** — product resource controls unknown | **UNDETERMINED** — product launch identity unpinned | **PASS** — C4 direct argv design | **UNDETERMINED** — product environment control unknown | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Windows Sandbox | **FAIL** — Home edition blocks Windows Sandbox | **PASS** — disposable guest can terminate/reap | **UNDETERMINED** — guest caps unprobed | **PASS** — C4 fixed profile | **PASS** — C4 direct argv design | **UNDETERMINED** — guest image/exe/env unpinned | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Full Hyper-V | **FAIL** — Home edition blocks full Hyper-V role | **PASS** — VM stop can terminate tree | **UNDETERMINED** — guest caps unprobed | **PASS** — C4 fixed profile | **PASS** — C4 direct argv design | **UNDETERMINED** — guest image/exe/env unpinned | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| Remote disposable host | **UNDETERMINED** — provider/image/network not selected or probed | **UNDETERMINED** — provider tree ownership unknown | **UNDETERMINED** — provider quotas/caps unknown | **UNDETERMINED** — remote executable identity unpinned | **PASS** — direct argv within approved profile | **UNDETERMINED** — remote image/exe/env unpinned | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |
| No-execution | **FAIL** — no OS-enforced isolation boundary | **FAIL** — no external tree owner | **FAIL** — no external OS resource caps | **PASS** — C4 fixed profile | **PASS** — C4 direct argv design | **PASS** — controller can pin/scrub environment | **PASS** — C4-I1 grant contract | **PASS** — C4-I1 proposal-only path | **PASS** — C4-I1 spy proof exists | **PASS** — C4-I1 bound proof exists |

#### Criterion matrix — candidates 11–20

| Candidate | 11 Bounds | 12 Terminate | 13 WAL | 14 Recovery | 15 Observe | 16 Secrets | 17 Journal | 18 Stale | 19 Hostile repo | 20 Regression |
|---|---|---|---|---|---|---|---|---|---|---|
| AppContainer + Job Object | **PASS** — C4-I1 owns bounds | **UNDETERMINED** — kill-on-close was set/queried but live-tree termination was not independently exercised | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — kill-on-close behavior and complete-tree reconciliation remain unproved | **PASS** — C4-I1 bounded output | **UNDETERMINED** — AppContainer credential denial unproved | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — same-kernel escape/ACL path unproved | **UNDETERMINED** — future C4-I2 tests absent |
| Hardened WSL2 | **PASS** — C4-I1 owns bounds | **UNDETERMINED** — distro cleanup semantics unproved | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — crash reconciliation unproved | **PASS** — C4-I1 bounded output | **UNDETERMINED** — guest credential isolation unproved | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — WSL mount/interop/reparse behavior unproved | **UNDETERMINED** — future C4-I2 tests absent |
| Docker WSL2 | **PASS** — C4-I1 owns bounds | **UNDETERMINED** — container cleanup unproved | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — reconciliation unproved | **PASS** — C4-I1 bounded output | **UNDETERMINED** — container credential isolation unproved | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — image/mount/runtime behavior unproved | **UNDETERMINED** — future C4-I2 tests absent |
| Sandboxie-Plus | **PASS** — C4-I1 owns bounds | **UNDETERMINED** — product termination unknown | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — product reconciliation unknown | **PASS** — C4-I1 bounded output | **UNDETERMINED** — product may leak secrets/crash data | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — product escape surface unknown | **UNDETERMINED** — future C4-I2 tests absent |
| Windows Sandbox | **PASS** — C4-I1 owns bounds | **PASS** — guest disposal mechanism exists | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — guest reconciliation unproved | **PASS** — C4-I1 bounded output | **UNDETERMINED** — guest credential isolation unproved | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — guest attack surface unproved | **UNDETERMINED** — future C4-I2 tests absent |
| Full Hyper-V | **PASS** — C4-I1 owns bounds | **PASS** — VM stop mechanism exists | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — VM reconciliation unproved | **PASS** — C4-I1 bounded output | **UNDETERMINED** — guest credential isolation unproved | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — guest attack surface unproved | **UNDETERMINED** — future C4-I2 tests absent |
| Remote disposable host | **PASS** — C4-I1 owns bounds | **UNDETERMINED** — provider lifecycle unknown | **PASS** — C4-I1 WAL pattern | **UNDETERMINED** — provider reconciliation unknown | **PASS** — C4-I1 bounded output | **UNDETERMINED** — provider credential/host isolation unknown | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **UNDETERMINED** — remote escape/transport surface unknown | **UNDETERMINED** — future C4-I2 tests absent |
| No-execution | **PASS** — C4-I1 owns bounds | **FAIL** — cooperative termination only | **PASS** — C4-I1 WAL pattern | **FAIL** — surviving tree cannot be proven stopped | **PASS** — C4-I1 bounded output | **FAIL** — no boundary denies hostile access to secrets | **PASS** — C4-I1 bounded journal | **PASS** — C4-I1 grant/epoch checks | **FAIL** — no boundary to escape from | **PASS** — C4-I1 proof; unsafe execution remains refused |

#### RAM and elevation cost

Observed available physical memory was **953188 KB (~931 MiB)** on an 8 GB host.
The values below are planning costs, not measured consumption.

| Candidate | RAM cost against observed 931 MiB free | Elevation cost |
|---|---|---|
| AppContainer + Job Object | Process-sized; target 96 MiB Job cap in probe design. Fits, with about 835 MiB nominal headroom before host variance. | **None known** for ordinary profile/Job use; current probe failed before launch, so actual policy compatibility remains unproved. |
| Hardened WSL2 | Linux VM/distro plus WSL overhead; likely hundreds of MiB and potentially exceeds 931 MiB free. Exact cost UNDETERMINED. | Enabling VMP/WSL normally needs elevation; operator elevation availability is UNDETERMINED and feature states were query-refused. |
| Docker WSL2 | Docker Desktop + WSL2 VM; likely hundreds of MiB and potentially exceeds 931 MiB free. Exact cost UNDETERMINED. | App install/WSL enablement normally needs elevation; existing Docker-managed WSL registration is observed, but current usable runtime is unproved. |
| Sandboxie-Plus | Per-process sandbox plus driver/service overhead; expected process-scale, exact cost UNDETERMINED. | Product install/driver setup normally needs elevation; product is not installed/probed. |
| Windows Sandbox | Disposable guest VM; likely exceeds 931 MiB free. Exact cost UNDETERMINED. | Feature enablement needs elevation; also blocked by Home edition. |
| Full Hyper-V | Full guest VM/management stack; likely exceeds 931 MiB free. Exact cost UNDETERMINED. | Role enablement needs elevation; also blocked by Home edition. |
| Remote disposable host | Local cost near controller-only; remote RAM depends on selected provider/image. Local 931 MiB is not consumed by the guest. | No local elevation expected; remote provider identity/network/credentials unselected. |
| No-execution | No child RAM; controller-only. | None. |

#### Decision

**DEFER C4-I2.** The specific unmet criterion is **criterion 1, isolation
proof**: no local candidate demonstrated an OS-enforced child boundary that
denied authoritative-workspace/AppData/user-profile/unrelated-root writes and
DNS/direct-IP/proxy/loopback egress. The C4-ISO-4 corrected AppContainer
profile/SID lifecycle, zero-capability restricted-child launch, ungranted-write
refusal, and active-process descendant bound now PASS. Egress denial remains
UNDETERMINED because `ping.exe` returned `Unable to contact IP driver 1`, not
an authoritative AppContainer denial. Hardened WSL2 and
Docker WSL2 have Home support but their authoritative feature/runtime/
configuration state is undetermined; Windows Sandbox and full Hyper-V are
edition-blocked; Sandboxie-Plus and a remote host are unselected/unprobed.
No-execution fails the binding isolation requirement.

This is **DEFER**, not REMOVE: the candidate authority is proportionate and
Home-compatible candidates remain, but no boundary is feasible-and-proven on
this evidence. A candidate that passes probes is FEASIBLE, not certified safe.

The decision would change to PROCEED only after a future focused probe:

1. completes the corrected AppContainer helper's restricted-child launch and
   demonstrates zero-capability launch, behavioral network denial,
   ungranted-path write refusal, Job memory/process/kill-on-close enforcement,
   and descendant bound denial; **or**
2. authoritatively confirms WSL2/VMP or Docker WSL2 availability and proves a
   project-owned distro/container with no host mounts/interop, default-deny
   networking, isolated filesystem, pinned image/executable/environment,
   complete descendant/resource control, and protected artifact provenance; or
3. selects and audits a pinned Sandboxie-Plus or remote disposable-host
   identity and proves the same criteria.

C4-I2 would still have to prove every applicable criterion 1–20, including
hash-bound source/artifact transfer, protected return provenance, crash
reconciliation, hostile-repository tests, and full regression proof. This
batch implements none of those obligations.

## Impact

C4 remains **BACKLOG**, and `ROADMAP.md` is unchanged. The prior study's
conclusion that WSL2 is unsupported on Home is withdrawn. This re-assessment
changes the candidate set and identifies AppContainer, hardened WSL2, Docker
WSL2, Sandboxie-Plus, and remote disposable hosts as Home-compatible
possibilities, but it implements no boundary and certifies none as safe. The
decision is DEFER because criterion 1 remains unmet.

## Tests

Authority gates were run before research changes, after Phase 1, after Phase 2,
and are run again for Phase 3. Every unittest run reported:

```text
python -m unittest discover -v
Ran 703 tests
OK (skipped=1)
```

Every validator run reported:

```text
python test_validator.py
============================================================
  Results: 5 passed, 0 failed
============================================================
```

The corrected Phase 2 external helper was not repository code. The profile
was deleted successfully (HRESULT 0x00000000), and the helper was removed
(`HELPER_EXISTS=False`). No repository code, model output, patch target, or
generated content was executed by the probe.

## Gates

- `HEAD` before work: `7c1f98ad621ccf1b9e71faff27c831656fa8d565` — matches the required SHA.
- `origin/main` before work: `7c1f98ad621ccf1b9e71faff27c831656fa8d565` — matches the required SHA.
- Worktree before work: clean.
- `python -m unittest discover -v`: **PASS** — 703 tests, OK (skipped=1).
- `python test_validator.py`: **PASS** — 5 passed, 0 failed.
- Elevation: current token **not elevated**; operator elevation availability **UNDETERMINED**.
- Feature states: all three **UNDETERMINED(query refused)**.
- Phase 2 corrected boundary self-test: **PARTIAL** — P1 PASS (profile create/SID derive/delete each HRESULT 0x00000000); P2–P6 UNDETERMINED because `CreateProcessW` returned Win32 error 87 before a restricted child launched. The profile was deleted successfully and the external helper was removed.
- Phase 3 candidate matrix: **COMPLETE** — eight candidates mapped against all 20 criteria with PASS / FAIL / UNDETERMINED causes; RAM and elevation costs recorded against 953188 KB observed free memory.
- Decision: **DEFER** — criterion 1 (isolation proof) remains UNDETERMINED for AppContainer because the restricted-child behavior is missing; C4-I2 must not begin until a focused probe supplies that evidence.
- Final unittest gate: **PASS** — 703 tests, OK (skipped=1).
- Final validator gate: **PASS** — 5 passed, 0 failed.
- ROADMAP: unchanged; C4 remains unchecked/BACKLOG.


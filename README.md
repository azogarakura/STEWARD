<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner.svg">
    <img alt="STEWARD — Desktop AI file organizer" src=".github/assets/banner-light.svg" width="100%">
  </picture>
</p>

<h1 align="center">STEWARD</h1>
<p align="center"><strong>A local-first desktop assistant that turns file-management requests into previewed, explicitly approved, reversible operations.</strong></p>

<p align="center">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white">
  <img alt="704 tests" src="https://img.shields.io/badge/tests-704-passing-22c55e">
  <img alt="Windows" src="https://img.shields.io/badge/platform-Windows-0078D4?logo=windows&logoColor=white">
</p>

<p align="center">
  <a href="#what-is-steward">Overview</a> ·
  <a href="#features">Features</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#safety">Safety</a> ·
  <a href="#install">Install</a> ·
  <a href="#tests">Tests</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="#roadmap">Roadmap</a>
</p>
## What is STEWARD

STEWARD is a Windows desktop application for organizing files through natural-language requests. It routes each request to an appropriate specialist, previews the proposed changes, and requires explicit approval before anything is written. File operations stay inside a bounded sandbox, are journaled, and support undo or redo where the operation is reversible.
## Interface

STEWARD is a single desktop window, and the table below describes its surfaces.

| Surface | What it shows | Controls |
|---|---|---|
| Chat | Chat and routing, specialist responses, and approval previews | Patch Review, Code Index, and Analyze Image in the header |
| Organizer | A per-file preview table and undo/redo history | Checkboxes, execute, and an undo/redo timeline |
| Patch Review | Exact diffs for an explicitly selected workspace and Python file or files | Exact-diff review and approval-gated apply |
| API Hub | Provider list, assignment, discovery, and credential rotation | Add, validate, discover, enable, assign, and rotate provider credentials |
## Features

| Capability | What it does | Boundary |
|---|---|---|
| Chat and routing | Classifies requests and selects file, document, coding, planning, image, or conversation support | General chat retains at most 6 turns, 12,000 total characters, and 4,000 per message; unsupported requests receive a truthful refusal |
| File operations | Lists, reads, copies, moves, renames, and deletes inside `Incoming/` and `Sorted/` | Every plan is previewed and explicitly approved |
| Reports, cleanup, and moves | Finds duplicates, large files, and advisory candidates; cleans temporary files and empty folders; moves a bounded matched set | Cleanup uses the recycle bin and is not undoable; moves remain individually undoable |
| Organizer | Previews files, executes approved plans, and shows undo/redo history | Scheduled scans never overlap |
| Watchdog | Watches for new files and categorizes them | Optional recursion is bounded to 4 workers and 32 outstanding files |
| Document search | Ingests documents into a local semantic index and returns source snippets | Uses 500-character overlapping chunks; first run downloads an embedding model |
| Code context | Indexes an explicitly selected project and adds bounded snippets to coding prompts | Indexing is read-only and never runs source |
| Coding and planning | Produces text-only code help and approval-gated plans | Neither changes files or executes code |
| Patch Review | Previews exact diffs and applies approved edits to selected Python files | Targets are never imported, executed, linted, or tested |
| Image analysis | Sends a user-approved PNG or JPEG to a named provider for analysis | Metadata is stripped; results are display-only |
| API Hub | Adds, validates, discovers, enables, assigns, and rotates provider credentials | Keys are encrypted at rest; rotation is transactional |
| Provider routing | Selects providers by measured latency and handles cooldown or failover | Tool requests require tool-capable providers |
## How it works

```mermaid
flowchart LR
    A[request] --> B[Cortex intent]
    B --> C[Router provider select]
    C --> D[specialist]
    D --> E[preview]
    E --> F{explicit approval}
    F -->|approved| G[write-ahead journal]
    G --> H[atomic mutation]
    H --> I[undo]
    F -->|not approved| J[no mutation]
```
## Safety

- Reads and writes are confined to the `Incoming/` and `Sorted/` sandbox.
- Every file plan is previewed and bound to explicit approval before mutation.
- Whole-plan preflight rejects collisions, drift, and unsafe paths before the first write.
- Durable journals record intent before mutation and completion afterward.
- Undo and redo are hash-guarded and fail closed when state is uncertain.

<details>
<summary>Full safety model</summary>

- All file operations are confined to `<root>/Incoming` and `<root>/Sorted`. Paths are resolved with realpath, commonpath, and normcase; absolute paths and traversal cannot escape. Reads are sandboxed too, so credentials outside the sandbox cannot be exfiltrated.
- The dispatchable tool set is derived from the declared schema and contains exactly thirteen tools. The two cleanup tools accept only a sandboxed `directory`; application-owned binding supplies every candidate path. Any candidate-set or policy drift refuses the whole plan before removal. `send2trash` is the only removal primitive, and bulk cleanup is truthfully non-undoable. Deletion suggestions remain bounded advisory reports and never delete.
- The whole plan is preflighted before the first mutation; unsafe plans abort atomically. Preflight rejects occupied destinations, duplicate targets, and file/directory target collisions in either order; the mutation primitive rechecks collisions immediately before publication.
- Move, rename, and undo/redo publication never overwrite an occupied destination. Regular files use a same-directory temporary copy and atomic no-overwrite reservation; Windows uses hard-link reservation when available and an `O_EXCL` fallback.
- The journal is write-ahead durable: intent is atomically persisted before mutation and completion afterward. A persistent `<operation-log>.lock` serializes access across processes and covers the complete mutation or undo/redo lifecycle. Acquisition has a 10-second timeout and fails closed before mutation; the sidecar remains reusable after termination. Write failures stop the operation or leave an explicit `uncertain` record for manual reconciliation. No-op mutations are non-success history, verified destination rollback is ordinary failure, and unresolved partial state is `uncertain` and blocks blind undo/redo.
- Folder history records only directories actually created, with filesystem identity checks. Partial creation preserves ownership evidence; legacy records without it are not destructively undone or redone.
- Approval is bound to a preview plan ID. Stale, superseded, or replayed plans are refused. Clearing chat advances a conversation epoch and invalidates pending or in-flight previews and stale preview, approval, execution, provider, specialist, and Patch Review continuations.
- Provider metadata is request-local, preventing concurrent requests from reporting each other's provider selection. API keys are encrypted at rest with Fernet; credential rotation updates only the selected credential after endpoint and provider-link validation, with transactional rollback.
- A rotating scan cannot overlap its predecessor: cancellation is checked between file operations, and restart creates an isolated generation whose old worker cannot commit state or notifications into its replacement.
- Syntax receives text-only provider requests and cannot mutate files or execute code.
- Plan artifacts are strictly schema-validated and app-owned. Approval binds the exact plan ID; unknown, stale, superseded, replayed, and cleared IDs are refused. Plan targets are informational and never passed to the file specialist.
- Patch staging accepts already-admitted bytes only. It rejects duplicate JSON keys, malformed schemas, paths, or anchors; overlapping edits; invalid encodings; and oversized artifacts. It preserves BOM, newline mode, and final-newline state; and proves bytes outside edited ranges are identical. It does not read or write files, resolve workspace paths, approve or persist patches, import or execute targets, lint, test, or mutate source.
- The single-file replacement layer admits exactly one existing `.py` file under an explicitly selected workspace. It rejects traversal, non-Python or denied paths, symlink, junction, or reparse components, non-regular files, unsafe roots, and sources over 1 MiB. It revalidates source identity, hash, and proofs before same-directory verified `os.replace`; persists intent before mutation and completion afterward; stores exact pre/post bytes outside the workspace; and permits only hash-guarded undo/redo. Uncertain edits block blind recovery. Target code is never executed, imported, linted, or tested.
- Patch Review adds an immutable, write-once exact-diff artifact and separate single-use approval. Approval binds conversation epoch, reviewed plan ID, canonical workspace fingerprint, relative target, source/output SHA-256 values, exact-diff SHA-256, and artifact SHA-256. Changed source, workspace, artifact, diff, plan, or epoch refuses before mutation; approval IDs cannot be replayed; journal-lock contention fails closed; a failed apply clears pending proposal and approval state. Committed multi-file sets have no GUI undo or redo and require manual review of recovery evidence.
- Proposal and apply work run off the Tk main thread in one bounded worker slot. Closing the dialog or clearing chat invalidates the proposal, closes the surface, and discards late worker results; one apply runs at a time and captured controls are restored after work, refusal, or failure.
- Code indexing is read-only: it never imports or runs indexed source, denies secret, key, database, state paths and dependency caches, refuses symlink or junction targets outside the selected root, and bounds traversal to 2,000 files and 256 KiB per file. The local index stores plaintext chunks; retrieved snippets are sent to the configured Syntax provider, cloud-first unless explicitly configured otherwise.
- Filesystem reports are deterministic and canonical, exclude symlinks and junctions, and enforce file-count, depth, result-count, serialized-byte, path-length, size-threshold, and age-threshold bounds. Duplicate hashing is limited to 64 MiB per file and 256 MiB per report, with stable file-identity checks around the read.
- Image analysis accepts PNG or JPEG only, requires a named provider and explicit per-invocation consent, strips EXIF and GPS metadata, performs no local OCR, and displays only returned text. Refusal sends nothing; the result is never executed, saved, ingested, or turned into a file operation.
- Provider routing selects by latency, fails over to another key on the same endpoint after 429, deactivates providers after 401 or 403, and applies cooldowns for persistent 404, 5xx, timeout, connection, or invalid-JSON failures. The fourth persistent failure starts a five-minute cooldown. Tool-bearing requests use only tool-capable providers.
- API Hub measures time-to-first-token from the first non-empty streaming content chunk. Providers that reject streaming or return non-SSE content use the non-streaming measurement and report TTFT as unavailable; total request time remains a separate displayed measurement.
- Undo targets only the most recent successful operation. If it is not reversible, including a successful delete or bulk cleanup, undo refuses immediately and leaves earlier operations untouched. Redo records only verified success and refuses to overwrite existing files.

</details>
> [!WARNING]
> Bulk cleanup uses the recycle bin and is **not undoable**.
> [!NOTE]
> First run needs network access to download the ChromaDB MiniLM embedding model.
## Install

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Python 3.12. Persistent configuration lives in `%APPDATA%\STEWARD\steward.db`; its Fernet key lives beside it as `secret.key`. Legacy repository-root files are copied, not moved, on first startup. Back up the AppData database/key pair; they are not recoverable from the repo.

<details>
<summary>Windows per-user build and installer</summary>

Runtime dependencies remain in `requirements.txt`. Install PyInstaller separately from the build-only manifest, then build the onedir application:

```powershell
python -m pip install -r requirements-build.txt
python -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging/steward.spec
```

The built application is `dist\STEWARD\STEWARD.exe`; keep the complete `dist\STEWARD` directory together. Install Inno Setup 6 as an operator build tool (not a runtime dependency), then run `ISCC.exe packaging\installer.iss`. The resulting installer is written beneath `dist\installer`.

The installer uses `PrivilegesRequired=lowest` and installs per user under `%LOCALAPPDATA%\Programs\STEWARD`; it does not require elevation. Installation performs no network access, telemetry, auto-update, or seeding/writing of `%APPDATA%\STEWARD`. Uninstall removes the application directory but **preserves** the user's `%APPDATA%\STEWARD` database, key, and other user data.

</details>

<details>
<summary>Tag-driven Windows release</summary>

The GitHub Actions workflow `.github/workflows/build-windows.yml` runs on `windows-2022`. It builds the onedir application, performs the blocking credential exclusion gate, compiles the Inno Setup installer, and publishes `STEWARD-Setup-*.exe` only for a pushed `v*` tag. A manual `workflow_dispatch` run uploads the installer as a build artifact and does not publish a release. A release exists only after the tag is pushed and the workflow completes successfully.

</details>
## Tests

```powershell
python -m unittest discover -v
python test_validator.py
```

The suite contains **704 tests** and passes with one skip.

<details>
<summary>Coverage by subsystem</summary>

| Subsystem | Coverage area |
|---|---|
| Sandbox and file operations | Path confinement, read/write validation, approval binding, plan publication |
| Journal and recovery | Write-ahead ordering, durable recovery, cross-process locking, partial outcomes, undo/redo |
| Filesystem publication | No-overwrite publication, collision preflight, folder ownership evidence |
| Reports | Bounded deterministic results, link exclusion, duplicate hashing budgets and identity checks |
| Cleanup and batch move | Exact-set binding, drift refusal, recycle-bin-only execution, individual move undo |
| Router and API Hub | Provider failover, persistent 404 accounting, credential rotation/recovery, TTFT measurement |
| Conversation and Syntax | Bounded conversation memory, text-only provider requests, lifecycle invalidation |
| Documents and code context | Document RAG, explicit-root read-only indexing, retrieval, static dependency expansion |
| Patch workflows | Artifact validation, anchors, byte proofs, workspace admission, exact diffs, single-use approval, guarded apply and recovery |
| GUI and lifecycle | Epoch/close/clear behavior, worker marshaling, single-flight apply, control restoration |
| Daemon and scheduling | Identity-aware deduplication, bounded workers and recursion, generation-safe cancellation |
| Image analysis | Format and size admission, consent, metadata stripping, provider isolation, read-only results |
| Packaging | Release credential exclusion gate and installer/build packaging policy |

</details>
## Architecture

| Module | Responsibility |
|---|---|
| `gui/main_window.py` | Composes the shared router, specialists, file agent, and Patch Review manager |
| `gui/chat_tab.py` | Chat, approval flow, bounded conversation, and epoch-guarded UI |
| `gui/organizer_tab.py` | Preview table, execution, history, daemon, and scheduled scans |
| `gui/settings_tab.py` | API Hub, provider management, discovery, assignment, and credential rotation |
| `agents/supervisor.py` | Classifies intent and routes supported requests |
| `agents/file_agent.py` | Thirteen-tool file schema, sandbox, approval, journal, and undo/redo |
| `agents/rag_agent.py` | Persistent document ingestion and semantic retrieval |
| `agents/code_index_agent.py` | Explicit-root code indexing and bounded dependency-aware retrieval |
| `agents/coding_agent.py` | Text-only provider-backed coding assistance |
| `agents/plan_agent.py` | Validated, approval-gated planning artifacts |
| `agents/patch_engine.py` | Pure patch staging, deterministic diffs, and byte proofs |
| `agents/patch_applier.py` | Guarded replacement, journaling, backup, and recovery |
| `agents/patch_review.py` | Exact-diff artifacts, single-use approval, and guarded apply |
| `core/router.py` | Provider selection, failover, cooldown, and request metadata |
| `core/database.py` | Encrypted providers, usage ledger, and traces |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module map and critical request paths, [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) for guarded shared-credential migration, and [docs/bulk_deletion_contract.md](docs/bulk_deletion_contract.md) for bulk-cleanup decisions and execution guarantees.

Use `python tools/migrate_live.py --dry-run` to preview; live mutation requires explicit confirmation and a verified database, key, and operation-log backup set.
## Limitations

<details>
<summary>Known limitations</summary>

- Screen-aware desktop automation, voice control, and phone/remote control remain outside scope. Their retired persona and routing surfaces were removed, so such requests are refused rather than delegated.
- Syntax produces suggestions as text; it does not edit files, run code, or apply patches.
- Patch Review applies one explicitly selected Python file or an ordered set of 2–5 selected Python files in an explicit workspace. It never executes or tests targets and does not support deletion edits, lint/run loops, or automatic self-healing. A set is proposed, reviewed as per-file exact diffs, approved once, and applied with transactional whole-set journaling; a truthful failed or uncertain state is shown instead of claiming completion.
- Self-healing is not user-integrated. A pure bounded iteration controller (`agents/healing_controller.py`) has no executor, sandbox, GUI wiring, process, or shell surface and cannot apply patches; it can only request that a proposal enter the Patch Review approval gate. Real lint/run execution awaits a selected and proven OS-level isolation boundary. AppContainer research proves a restricted child launch, ungranted-write denial, and an active-process descendant bound, but egress denial remains unproved, so the limit is unchanged.
- Plan first produces an approval-gated plan and text-only elaboration; Patch Review is a separate explicit exact-diff workflow bound to the latest reviewed plan ID.
- Scout searches a local `./rag_index/` knowledge base. Documents must be ingested through the RAG API. ChromaDB's MiniLM embedding model is **not bundled** with the installer; the first run downloads it to the user cache, so first use needs network access even though installation performs no network access.
- Sequential, non-overlapping batch-move or cleanup calls in one plan partially apply: the second call's whole-plan re-verification sees the first call's completed mutations as drift and refuses. This is fail-closed and journaled.
- Code context retrieves symbol-sized semantic snippets and statically derived import/call dependency context. Graph resolution is name-based: dynamic imports, aliases, ambiguous symbols, and runtime dependency behavior are not resolved. The local `steward_code` collection contains plaintext source excerpts, and the GUI discloses that retrieved excerpts are sent to the configured provider.
- GUI approval waits are bounded to 600 seconds. Live shared-credential migration confirmation is bounded to 300 seconds; timeout aborts before any live mutation.
- Sandbox roots are fixed to `Incoming/` and `Sorted/` under the working directory.
- `cleanup_temp_files`, `cleanup_empty_folders`, and `batch_move` are all exposed among the thirteen tools. Cleanup accepts a sandboxed directory, binds and re-verifies the exact candidate set, and uses only the recycle bin, so it is not undoable. Batch move binds and previews an exact source-to-destination set and each moved file remains individually undoable. Permanent bulk removal is not exposed. The legacy `agent/core.py` `StewardAgent` is non-authoritative and has no runtime callers; `agents/file_agent.py` is the provider/dispatch authority.
- Cross-process journal locking is implemented and validated on Windows. The POSIX `fcntl.flock` path exists but has not been locally validated on this Windows host.
- The Windows onedir build and Inno Setup installer script are implemented and exclusion-tested. A prior build host did not have Inno Setup installed, so the compiled installer executable was not produced there; the PyInstaller build was.

</details>
## Roadmap

| Area | Status | Blocker |
|---|---|---|
| Safe-intelligence foundations | Implemented | None |
| Self-healing execution | Deferred | Requires a proven OS-level isolation boundary and execution integration |
| MCP integration | Deferred | Requires transport and runtime integration beyond the pure resource-admission core |
| Voice, phone/remote control, and screen automation | Removed from scope | No supported implementation |
| Unsupported requests | Refused truthfully | Intentionally outside available product capabilities |

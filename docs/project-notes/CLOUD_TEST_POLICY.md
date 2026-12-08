# Cloud test policy (source-only development)

Q1 remains BLOCKED. Offline passes do not authorize activation, deployment,
VMware/network changes, unrestricted Kali execution, or collection of host evidence.
No credentials, live VM access, model weights or excluded evidence belong in cloud.

## Explicit offline allowlist

The original snapshot core below is 205 tests, reverified unchanged in count on
this clean Windows copy. It uses fixtures, doubles and temporary test databases;
these are not real host acceptance evidence. Run from the repository root using
an already provisioned dependency environment. The Windows venv used for local
validation is not part of this repository. Do not assume a Linux/native ABI or
optional dependency qualification from Windows results.

**Use the strict guard for every Python run.** On Windows, asyncio (ProactorEventLoop) and `httpx.AsyncClient` bypass
a guard that only patches `socket.connect`/`getaddrinfo`. Run the commands below through
`python tools\offline_guard\run_offline_strict.py <module names>` (see `tools/offline_guard/README.md`) rather than
plain `unittest` where a local Ollama could be listening. Its regression test is `test_strict_guard`; it is not part of
the allowlist below. Real model requests need separate explicit owner approval.

Set `PYTHONDONTWRITEBYTECODE=1`; put both repo root and `tests` on `PYTHONPATH`
(`.:tests` on POSIX, `.;tests` on Windows). Clear trusted SID overrides for the
placeholder-fixture suite. Keep research scheduler/online, Kali SSH, lab and live
teacher enablement off. Do not load a personal `.env`, SSH keys or local databases.

Run `python -B -m unittest -v` with these module arguments:

```
test_host_enrollment_composition
test_protected_directory_stage
test_q1_reproducer_interpreter
test_operator_serial
test_profile_acceptance_boundary
test_tutor_host_roles
test_tutor_host_custody
test_q1_native_shims
test_q1_offline_review_regressions
test_app
test_teaching_v05
test_kali_browser
test_kali_desktop
test_learning_studio
test_tutor_core
test_containment
test_laboratory
```

Additional reviewed fixture-only coverage: `test_sid_configuration` (4 tests),
`test_operator_window_completion`, `test_wfp_overlap_scope`, `test_wfp_layered`.
These four modules passed 45 tests on Windows; native structure layout tests are
ABI-sensitive. On a Linux cloud worker run the same reviewed command, report any
actual ABI/dependency failures and triage them; never silently skip assertions or
label them as native Windows acceptance. No native mutation API was exercised.
The WFP completion fixture uses the OUTBOUND_IPPACKET_V4 layer for its local
interface predicate, and explicitly asserts UNKNOWN for the unset layer first.

`test_kali_curriculum` is later fixture-only coverage for the simulated Kali
curriculum, local study notes, the reading log of opens and walkthrough
marks, and the study overview. The overview is study history. It is not a
grade, not mastery, and not permission. Run it with the same environment
variables and report its count separately. It is not part of the 206-test
allowlist and it does not use excluded artifacts. The original snapshot core
described above is 205 tests. The same 17 modules now run 206 because
`test_q1_native_shims` includes `test_last_error_roundtrip_and_non_windows_refusal`.
That case is not Windows acceptance and not a Q1 start. `tests/kali_curriculum_ui.cjs`
is a Node DOM double for the explorer panel and the study overview; it does
not open a browser or a network service.

`test_simulated_authorization` is later fixture-only coverage for the authorization
scaffold: a fixed preview and digest, an append-only refusal audit, a short
timeout field, and a human emergency-stop flag. It does not run a command, open
a socket, or call the laboratory stop. Run it with the same environment
variables and report its count separately. It is not part of the 206-test
allowlist and it does not use excluded artifacts.

Only this allowlist is the cloud development gate. Do not run blanket discovery
and silently swallow its errors. Report selected modules, test count, failures,
errors, skips and reasons; any selected test failure blocks the milestone.

## Excluded/local-only prerequisites

The snapshot discovery baseline had 1208 tests, 1 WFP fixture failure, 58 errors,
85 skips. Classification below is based on that saved output and source review,
not a new claim that full discovery passed. All 58 failed prerequisites belong to
excluded trees, and all exist in the original local project. **52 are excluded
files; 6 are missing temporary-directory parents**, not missing evidence files.
Those six fixture tests could later be refactored to use system temporary paths,
but were not weakened or repaired by recreating evidence directories here.
Root totals: artifacts 49, release 6, desktop wheels 1, data 2.

Do not upload or synthesize those prerequisites. Keep affected test cases local-only
until separately reviewed for fixture extraction; modules may contain additional
safe cases, but are outside the cloud allowlist until explicitly reviewed.

| Module | Baseline errors | Prerequisite category |
|---|---:|---|
| `test_desktop_installation_readiness` | 1 | `artifacts`; excluded file |
| `test_gate_a_collector` | 2 | `artifacts`; excluded file |
| `test_gate_a_evidence_validation` | 6 | `artifacts`; excluded file |
| `test_guest_attestation_recovery` | 2 | `artifacts`; temporary-directory parent |
| `test_kali_publication` | 2 | `data`; temporary-directory parent |
| `test_pam_recollection_repair` | 15 | `artifacts`; excluded file |
| `test_process_supervisor_security` | 1 | `artifacts`; excluded file |
| `test_q1_documents` | 2 | `artifacts`; excluded file |
| `test_qt_licensing_evidence` | 2 | `desktop-wheels-candidate-20261108, release`; excluded file |
| `test_qwen_acquisition_metadata` | 1 | `artifacts`; excluded file |
| `test_readonly_vm_binding` | 1 | `artifacts`; excluded file |
| `test_serial_custody_build` | 1 | `artifacts`; excluded file |
| `test_serial_link_probe` | 2 | `artifacts`; excluded file |
| `test_studio_candidate_preparation` | 5 | `release`; excluded file |
| `test_tutor_admission_design` | 6 | `artifacts`; excluded file |
| `test_vm_binding_diagnostic_v2` | 1 | `artifacts`; excluded file |
| `test_vm_query_lifecycle` | 1 | `artifacts`; excluded file |
| `test_wfp_exact_flow_reader` | 2 | `artifacts`; excluded file |
| `test_wfp_exact_flow_review` | 3 | `artifacts`; excluded file |
| `test_wfp_installer` | 1 | `artifacts`; temporary-directory parent |
| `test_wfp_probe_reporting` | 1 | `artifacts`; temporary-directory parent |

Other local-only / separately authorized checks (exact existing modules):
- `test_integration`, `test_vision_inference`, `test_workspace_live`: real local
  Ollama/vision/workspace services; do not set their real-test opt-in flags in cloud.
- `test_live_feeds`, `test_live_kali_docs`: explicit external-network verification,
  not an offline gate; do not set their feed/doc opt-ins automatically.
- `test_lab_loopback`: Linux/nmap execution, separate authorized isolated lab only.
- `test_native_pipe_tutor`: explicit host-only pipe qualification opt-in.
- `test_windows_acl_runtime`: real Windows ACL/.NET fixture; Windows only.
- `test_q1_startup_handle_list`: Windows STARTUPINFO API contract, Windows only.
- `test_tutor_real_ed25519`, `test_tutor_serial`: verified real cryptographic-provider
  qualification; no fabricated provider evidence or dependency-install bypass.
- Program Files tutor install, protected ACL/native WFP mutations, machine SID/token
  binding, live Kali/VM, real enrollment and Q1 execution are ALWAYS local-only,
  separately approved operations even if a fixture module has a similar name.

A cloud agent must report these as **not run: excluded/local-only prerequisites**,
not PASS, and must not edit decorators/expected values, blanket-catch errors, copy
private artifacts, infer acceptance from mocks or remove fail-closed UNKNOWN.
Dependency/ABI issues require an explicit review handoff; never security bypasses.
`MYCYBERAI_OPERATOR_SID` / `MYCYBERAI_TEACHER_SID` are trusted launcher configuration,
not request/model/RPC-controlled identity selection. Syntax validation does not
certify role ownership. Exact native identity/elevation/path/ACL checks still apply.

## Exact baseline error cases (audit index)

The following list preserves all 58 case/module IDs; no test bodies were skipped
or changed to hide these errors:

```
test_desktop_installation_readiness.InstallationReadiness.test_existing_source_pins_unchanged
test_gate_a_collector.PriorInjectionNegativeControl.test_prior_exchange_fails_no_injection_oracle
test_gate_a_collector.UnsafeVariantControls.test_archived_functions_fail_each_new_regression
test_gate_a_evidence_validation.GateAEvidenceValidation.test_actual_sanitized_evidence
test_gate_a_evidence_validation.GateAEvidenceValidation.test_crlf
test_gate_a_evidence_validation.GateAEvidenceValidation.test_negative_controls
test_gate_a_evidence_validation.GateAEvidenceValidation.test_non_text_and_oversized
test_gate_a_evidence_validation.GateAEvidenceValidation.test_prior_unchecked_count_negative_control
test_gate_a_evidence_validation.GateAEvidenceValidation.test_valid_syntax_payload_exceeds_emitter_limit
test_guest_attestation_recovery.EnrollmentReviewTests.test_guest_key_enrollment_review_never_creates_key_material
test_guest_attestation_recovery.EnrollmentReviewTests.test_sandbox_bootstrap_has_no_command_or_key_provider_and_cannot_overwrite
test_kali_publication.PublicationTests.test_publication_keeps_chat_and_kill_switch_and_creates_backup
test_kali_publication.PublicationTests.test_publication_refuses_active_target_and_partial_source
test_pam_recollection_repair.PamRepair.test_all_unsupported_controls
test_pam_recollection_repair.PamRepair.test_collect_missing_type_oversized_malformed
test_pam_recollection_repair.PamRepair.test_full_fixture_output_limit
test_pam_recollection_repair.PamRepair.test_full_real_fixture_collection
test_pam_recollection_repair.PamRepair.test_metadata_policy
test_pam_recollection_repair.PamRepair.test_open_descriptor_rejects_other_file_snapshot
test_pam_recollection_repair.PamRepair.test_partial_collection_never_published
test_pam_recollection_repair.PamRepair.test_physical_lf_crlf_order
test_pam_recollection_repair.PamRepair.test_prior_parser_fails_separator_regressions
test_pam_recollection_repair.PamRepair.test_real_bad_encoding_and_malformed_file
test_pam_recollection_repair.PamRepair.test_real_change_after_snapshot
test_pam_recollection_repair.PamRepair.test_real_fixture_symlink
test_pam_recollection_repair.PamRepair.test_real_oversized_read
test_pam_recollection_repair.PamRepair.test_real_read_and_exact_limit
test_pam_recollection_repair.PamRepair.test_short_read_rejected
test_process_supervisor_security.NegativeControls.test_original_cleanup_fails_owned_child_regression
test_q1_documents.Tests.test_actual_pinned_manifest_reproduces_wire_bound_and_local_fix
test_q1_documents.Tests.test_decoding_does_not_admit_changed_identity
test_qt_licensing_evidence.QtLicenseEvidence.test_exact_six_wheels
test_qt_licensing_evidence.QtLicenseEvidence.test_r3_archives_unchanged
test_qwen_acquisition_metadata (module import)
test_readonly_vm_binding (module import)
test_serial_custody_build.Tests.test_destination_cannot_escape_or_overwrite
test_serial_link_probe.Tests.test_actual_proposed_vmx_has_fixed_pipe_and_no_present_nic
test_serial_link_probe.Tests.test_temporary_clipboard_enablement_blocks_link_probe
test_studio_candidate_preparation.CandidatePreparationTests.test_all_embedded_python_parses
test_studio_candidate_preparation.CandidatePreparationTests.test_explicit_install_only_and_offline_bound
test_studio_candidate_preparation.CandidatePreparationTests.test_failed_receipt_never_claims_process_cleanup
test_studio_candidate_preparation.CandidatePreparationTests.test_generated_wrapper_forces_fresh_data
test_studio_candidate_preparation.CandidatePreparationTests.test_unexpected_generated_launcher_stops
test_tutor_admission_design.AdmissionDesignTests.test_callout_remains_rejected_even_if_single_probe_returned_permit
test_tutor_admission_design.AdmissionDesignTests.test_existing_bound_policy_still_compiles_with_old_duration
test_tutor_admission_design.AdmissionDesignTests.test_old_compiler_rejects_tutor_window_without_mutating_policy
test_tutor_admission_design.AdmissionDesignTests.test_only_genuinely_disjoint_callout_is_skipped
test_tutor_admission_design.AdmissionDesignTests.test_runtime_receipt_is_not_an_existing_checker_input
test_tutor_admission_design.AdmissionDesignTests.test_saved_match_has_no_user_or_image_predicate_to_resolve_with_token
test_vm_binding_diagnostic_v2 (module import)
test_vm_query_lifecycle.Lifecycle.test_revision_integration_never_accepts_reader_error
test_wfp_exact_flow_reader.ExactReaderTests.test_prepared_block_has_no_write_operations
test_wfp_exact_flow_reader.ExactReaderTests.test_range_revision_is_hash_bound_and_preserves_unknown_callout
test_wfp_exact_flow_review.ExactFlowTests.test_missing_rows_cannot_be_interpreted_as_absent_filters
test_wfp_exact_flow_review.ExactFlowTests.test_saved_evidence_does_not_become_exact_flow_acceptance
test_wfp_exact_flow_review.ExactFlowTests.test_unconfirmed_native_cleanup_rejected
test_wfp_installer.WfpTests.test_offline_cli_creates_review_only_and_refuses_overwrite
test_wfp_probe_reporting.ProbeReportingTests.test_cli_persists_failure_without_overwriting_or_native_calls
```

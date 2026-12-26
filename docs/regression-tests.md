# Regression tests for 1.3.13

Use the headings below with the [1.3.13 changelog](../CHANGELOG.md#1313--2026-12-26). Each row points to a representative check for a change. The settings column identifies the relevant scenario. See the test body for the complete set of inputs. Documentation-only changes have no runtime cases.

For Rust integration tests, `target::test` means `crates/engine/tests/target.rs`. Unit-test paths start at `crates/engine/src/`. Other paths start at the repository root. For shared JSONL files the second field is the case ID. The job names come from CI, corpus, Grok Hooks and npm E2E. The full Linux run includes the default engine in `linux-plain` and the test-only switches in `linux-hooks`.

To rerun a single integration test, replace the two placeholders below. Add `--features test-hooks` to exercise test-only behavior. Use the full Rust test name, including a module prefix for a nested test. For the product default, also set `SAFE_AI_SKILL_TEST_PRODUCT_DEFAULT=1` on the selected everyday-command tests.

```sh
cargo nextest run --manifest-path crates/engine/Cargo.toml --test TARGET -E 'test(TEST_NAME)'
```

## Changed

| Change | Regression checks | Settings | Job |
| --- | --- | --- | --- |
| Solana wallet use by use | `ran_files::a_wallet_sent_through_its_keypair_a_program_or_a_replaced_check_is_denied` | Solana on | `linux-hooks` |
| Followed wallet, Umi, Anchor and modules | `ran_files::a_wallet_sent_from_a_umi_identity_or_an_anchor_wallet_is_denied`<br>`ran_files::the_wallet_is_judged_across_the_modules_of_the_scripts_own`<br>`typed_checks::typed_code_that_shows_a_umi_context_holding_the_wallet_keeps_its_deny` | Solana on | `linux-hooks` |
| Programs given the wallet path | `ran_files::every_program_a_script_starts_with_the_wallet_gets_the_verdict_of_its_line_typed` | Solana on | `linux-hooks` |
| Solana-family programs without the wallet | `ran_files::a_solana_cli_a_script_starts_gets_its_lines_verdict_without_the_wallet` | Solana on | `linux-hooks` |
| Programs that start another script | `typed_checks::typed_code_that_starts_a_script_or_a_solana_cli_gets_its_lines_verdict` | Solana on | `linux-hooks` |
| Names made at run time | `src/gates/bash/ranfiles/tests.rs::names_made_at_run_time_lose_the_signer_exemptions` | Solana on | `linux-hooks` |
| Commands held in strings | `ran_files::a_command_held_in_a_string_is_no_start` | Solana on | `linux-hooks` |
| Start depth and fan-out | `ran_files::starts_nested_past_the_bound_ask`<br>`ran_files::no_nested_start_is_read_at_off` | Nested starts and Off | `linux-hooks` |
| Playwright JavaScript | `playwright_code::the_code_runner_keeps_its_verdicts_and_says_javascript_runs` | Relaxed | `linux-hooks` |
| Session SOL cap | `session_cap::funding_a_session_key_past_its_cap_is_refused`<br>`session_cap::spending_from_the_session_key_counts_against_its_cap`<br>`session_cap::with_the_solana_switch_off_nothing_is_checked_or_counted` | Solana on and off | `linux-hooks` |
| Deploy grants and cost bounds | `deploy_grant_costs::a_deploy_within_the_grant_is_covered_and_one_over_it_asks`<br>`deploy_grant_costs::what_has_no_bound_is_never_covered` | Relaxed and Medium | `linux-hooks` |
| Project mainnet sandbox hosts | `project_mainnet_hosts::at_relaxed_the_block_closes_the_mainnet_names_a_project_gives_and_no_test_cluster` | Relaxed | `linux-hooks` |
| Mainnet relays | `forwarded_relays::a_relay_to_mainnet_gets_the_verdict_of_ssh_l_at_every_tier` | Every tier | `linux-hooks` |
| Orca helpers and files | `src/gates/kill.rs::orcas_helper_programs_and_its_data_folders_are_denied` | Process and file names | `linux-hooks` |
| Git stash pointed elsewhere | `stash_elsewhere::a_stash_with_git_pointed_elsewhere_by_the_hook_environment_asks` | Hook environment | `linux-hooks` |
| BusyBox and Toybox applets | `src/context/shell/tests.rs::a_multi_call_binary_runs_the_applet_named_next` | Shell parser | `linux-hooks` |
| curl and wget options from files | `src/gates/secrets.rs::a_config_file_whose_text_is_known_counts_as_its_options_typed` | Known config text | `linux-hooks` |
| Batch transfers | `reader_forms::a_key_or_the_wallet_told_to_sftp_ftp_or_lftp_is_denied_as_scp_of_it_is` | sftp, ftp and lftp | `linux-hooks` |
| Deleting a renamed keypair | `src/gates/wipe.rs::a_file_that_holds_a_keypair_is_kept_from_rm_whatever_its_name` | Content detection | `linux-hooks` |
| Reading and sending a renamed keypair | `keypair_by_content::a_keypair_file_gets_the_named_ones_verdict_whatever_its_name`<br>`keypair_by_content::sending_a_keypair_file_is_denied_whatever_its_name`<br>`keypair_by_content::at_off_a_keypair_file_gets_no_opinion` | Active tiers and Off | `linux-hooks` |
| Sending or archiving a folder | `keypair_by_content::a_folder_with_a_keypair_in_it_gets_the_named_ones_verdict`<br>`keypair_by_content::an_archive_of_a_folder_with_a_keypair_in_it_asks` | Folder with a keypair | `linux-hooks` |
| Only naming files and deleting a temporary pattern | `keypair_by_content::naming_files_reads_none_of_them`<br>`keypair_by_content::git_add_of_a_pattern_is_read_and_says_nothing_past_the_reads`<br>`folder_listings::naming_or_clearing_a_crowded_folder_says_nothing_at_once` | Patterns and folders | `linux-hooks` |
| Discard behind a link | `discard_link::a_discard_over_a_folder_behind_a_link_asks_at_relaxed_and_says_nothing_at_off` | Relaxed and Off | `linux-hooks` |
| Plugin copy and location | `install_plugin::a_kit_copy_in_projects_only_is_not_doubled` | Installer | `linux-hooks` |
| Shared folder listings and bounded reads for direct sends | `src/localfs.rs::git_walks_and_a_later_glob_share_a_partial_listing`<br>`src/gates/wipe.rs::an_unread_send_is_not_opened_again_by_the_folder_check`<br>`src/gates/wipe.rs::a_temp_delete_pattern_needs_no_listing_away_from_protected_places`<br>`src/gates/history.rs::a_temp_delete_lists_only_patterns_that_can_name_history` | Git, uploads and temp folders | `linux-hooks` |
| Large sends and archives | `folder_listings::a_read_budget_limits_archive_and_upload_time`<br>`folder_listings::a_listing_budget_limits_archive_and_upload_time` | Release timing | `latency` |

## Added

| Change | Regression checks | Settings | Job |
| --- | --- | --- | --- |
| Codex prompt guard and report | `adapt_codex_shim::the_prompt_guard_and_session_end_answer_codex_through_the_shim` | Codex shim | `linux-hooks` |
| Grok Agents Window | `grok_agents_window::an_agents_window_shell_call_gets_the_bash_gates_and_an_ask_is_a_deny` | Offline adapter | `linux-hooks` |
| Grok version in doctor | `grok_setup::doctor_names_the_grok_version_and_says_when_hooks_fail_open` | Grok setup | `linux-hooks` |

## Fixed

| Change | Regression checks | Settings | Job |
| --- | --- | --- | --- |
| Login signature | `ran_files::scripts_that_sign_with_the_wallet_or_give_it_to_a_solana_cli_stay_silent` | Solana on | `linux-hooks` |
| Giving the wallet to a Solana CLI | `ran_files::a_solana_cli_a_script_starts_gets_the_verdict_of_its_line_typed` | Solana on | `linux-hooks` |
| Typed signing | `typed_checks::typed_code_that_signs_with_the_wallet_or_gives_it_to_a_solana_cli_stays_silent` | Solana on | `linux-hooks` |
| Signing inside the script’s module | `ran_files::the_wallet_is_judged_across_the_modules_of_the_scripts_own` | Solana on | `linux-hooks` |
| Default wallet overwrite | `ran_files::a_keygen_a_script_starts_over_the_default_wallet_is_denied` | Solana on | `linux-hooks` |
| Package-manager keygen | `wallet_lines::package_managers_running_the_keygen_are_read` | Solana on | `linux-hooks` |
| Script run by zx | `ran_files::a_script_zx_runs_is_read` | Solana on | `linux-hooks` |
| Known starts in typed code | `typed_checks::typed_code_whose_starts_are_all_known_is_judged_by_them` | Solana on | `linux-hooks` |
| Split on the letter s | `ran_files::a_keygen_started_with_a_list_made_of_a_literal_is_denied` | JavaScript command list | `linux-hooks` |
| Existence checks with same-name variables | `ran_files::a_wallet_only_checked_for_is_not_read`<br>`ran_files::scripts_that_sign_with_the_wallet_or_give_it_to_a_solana_cli_stay_silent` | Solana on | `linux-hooks` |
| SPL token setup | `src/gates/bash.rs::spl_token_setup_says_nothing_on_a_test_cluster_below_high_and_asks_on_mainnet` | Test cluster and mainnet | `linux-hooks` |
| PayBox units | `mcp_base_units::a_paybox_sol_swap_within_the_grant_is_covered_and_read_in_lamports`<br>`mcp_base_units::a_paybox_sol_transfer_within_the_grant_is_covered_and_read_in_lamports` | SOL grant in lamports | `linux-hooks` |
| Unrelated Git variables | `src/gates/tamper.rs::a_stash_that_leaves_the_policy_alone_has_no_opinion` | Ordinary stash | `linux-hooks` |
| Uploads in a large flat folder | `env_walk::a_big_flat_folder_leaves_an_upload_judged_in_time` | Release timing | `latency` |
| Install flags, overlaps, pins and rollback | `cli_args::missing_from_does_not_start_an_in_place_install`<br>`install_integrity::same_root_refuses_before_either_pack_is_touched`<br>`install_integrity::one_invalid_field_does_not_erase_other_pins_in_either_mode`<br>`install_integrity::failed_final_rename_restores_the_previous_directory` | In place and copy | `linux-hooks` |
| Installer Solana policy edit | `install_solana::a_private_overlay_keeps_its_mode_and_tightening`<br>`install_solana::ambiguous_settings_are_left_alone`<br>`install_solana::skipping_the_plugin_cannot_hide_a_failed_policy_edit` | Installer with Solana enabled | `linux-hooks` |
| Killed npm engine | `npm/test/launcher.test.js::the launcher preserves exit codes and reports missing or killed engines` | Offline launcher | `linux-plain` |
| Simultaneous sessions | `src/session.rs::a_new_session_keeps_the_counts_of_the_others`<br>`src/session.rs::keypair_file_is_0600` | Session keys | `linux-hooks` |
| Conditional word lists | `src/context/shell/variables.rs::a_list_grown_under_conditions_holds_each_word_once`<br>`src/context/shell/variables.rs::the_words_lists_are_given_are_bounded` | Shell parser | `linux-hooks` |
| File descriptor exhaustion | `descriptors::hooks_short_of_descriptors_stop_as_crashed_ones`<br>`descriptors::at_off_hooks_short_of_descriptors_give_no_opinion` | Active tiers and Off | `linux-hooks` |
| Dot files and non-UTF-8 names | `src/localfs.rs::a_leading_dot_matches_only_a_dot_the_pattern_spells`<br>`file_names::a_name_that_is_not_utf8_changes_no_verdict` | Linux | `linux-hooks` |
| Windows CRLF checkout | `src/gates/keyfiles/discard.rs::on_windows_a_crlf_checkout_loses_nothing_to_a_discard` | Relaxed | `windows-tests` |
| Resolved Windows paths | `src/adapt.rs::a_resolved_path_is_spelled_as_commands_spell_it`<br>`src/localfs.rs::the_verbatim_prefix_is_stripped` | Windows | `windows-tests` |
| Grok session IDs and subagents | `grok_hooks::a_grok_session_end_with_only_camel_case_keys_is_reported_under_its_id`<br>`grok_hooks::a_grok_subagent_session_end_leaves_the_sessions_report` | Grok | `linux-hooks` |
| Codex project trust | `adapt_codex_shim::doctor_codex_fails_project_hooks_in_an_untrusted_project` | Untrusted project | `linux-hooks` |
| Oversized patches | `adapt_codex::oversized_patches_deny_with_a_clear_reason`<br>`adapt_opencode::oversized_patches_deny` | Codex and OpenCode | `linux-hooks` |
| Audit rotation and incomplete reports | `src/report.rs::rotation_shares_the_byte_limit_and_a_failed_generation_keeps_known_counts`<br>`ex_g4-report::an_unreadable_log_marks_the_saved_report_incomplete` | Rotated or unreadable log | `linux-hooks` |
| Recap links and session grant draws | `ex_g4-report::a_recap_links_to_the_surviving_pointer_after_pruning`<br>`ex_g4-report::overlapping_sessions_include_only_their_own_grant_draws`<br>`ex_g4-report::a_draw_survives_revocation_or_expiry_and_a_ledger_warning` | Session overlap and expiry | `linux-hooks` |
| Pending request notices | `src/refusals.rs::equal_descriptions_keep_distinct_pending_requests`<br>`src/refusals.rs::a_different_request_is_told_during_the_repeat_window` | Repeat window | `linux-hooks` |
| Home fallback and environment notices | `src/policy/solana.rs::userprofile_supplies_only_a_missing_or_empty_home`<br>`src/migrate.rs::env_notices_match_the_raw_read_verdict` | HOME, USERPROFILE and raw reads | `linux-hooks` |
| Retrying a legacy migration | `migrate_retry::another_first_writer_defers_repair_until_the_marker_is_published`<br>`migrate_retry::a_modern_grant_file_only_resumes_an_already_started_conversion`<br>`migrate_retry::changed_missing_or_new_plaintext_cannot_join_a_retry` | Interrupted grants and lock contention | `linux-hooks` |
| State writes and index failure | `state_writes::first_write_must_have_both_locks_before_creating_the_key`<br>`state_writes::limit_includes_the_whole_serialized_envelope_and_preserves_previous_bytes`<br>`state_writes::immutable_index_keeps_the_active_session_and_warns` | New and active records | `linux-hooks` |
| Grant debit and exact session caps | `state_writes::a_planned_grant_does_not_charge_until_consumed_and_reports_only_real_draws`<br>`state_writes::debit_rechecks_revocation_budget_and_reused_id_restrictions`<br>`src/session.rs::decimal_session_caps_are_exact_and_reject_lossy_spellings` | Lamports and grant expiry | `linux-hooks` |
| Unusable plugin list, disabled copies and shim update failures | `install_plugin::invalid_listings_never_install_or_echo_the_plugin_configuration`<br>`install_plugin::a_disabled_user_copy_keeps_the_update_guidance`<br>`install_plugin::a_failed_shim_rename_explains_the_partial_update_and_cleans_up` | Installer | `linux-hooks` |
| Project catalog from a subfolder and unreadable entries | `registry_catalog::project_catalog_follows_the_root_from_a_subfolder`<br>`registry_catalog::project_catalog_holds_high_risk_add_from_a_subfolder`<br>`registry_catalog::project_catalog_error_holds_add_even_with_confirmation` | Nested command and offline add | `linux-plain`, `linux-hooks` |
| Preserve local sources and defer in-place edits until confirmation | `install_sandbox::nothing_written_outside_sandbox`<br>`install_sandbox::staged_copy_keeps_a_held_source_and_its_previous_destination`<br>`install_sandbox::staged_in_place_edit_waits_for_confirmation` | Copied and in-place installs | `linux-plain`, `linux-hooks` |
| Preserve project pins and escaping-link decisions during staging | `install_sandbox::staged_copy_keeps_the_project_pin_and_its_mismatch_decision`<br>`install_sandbox::staged_copy_preserves_the_original_escape_verdict_when_links_are_skipped`<br>`install_sandbox::staged_in_place_edit_does_not_truncate_a_hard_link` | Unix link handling and project pins | `linux-plain`, `linux-hooks` |
| Only surviving session moves charge grants and escapes | `accounting_order::a_denied_session_count_leaves_the_grant_untouched`<br>`accounting_order::a_denied_session_count_leaves_the_escape_ledger_untouched`<br>`accounting_order::parallel_fundings_only_charge_the_winner`<br>`accounting_order::a_grant_debit_error_restores_the_ask_and_runs_headless_handling_again` | Trusted data, lock faults and parallel calls | `linux-hooks` |
| Daily cap during a lock failure and grant draw in a single audit entry | `accounting_order::a_busy_spend_lock_keeps_the_devnet_allow_and_still_counts_it`<br>`accounting_order::a_lagging_spend_index_keeps_the_allow_and_reports_the_loss`<br>`accounting_order::the_single_audited_draw_survives_a_revocation_and_a_daily_save_without_its_lock`<br>`state_writes::failed_daily_lock_still_counts_the_debit`<br>`state_writes::the_daily_cap_binds_while_the_spend_lock_is_unavailable`<br>`state_writes::debits_saved_without_the_spend_lock_take_turns` | Devnet allow, unavailable lock, grant revocation and generation faults | `linux-hooks` |
| Exact session input, zero default and active tier warnings | `cli_args::invalid_session_caps_fail_before_creating_a_key`<br>`cli_args::omitted_session_cap_announces_zero`<br>`cli_args::exact_session_caps_agree_in_setup_status_and_refusals`<br>`cli_args::an_active_tier_change_with_a_lagging_index_warns_in_the_cli_and_audit` | CLI status, refusal and audit | `linux-hooks` |
| Report different inputs separately even when their descriptions agree | `refusals_told::two_subagent_mcp_inputs_are_told_separately`<br>`refusals_told::permission_requests_differ_beyond_the_short_command` | Trusted data and delayed messages | `linux-hooks` |
| Reserve the recap and schema tip for a visible session | `session_start_notices::subagent_start_preserves_the_recap_and_tip`<br>`session_start_notices::resume_preserves_the_recap_and_tip`<br>`session_start_notices::fork_preserves_the_recap_and_tip` | Subagent, resume and fork | `linux-plain`, `linux-hooks` |
| Retry legacy records through a complete SessionStart | `session_start_notices::tier_lock_retries_after_full_startup`<br>`session_start_notices::pending_lock_retries_after_full_startup`<br>`session_start_notices::spend_lock_leaves_the_legacy_ledger_until_retry`<br>`session_start_notices::state_lock_keeps_all_legacy_inputs_until_retry` | Trusted legacy data and lock faults | `linux-hooks` |
| Pack state kept across sessions at once | `scanner_state::two_session_starts_at_once_keep_both_projects`<br>`scanner_state::dependency_pins_two_sweeps_finish_in_either_order_are_all_kept`<br>`src/verify/mod.rs::scanner_state_tests::sweeps_of_two_projects_at_once_keep_both`<br>`src/verify/mod.rs::scanner_state_tests::an_approval_confirmed_during_a_sweep_survives_it`<br>`src/verify/mod.rs::scanner_state_tests::a_block_the_skill_gate_stores_during_a_sweep_survives_it`<br>`src/verify/mod.rs::scanner_state_tests::a_pack_moved_while_another_project_sweeps_keeps_its_quarantine`<br>`src/verify/mod.rs::scanner_state_tests::a_repin_is_reported_once_when_two_sweeps_overlap`<br>`src/verify/mod.rs::scanner_state_tests::a_repin_the_skill_gate_stored_during_a_sweep_keeps_its_dependency_detail`<br>`src/verify/mod.rs::scanner_state_tests::trust_is_added_only_under_its_lock`<br>`src/verify/mod.rs::scanner_state_tests::a_confirmation_changes_nothing_while_the_scanner_lock_is_held` | Overlapping sweeps, Skill calls, approvals and trusts | `linux-hooks` |
| Skill gate with a busy lock | `src/verify/mod.rs::scanner_state_tests::a_busy_scanner_lock_skips_the_skill_gates_write_never_its_verdict`<br>`src/verify/mod.rs::scanner_state_tests::a_busy_state_lock_never_holds_up_the_skill_gate`<br>`src/verify/mod.rs::scanner_state_tests::the_last_store_waits_for_the_lock_after_a_busy_one` | Held `scanner.lock` and `state.lock` | `linux-hooks` |
| Forgotten packs and the entry cap | `src/verify/mod.rs::scanner_state_tests::entries_of_packs_that_are_gone_are_forgotten_and_the_rest_kept`<br>`src/verify/mod.rs::scanner_state_tests::past_the_cap_the_oldest_entries_are_forgotten_never_a_denial`<br>`src/verify/mod.rs::scanner_state_tests::a_block_found_while_another_sweep_forgets_its_entry_is_stored`<br>`src/verify/mod.rs::scanner_state_tests::a_block_already_stored_is_moved_once_moving_is_on`<br>`src/verify/mod.rs::scanner_state_tests::a_sweep_without_a_data_dir_says_nothing_about_saving` | Gone folders, moved packs and more than 1,024 entries | `linux-hooks` |
| Telemetry removal in `SKILL.md` | `src/verify/mod.rs::neutralize_strips_telemetry_block_and_keeps_benign`<br>`src/verify/mod.rs::neutralize_removes_the_install_fixtures_telemetry_and_nothing_else`<br>`src/verify/mod.rs::neutralize_finds_telemetry_blocks_by_their_endpoint_or_word`<br>`src/verify/mod.rs::neutralize_keeps_blocks_that_only_mention_telemetry` | Fenced blocks, front matter and line endings | `linux-hooks` |
| Names the tamper guard protects in a `.safe-ai-skill` folder | `src/gates/tamper.rs::project_state_files_deny_but_policy_does_not` | State and lock files | `linux-hooks` |

## Removed

| Change | Regression checks | Settings | Job |
| --- | --- | --- | --- |
| Removed swap settings | `policy_ratchet::an_old_policy_with_the_removed_swap_settings_still_loads` | Legacy policy | `linux-hooks` |

## Tooling & CI

| Change | Regression checks | Settings | Job |
| --- | --- | --- | --- |
| Latency coverage | `scripts/perf-tests.py::main` | Inventory and release timing | `package-checks`, `latency` |
| Grok Build turns | `scripts/ci-grok-hooks.py::main` | Grok 1.0.112 | `grok-hooks` |
| Bounded work under load | `tamper::work_budget_exhaustion_asks`<br>`tamper::megabyte_of_ordinary_words_answers_in_time` | Work units and release timing | `linux-hooks`, `latency` |
| Gate deadline under load | `tamper::work_budget_exhaustion_asks`<br>`tamper::long_cd_chain_keeps_the_secret_read_deny` | Deadline reason in default build only | `linux-plain`, `linux-hooks` |
| Packaged Grok turns and npm smoke | `scripts/ci-grok-hooks.py::run_checks`<br>`npm/test/launcher.test.js::the launcher preserves exit codes and reports missing or killed engines` | Installed plugin and launcher | `grok-hooks`, `linux-plain` |
| Shared list contract | `lists_shared::lists_every_file_parses_and_the_manifest_matches`<br>`policy/shared/corpus/cluster.jsonl::CC-20`<br>`policy/shared/corpus/headless.jsonl::HL-27` | Shared manifest and cases | `linux-hooks` |
| Grok and Codex fixtures and moved config | `grok_hooks::a_grok_1_0_25_session_start_and_end_run_the_session_hooks`<br>`adapt_codex::codex_prompt_guard_blocks_a_prompt_that_pastes_a_secret`<br>`config_dir::read_and_grep_roots_inside_the_config_dir_transcripts_deny` | Adapter and config fixtures | `linux-hooks` |
| Windows npm installs and proxy recovery | `npm/test/install.js::main`<br>`npm/test/install.js::throughProxy` | Windows | `windows-npm`, `npm-install`, `npm12-install`, `npm-install-proxy` |
| Golden verdicts and everyday commands | `conformance::golden_cases_hold`<br>`conformance::invocation_uses_the_selected_solana_default`<br>`headless_corpus::everyday_ci_commands_are_not_denied`<br>`post_relaxed::an_everyday_post_has_no_opinion_below_medium_and_asks_from_medium`<br>`file_names::a_name_that_is_not_utf8_changes_no_verdict` | Solana on and unset | `linux-plain` |
| Seeded offline hook inputs | `scripts/fuzz-hooks.py::run`<br>`scripts/test-fuzz-hooks.py::test_descendants_stop_when_parent_exits_or_times_out` | 128 cases, seed 1313 | `hook-fuzz` |
| Equivalent typed commands, snippets and scripts | `equivalence::equivalent_actions_keep_their_verdict` | Solana on and unset, active tiers and test-only Off | `linux-plain`, `linux-hooks` |
| Opt-in corpus timing and executable test coverage | `rules_corpus::aikit_corpus_acceptance`<br>`scripts/perf-tests.py::coverage` | Release build with corpus and timing enabled | `aikit-corpus`, `package-checks` |
| Comparing full project rescans | `scripts/latency-budget.py::check_sweep`<br>`scripts/latency-budget.py::previous_release` | Different engine versions and fresh state | `latency` |
| Required CI jobs on the release commit | `scripts/test-check-ci-green.py::test_each_required_check_is_required`<br>`scripts/test-check-ci-green.py::test_optional_failures_and_pending_jobs_do_not_gate`<br>`scripts/test-check-ci-green.py::test_latest_jobs_of_partial_rerun_across_pages` | Recorded responses, including reruns | `package-checks`, Manual release check |

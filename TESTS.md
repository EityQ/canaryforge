# Tests — canaryforge

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**53 tests total.**

## tests.test_artifacts.DecoyTests

- `test_config_embeds_token_and_url`
- `test_credentials_embeds_token_and_url`
- `test_decoys_without_url_have_no_url_line`
- `test_fake_secrets_differ_between_generations`
- `test_no_real_provider_key_formats`
- `test_render_unknown_kind_rejected`

## tests.test_artifacts.DnsTests

- `test_bad_domains_rejected`
- `test_hostname_shape`
- `test_token_label_within_dns_limits`

## tests.test_artifacts.UrlTests

- `test_bad_base_urls_rejected`
- `test_base_url_path_prefix_kept`
- `test_canary_url_shape`

## tests.test_cli.CliTests

- `test_bad_base_url_is_friendly_error`
- `test_check_json_quiet`
- `test_check_missing_log_is_friendly_error`
- `test_check_reports_trigger`
- `test_create_dns`
- `test_create_file_refuses_overwrite_without_force`
- `test_create_file_without_base_url_warns`
- `test_create_file_writes_decoy_and_registers`
- `test_create_url_registers_token`
- `test_create_without_type_is_usage_error`
- `test_help_has_examples`
- `test_list_empty_and_populated`
- `test_list_json`
- `test_no_command_is_usage_error`
- `test_port_out_of_range_is_usage_error_exit_2`
- `test_serve_end_to_end_with_max_hits`
- `test_unknown_flag_is_usage_error_exit_2`
- `test_version`

## tests.test_listener.ExtractTests

- `test_non_token_paths`
- `test_token_path`

## tests.test_listener.LiveListenerTests

- `test_log_lines_are_json`
- `test_post_hit_logged`
- `test_token_hit_is_logged_with_fields`
- `test_unknown_path_logged_without_token_and_same_response`

## tests.test_listener.LogParsingTests

- `test_append_and_parse_roundtrip`
- `test_malformed_lines_counted_and_skipped`

## tests.test_listener.SummarizeTests

- `test_no_hits_means_all_quiet`
- `test_triggered_quiet_and_unknown`

## tests.test_tokens.RegistryTests

- `test_corrupt_json_is_friendly_error`
- `test_duplicate_id_rejected`
- `test_entry_has_required_fields`
- `test_malformed_entry_is_friendly_error`
- `test_missing_file_is_empty_registry`
- `test_registry_saved_owner_only`
- `test_roundtrip`
- `test_unique_token_id_avoids_existing`
- `test_wrong_structure_is_friendly_error`

## tests.test_tokens.TokenIdTests

- `test_entropy_is_128_bits`
- `test_format_is_32_lowercase_hex`
- `test_ids_do_not_repeat_in_sample`
- `test_is_token_id_rejects_junk`

# SPDX-License-Identifier: BUSL-1.1
import pathlib,re,sys

# These exact integration tests invoke owned candidate CLIs or external tools.
# Product binaries exclude all of them. No production HTTP file is exempt.
# A build line that only integration builds satisfy, with one more tag or a choice of them.
INTEGRATION_ONLY = r'//go:build integration( && ([a-z_]+|\([a-z_]+( \|\| [a-z_]+)+\)))?\n'
SERVER_EXEC_TESTS={pathlib.Path('internal/server/configuration_manifest_integration_test.go'),pathlib.Path('internal/server/full_disk_integration_test.go'),pathlib.Path('internal/server/reasons_integration_test.go'),pathlib.Path('internal/server/rolling_upgrade_integration_test.go'),pathlib.Path('internal/server/tenant_export_integration_test.go'),pathlib.Path('internal/server/database_failover_integration_test.go'),pathlib.Path('internal/server/go_module_export_collect_integration_test.go'),pathlib.Path('internal/server/cargo_git_index_integration_test.go'),pathlib.Path('internal/server/puppet_restart_integration_test.go'),pathlib.Path('internal/server/gitlfs_public_host_integration_test.go'),pathlib.Path('internal/server/gitlfs_failover_integration_test.go'),pathlib.Path('internal/server/offline_upgrade_integration_test.go'),pathlib.Path('internal/server/scim_authentik_integration_test.go'),pathlib.Path('internal/server/gitlfs_locks_remote_integration_test.go'),pathlib.Path('internal/server/rubygems_signatures_integration_test.go'),pathlib.Path('internal/server/nuget_search_dotnet_integration_test.go'),pathlib.Path('internal/server/npm_clients_integration_test.go'),pathlib.Path('internal/server/p2_group_integration_test.go'),pathlib.Path('internal/server/cocoapods_trunk_integration_test.go'),pathlib.Path('internal/server/package_restart_integration_test.go'),pathlib.Path('internal/server/restart_formats_integration_test.go'),pathlib.Path('internal/server/nuget_mono_integration_test.go'),pathlib.Path('internal/server/chef_knife_integration_test.go'),pathlib.Path('internal/server/conda_client_integration_test.go'),pathlib.Path('internal/server/seaweedfs_integration_test.go'),pathlib.Path('internal/server/live_recovery_integration_test.go'),pathlib.Path('internal/server/artifactory_client_integration_test.go'),pathlib.Path('internal/server/p2_restart_integration_test.go'),pathlib.Path('internal/server/nuget_powershell_integration_test.go'),pathlib.Path('internal/server/pypi_clients_integration_test.go'),
                   pathlib.Path('internal/server/cli_pages_integration_test.go'),
                   pathlib.Path('internal/server/go_proxy_process_integration_test.go'),
                   pathlib.Path('internal/server/conformance_suite_integration_test.go'),
                   pathlib.Path('internal/server/source_rules_process_integration_test.go'),
                   pathlib.Path('internal/server/generic_process_integration_test.go'),
                   pathlib.Path('internal/server/downloads_process_integration_test.go'),
                   pathlib.Path('internal/server/operating_metrics_process_integration_test.go'),
                   pathlib.Path('internal/server/mcp_integration_test.go'),
                   pathlib.Path('internal/server/hex_governance_integration_test.go'),
                   pathlib.Path('internal/server/ml_integration_test.go'),
                   pathlib.Path('internal/server/ngc_integration_test.go'),
                   pathlib.Path('internal/server/native_recovery_integration_test.go'),
                   pathlib.Path('internal/server/ansible_encoding_integration_test.go'),
                   pathlib.Path('internal/server/npm_selectors_integration_test.go'),
                   pathlib.Path('internal/server/swift_registry_client_integration_test.go'),
                   pathlib.Path('internal/server/client_configuration_integration_test.go'),
                   pathlib.Path('internal/server/conda_proxy_integration_test.go'),
                   pathlib.Path('internal/server/conda_lifecycle_integration_test.go'),
                   pathlib.Path('internal/server/hosted_lifecycle_integration_test.go'),pathlib.Path('internal/server/foundation_lifecycle_integration_test.go'),pathlib.Path('internal/server/access_process_integration_test.go'),pathlib.Path('internal/server/package_selector_clients_integration_test.go'),pathlib.Path('internal/server/console_template_integration_test.go'),pathlib.Path('internal/server/npm_search_remote_integration_test.go'),pathlib.Path('internal/server/public_journey_integration_test.go'),pathlib.Path('internal/server/cargo_search_remote_integration_test.go'),pathlib.Path('internal/server/hosted_names_process_integration_test.go'),
                   pathlib.Path('internal/server/jetbrains_integration_test.go'),
                   pathlib.Path('internal/server/jetbrains_ide_integration_test.go'),
                   pathlib.Path('internal/server/vsix_client_integration_test.go'),
                   pathlib.Path('internal/server/agent_plugins_client_integration_test.go'),
                   pathlib.Path('internal/server/release_oci_integration_test.go'),
                   pathlib.Path('internal/server/release_packages_integration_test.go'),
                   pathlib.Path('internal/server/release_registries_integration_test.go'),
                   pathlib.Path('internal/server/release_huggingface_integration_test.go'),
                   pathlib.Path('internal/server/sbom_generation_integration_test.go'),
                   pathlib.Path('internal/server/maturity_upstream_integration_test.go'),
                   pathlib.Path('internal/server/provenance_integration_test.go'),
                   pathlib.Path('internal/server/workload_github_integration_test.go'),
                   pathlib.Path('internal/server/matrix_integration_test.go'),
                   pathlib.Path('internal/server/owner_teams_integration_test.go'),
                   pathlib.Path('internal/server/cas_reclaim_schedule_integration_test.go'),
                   pathlib.Path('internal/server/search_packages_integration_test.go'),
                   pathlib.Path('internal/server/maven_signatures_integration_test.go'),
                   pathlib.Path('internal/server/maven_restart_integration_test.go'),
                   pathlib.Path('internal/server/oci_restart_integration_test.go'),
                   pathlib.Path('internal/server/oci_selectors_integration_test.go'),
                   pathlib.Path('internal/server/oci_purge_integration_test.go'),
                   pathlib.Path('internal/server/pypi_selectors_integration_test.go'),
                   pathlib.Path('internal/server/conda_proxy_crash_integration_test.go'),
                   pathlib.Path('internal/server/staging_reclaim_process_integration_test.go'),
                   pathlib.Path('internal/server/generic_search_process_integration_test.go'),
                   pathlib.Path('internal/server/helm_process_integration_test.go'),
                   pathlib.Path('internal/server/helm_provenance_integration_test.go'),
                   pathlib.Path('internal/server/helm_proxy_integration_test.go'),
                   pathlib.Path('internal/server/swift_process_integration_test.go'),
                   pathlib.Path('internal/server/rubygems_process_integration_test.go'),
                   pathlib.Path('internal/server/terraform_process_integration_test.go'),pathlib.Path('internal/server/terraform_provider_process_integration_test.go'),
                   pathlib.Path('internal/server/gitlfs_process_integration_test.go'),
                   pathlib.Path('internal/server/gitlfs_proxy_integration_test.go'),
                   pathlib.Path('internal/server/replication_pull_integration_test.go'),
                   pathlib.Path('internal/server/replication_maven_integration_test.go'),
                   pathlib.Path('internal/server/replication_gitlfs_integration_test.go'),
                   pathlib.Path('internal/server/replication_luarocks_integration_test.go'),
                   pathlib.Path('internal/server/replication_helm_integration_test.go'),
                   pathlib.Path('internal/server/replication_rubygems_integration_test.go'),
                   pathlib.Path('internal/server/replication_ansible_integration_test.go'),
                   pathlib.Path('internal/server/replication_pub_integration_test.go'),
                   pathlib.Path('internal/server/replication_terraform_integration_test.go'),
                   pathlib.Path('internal/server/replication_conan_integration_test.go'),
                   pathlib.Path('internal/server/replication_push_integration_test.go'),
                   pathlib.Path('internal/server/replication_swift_integration_test.go'),
                   pathlib.Path('internal/server/replication_huggingface_integration_test.go'),
                   pathlib.Path('internal/server/replication_cargo_integration_test.go'),
                   pathlib.Path('internal/server/replication_npm_integration_test.go'),
                   pathlib.Path('internal/server/replication_pypi_integration_test.go'),
                   pathlib.Path('internal/server/replication_oci_integration_test.go'),
                   pathlib.Path('internal/server/search_pub_ansible_integration_test.go'),
                   pathlib.Path('internal/server/replication_composer_integration_test.go'),
                   pathlib.Path('internal/server/replication_go_integration_test.go'),
                   pathlib.Path('internal/server/replication_nuget_integration_test.go'),
                   pathlib.Path('internal/server/replication_cran_integration_test.go'),
                   pathlib.Path('internal/server/replication_push_tags_integration_test.go'),
                   pathlib.Path('internal/server/go_lifecycle_integration_test.go'),
                   pathlib.Path('internal/server/go_search_integration_test.go'),
                   pathlib.Path('internal/server/composer_authorization_integration_test.go'),
                   pathlib.Path('internal/server/composer_proxy_integration_test.go'),
                   pathlib.Path('internal/server/replication_loop_integration_test.go'),
                   pathlib.Path('internal/server/replication_conflict_integration_test.go'),
                   pathlib.Path('internal/server/huggingface_proxy_integration_test.go'),
                   pathlib.Path('internal/server/huggingface_group_integration_test.go'),
                   pathlib.Path('internal/server/bazel_integration_test.go'),
                   pathlib.Path('internal/server/bazel_governance_integration_test.go'),
                   pathlib.Path('internal/server/puppet_integration_test.go'),
                   pathlib.Path('internal/server/puppet_governance_integration_test.go'),
                   pathlib.Path('internal/server/chef_integration_test.go'),
                   pathlib.Path('internal/server/chef_governance_integration_test.go'),
                   pathlib.Path('internal/server/quota_integration_test.go'),
                   pathlib.Path('internal/server/search_integration_test.go'),
                   pathlib.Path('internal/server/labels_integration_test.go'),
                   pathlib.Path('internal/server/owners_integration_test.go'),
                   pathlib.Path('internal/server/archive_integration_test.go'),
                   pathlib.Path('internal/server/selectors_integration_test.go'),
                   pathlib.Path('internal/server/templates_integration_test.go'),
                   pathlib.Path('internal/server/releases_integration_test.go'),
                   pathlib.Path('internal/server/builds_integration_test.go'),
                   pathlib.Path('internal/server/release_evidence_integration_test.go'),
                   pathlib.Path('internal/server/workload_integration_test.go'),
                   pathlib.Path('internal/server/cosign_integration_test.go'),
                   pathlib.Path('internal/server/sbom_integration_test.go'),
                   pathlib.Path('internal/server/assessment_integration_test.go'),
                   pathlib.Path('internal/server/secrets_integration_test.go'),
                   pathlib.Path('internal/server/cocoapods_integration_test.go'),
                   pathlib.Path('internal/server/migrate_nexus_integration_test.go'),
                   pathlib.Path('internal/server/directory_integration_test.go'),
                   pathlib.Path('internal/server/emergency_integration_test.go'),
                   pathlib.Path('internal/server/distribution_integration_test.go'),
                   pathlib.Path('internal/server/offline_install_integration_test.go'),
                   pathlib.Path('internal/server/projections_integration_test.go'),
                   pathlib.Path('internal/server/scim_integration_test.go'),
                   pathlib.Path('internal/server/rpm_integration_test.go'),
                   pathlib.Path('internal/server/apt_governance_integration_test.go'),
                   pathlib.Path('internal/server/apk_integration_test.go'),
                   pathlib.Path('internal/server/opkg_integration_test.go'),
                   pathlib.Path('internal/server/vagrant_integration_test.go'),
                   pathlib.Path('internal/server/nix_integration_test.go'),
                   pathlib.Path('internal/server/chef_proxy_integration_test.go'),
                   pathlib.Path('internal/server/object_store_integration_test.go'),
                   pathlib.Path('internal/server/gc_safety_integration_test.go'),
                   pathlib.Path('internal/server/migrate_artifactory_integration_test.go'),
                   pathlib.Path('internal/server/migrate_pulp_integration_test.go'),
                   pathlib.Path('internal/server/oidc_integration_test.go'),
                   pathlib.Path('internal/server/reachability_integration_test.go'),
                   pathlib.Path('internal/server/scan_corpus_integration_test.go'),
                   pathlib.Path('internal/server/code_analysis_integration_test.go'),
                   pathlib.Path('internal/server/passkey_integration_test.go'),
                   pathlib.Path('internal/server/saml_integration_test.go'),
                   pathlib.Path('internal/server/oidc_keycloak_integration_test.go'),
                   pathlib.Path('internal/server/npm_signatures_integration_test.go'),
                   pathlib.Path('internal/server/purge_schedule_integration_test.go'),
                   pathlib.Path('internal/server/cosign_certificate_integration_test.go'),
                   pathlib.Path('internal/server/cosign_legacy_integration_test.go'),
                   pathlib.Path('internal/server/hex_integration_test.go'),
                   pathlib.Path('internal/server/cluster_process_integration_test.go'),
                   pathlib.Path('internal/server/edge_integration_test.go'),
                   pathlib.Path('internal/server/p2_integration_test.go'),
                   pathlib.Path('internal/server/migrate_harbor_integration_test.go'),
                   pathlib.Path('internal/server/bower_integration_test.go'),
                   pathlib.Path('internal/server/vcs_integration_test.go'),
                   pathlib.Path('internal/server/replication_installations_integration_test.go'),
                   pathlib.Path('internal/server/retention_clients_integration_test.go'),
                   pathlib.Path('internal/server/revocation_clients_integration_test.go'),
                   pathlib.Path('internal/server/purge_integration_test.go'),
                   pathlib.Path('internal/server/migrate_nexus_formats_integration_test.go'),
                   pathlib.Path('internal/server/skills_integration_test.go'),
                   pathlib.Path('internal/server/replication_skills_integration_test.go'),
                   pathlib.Path('internal/server/skills_process_integration_test.go'),
                   pathlib.Path('internal/server/rubygems_restart_integration_test.go'),
                   pathlib.Path('internal/server/luarocks_restart_integration_test.go'),
                   pathlib.Path('internal/server/conan_restart_integration_test.go'),
                   pathlib.Path('internal/server/ansible_restart_integration_test.go'),
                   pathlib.Path('internal/server/huggingface_restart_integration_test.go'),
                   pathlib.Path('internal/server/pub_restart_integration_test.go'),
                   pathlib.Path('internal/server/vcs_restart_integration_test.go'),
                   pathlib.Path('internal/server/bower_restart_integration_test.go'),
                   pathlib.Path('internal/server/replication_rubygems_group_integration_test.go'),
                   pathlib.Path('internal/server/conda_restart_integration_test.go'),
                   pathlib.Path('internal/server/gitlfs_restart_integration_test.go'),
                   pathlib.Path('internal/server/cargo_restart_integration_test.go'),
                   pathlib.Path('internal/server/terraform_restart_integration_test.go'),
                   pathlib.Path('internal/server/swift_restart_integration_test.go'),
                   pathlib.Path('internal/server/conan_search_integration_test.go'),
                   pathlib.Path('internal/server/pub_process_integration_test.go'),
                   pathlib.Path('internal/server/pub_proxy_integration_test.go'),
                   pathlib.Path('internal/server/ansible_proxy_integration_test.go'),
                   pathlib.Path('internal/server/rubygems_proxy_integration_test.go'),
                   pathlib.Path('internal/server/rubygems_group_integration_test.go'),
                   pathlib.Path('internal/server/ansible_group_integration_test.go'),
                   pathlib.Path('internal/server/pub_group_integration_test.go'),
                   pathlib.Path('internal/server/swift_group_integration_test.go'),
                   pathlib.Path('internal/server/swift_proxy_integration_test.go'),
                   pathlib.Path('internal/server/swift_signing_integration_test.go'),
                   pathlib.Path('internal/server/conan_metadata_integration_test.go'),
                   pathlib.Path('internal/server/conan_concurrency_integration_test.go'),
                   pathlib.Path('internal/server/pub_flutter_integration_test.go'),
                   pathlib.Path('internal/server/luarocks_process_integration_test.go'),
                   pathlib.Path('internal/server/luarocks_group_integration_test.go'),
                   pathlib.Path('internal/server/luarocks_proxy_integration_test.go'),
                   pathlib.Path('internal/server/luarocks_signatures_integration_test.go'),
                   pathlib.Path('internal/server/conan_process_integration_test.go'),
                   pathlib.Path('internal/server/conan_group_integration_test.go'),
                   pathlib.Path('internal/server/conan_proxy_integration_test.go'),
                   pathlib.Path('internal/server/terraform_group_integration_test.go'),
                   pathlib.Path('internal/server/terraform_proxy_integration_test.go'),
                   pathlib.Path('internal/server/terraform_git_modules_integration_test.go'),
                   pathlib.Path('internal/server/notation_timestamp_integration_test.go'),
                   pathlib.Path('internal/server/nix_retention_integration_test.go'),
                   pathlib.Path('internal/server/ansible_process_integration_test.go'),
                   pathlib.Path('internal/server/ansible_role_process_integration_test.go'),
                   pathlib.Path('internal/server/ansible_public_proxy_integration_test.go'),
                   pathlib.Path('internal/server/pub_public_proxy_integration_test.go'),
                   pathlib.Path('internal/server/helm_public_proxy_integration_test.go'),
                   pathlib.Path('internal/server/huggingface_process_integration_test.go'),
                   pathlib.Path('internal/server/credential_process_integration_test.go')}
TENANT_TABLES=['tenants','repositories','artifacts','events','mutations','jobs','uploads','tags','repository_grants','retrievals','content_decisions','npm_tags','npm_sources','native_sources','python_yanks','queue_policies','event_projections','integrity_observations','upload_parts','sweep_items','inventory_entries','inventory_observations','bootstrap_receipts','artifact_lifecycle','repository_lifecycle','repository_configurations','integrity_schedules','integrity_schedule_revisions','integrity_schedule_runs','retention_policies','retention_revisions','retention_runs','retention_items','retention_observations','retention_schedules','retention_schedule_revisions','retention_schedule_runs','artifact_hold_cases','hold_matters','hold_matter_members','hold_matter_operations','hold_matter_targets','hold_matter_outcomes','go_checksum_checkpoint_revisions','go_checksum_checkpoints','go_module_checksum_receipts','replication_state','replication_entries','replication_conflicts','repository_labels','artifact_properties','repository_owners','repository_path_grants','repository_templates','release_stages','releases','release_approvals','release_promotions','release_stage_current','builds','build_artifacts','workload_trust_policies','artifact_sboms','intelligence_feeds','intelligence_snapshots','artifact_scans','vulnerability_waivers','artifact_vex','ldap_directories','emergency_access','release_bundle_signatures','release_distributions','scim_resources','scim_role_mappings','oidc_providers','passkeys','saml_providers','purge_schedules','workload_credentials','repository_owner_teams','cas_reclaim_schedules','release_closure_objects','tier_schedules','download_records','artifact_downloads','download_recording']

# Every Go module and npm lock file is scanned for known vulnerabilities in CI
# and followed by Dependabot (GOAL section 18). The Terraform provider's gRPC
# library went unscanned until 2026-12-24.
def unscanned_dependencies(workspace):
 ci,updates=workspace/'.github/workflows/ci.yml',workspace/'.github/dependabot.yml'
 if not ci.exists(): return []
 scans={kind:set(' '.join(re.findall(r'for '+name+r' in ([^;]+);',ci.read_text())).split()) for kind,name in (('gomod','module'),('npm','directory'))}
 followed={kind:{d.strip('/') or '.' for d in re.findall(r'package-ecosystem: '+kind+r'\n\s+directory: (\S+)',updates.read_text())} for kind in scans}
 errors=[]
 for kind,name in (('gomod','go.mod'),('npm','package-lock.json')):
  for p in sorted({q for root in ('','web','cmd','pkg','internal','integrations','scripts') for q in ((workspace/root).rglob(name) if root else (workspace).glob(name))}):
   directory=p.parent.relative_to(workspace)
   if {'node_modules','testdata'}&set(directory.parts): continue
   if directory.as_posix() not in scans[kind]: errors.append(f'{directory/name}: not scanned for known vulnerabilities in ci.yml')
   if directory.as_posix() not in followed[kind]: errors.append(f'{directory/name}: not followed by Dependabot')
 return errors

def unordered_json(text):
 """Whether a file that imports encoding/json/v2 writes maps in random order.

 The order goes into digests, ETags and the addresses that are made of them.
 """
 name=re.search(r'(?:import )?(\w+)? ?"encoding/json/v2"',text)[1] or 'json'
 for call in re.finditer(r'\b'+name+r'\.Marshal(?:Write|Encode)?\(',text):
  depth=1;end=call.end()
  while depth and end<len(text):
   depth+={'(':1,')':-1}.get(text[end],0);end+=1
  if 'Deterministic(true)' not in text[call.end():end]: return True
 return False


# React runs a state updater when it draws, which can be after it has put the former
# value back into a field. An updater that reads the event then loses the change
# (DEFECT.0304), and only on a slow machine.
def late_event_reads(text):
 found=[]
 for call in re.finditer(r'\b(?:set[A-Z]|update)\w*\((?:[\w.]+(?:\([^()]*\))?,)*\(?([\w, ]+)\)?=>',text):
  start=text.index('(',call.start());depth=0
  for end in range(start,len(text)):
   depth+={'(':1,')':-1}.get(text[end],0)
   if depth==0:break
  body=text[call.end():end]
  if re.search(r'\be(?:vent)?\.(?:target|currentTarget)\b',body) and not re.search(r'\be(?:vent)?\b',call.group(1)): found.append(text.count('\n',0,call.start())+1)
 return found

def architecture_errors(workspace=pathlib.Path('.')):
 errors=[]
 # Client SDKs and protocol integrations use the MPL-2.0 client model and ship
 # its text (GOAL section 3); core never imports them.
 for p in sorted((workspace / 'integrations').rglob('*.go')) if (workspace / 'integrations').exists() else []:
  if 'SPDX-License-Identifier: MPL-2.0' not in p.read_text(): errors.append(f'{p.relative_to(workspace)}: integration code must carry MPL-2.0')
 for p in sorted((workspace / 'integrations').rglob('*.py')) if (workspace / 'integrations').exists() else []:
  if 'SPDX-License-Identifier: MPL-2.0' not in p.read_text(): errors.append(f'{p.relative_to(workspace)}: integration code must carry MPL-2.0')
 for directory in sorted((workspace / 'integrations').iterdir()) if (workspace / 'integrations').exists() else []:
  if directory.is_dir() and not (directory / 'LICENSE').exists(): errors.append(f'{directory.relative_to(workspace)}: missing the MPL-2.0 LICENSE text')
 # Client SDKs under pkg/ are MPL-2.0, ship its text and stand alone: they
 # never import core packages, so their closure stays MPL-2.0.
 for directory in sorted((workspace / 'pkg').iterdir()) if (workspace / 'pkg').exists() else []:
  if directory.is_dir() and not (directory / 'LICENSE').exists(): errors.append(f'{directory.relative_to(workspace)}: missing the MPL-2.0 LICENSE text')
 for root in ('internal','cmd','api','pkg'):
  for p in (workspace / root).rglob('*.go'):
   p=p.relative_to(workspace)
   text=(workspace / p).read_text()
   if root!='pkg' and 'SPDX-License-Identifier: BUSL-1.1' not in text: errors.append(f'{p}: missing license identifier')
   if root=='pkg' and 'SPDX-License-Identifier: MPL-2.0' not in text: errors.append(f'{p}: client SDK code must carry MPL-2.0')
   if root=='pkg' and re.search(r'"ctlplne\.dev/cratectl/(?:internal|cmd)(?:/|")',text): errors.append(f'{p}: client SDK code imports core')
   if p.parent!=pathlib.Path('internal/crypto') and re.search(r'"(?:crypto/[^\"]+|hash/[^\"]+)"',text): errors.append(f'{p}: crypto outside boundary')
   if re.search(r'"[^\"]*/ee(?:/|\")',text): errors.append(f'{p}: core imports ee')
   if '"encoding/json/v2"' in text and not p.name.endswith('_test.go') and unordered_json(text): errors.append(f'{p}: JSON written without a fixed order; use Deterministic(true)')
   if p.parent==pathlib.Path('internal/server') and re.search(r'"os/exec"',text) and not (p in SERVER_EXEC_TESTS and re.match(INTEGRATION_ONLY,text)):errors.append(f'{p}: registry HTTP process may not invoke package/build execution')
 # Fuzz every parser that untrusted input reaches (GOAL section 18).
 for directory in sorted((workspace / 'internal').iterdir()) if (workspace / 'internal').exists() else []:
  sources=[p for p in directory.glob('*.go') if not p.name.endswith('_test.go')]
  if any(re.search(r'^func (?:Parse|Inspect|Decode)\w*\(',p.read_text(),re.M) for p in sources) and not any(re.search(r'^func Fuzz\w+\(',p.read_text(),re.M) for p in directory.glob('*_test.go')):
   errors.append(f'{directory.relative_to(workspace)}: parses input without a fuzz target')
 # Whoever uses a keyboard must be able to reach what scrolls. Whether a table does
 # depends on the fonts, so a browser on one system can miss it.
 for p in sorted((workspace / 'web/src').rglob('*.tsx')) if (workspace / 'web/src').exists() else []:
  for tag in re.findall(r'<div className="table-wrap"[^>]*>',p.read_text()):
   if not all(part in tag for part in ['role="region"','aria-label=','tabIndex={0}']): errors.append(f'{p.relative_to(workspace)}: a table that can scroll needs role="region", a label and tabIndex={{0}}')
  for line in late_event_reads(p.read_text()): errors.append(f'{p.relative_to(workspace)}:{line}: a state updater reads the event; read the value first, because React may have put the former one back')
 errors+=unscanned_dependencies(workspace)
 for table in TENANT_TABLES:
  if f'"{table}"' not in (workspace / 'internal/store/store.go').read_text():errors.append(f'{table}: missing forced RLS migration')
 return errors

if __name__=='__main__':
 errors=architecture_errors()
 if errors:print('\n'.join(errors));sys.exit(1)
 print('PASS: crypto imports, core-only dependency boundary, license IDs and tenant-table RLS declarations')

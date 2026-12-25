// The per-agent MCP tool profiles (Orca item orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR,
// the 0sec/Strix port, row 1 of docs/0sec-strix-port.md).
//
// The six rows of webfold-ai/0security's config/agent-profiles.v1.json as THIS
// repository's policy of record: one permit per profile, the tool list as the
// policy's own text, and Cedar's default deny behind all of it - a profile with
// no permit for a tool cannot call it, an unknown profile matches nothing.
//
// Shape (the telos-gate request): principal Margin::Agent::"agent-{profile}",
// action Action::"invoke", resource Margin::Capability with
// resource.name == "mcp.tool.{server}.{tool}". The 0sec consumer names the same
// tool `mcp__<server>__<tool>`; the mapping is 1:1.
//
// Cedar 4 set membership: a string is tested against the list with
// `.contains(...)`, not `in` (`in` checks the entity hierarchy; Cedar's own
// error names this).
//
// THIS FILE IS THE ONE DEFINITION. webfold-ai/0security consumes it (slice P2 of
// the port plan): that repository pins a byte-identical copy at
// config/telos/agent_profiles.cedar and RENDERS its config/agent-profiles.v1.json
// from it (`pnpm profiles:render --write`; a staleness test re-renders and compares
// byte for byte, and its console refuses at load a profile file that differs from
// the set). telos-policy/tests/fixtures/agent-profiles.v1.json is that generated
// file, pinned here as the drift fixture: the drift test
// `agent_profiles::the_policy_matches_the_pinned_profile_file` fails on any
// difference in either direction, so its role is "the consumer was regenerated".
// To change a row: edit this file, re-pin the 0security copy, regenerate there,
// copy the generated file over the fixture, and review both diffs together.
//
// Default deny: there is deliberately no permit-all and no wildcard. The one
// forbid below keeps the destructive memory tool out even if a future grant
// names it.

// profile console: the wf-0security console deployment row: every granted surface (94 tools)
permit (
  principal == Margin::Agent::"agent-console",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.nexus.list_projects",
    "mcp.tool.nexus.list_tasks",
    "mcp.tool.nexus.get_task",
    "mcp.tool.operately.get_current_company",
    "mcp.tool.operately.get_me",
    "mcp.tool.operately.list_people",
    "mcp.tool.operately.get_person",
    "mcp.tool.operately.list_spaces",
    "mcp.tool.operately.get_space",
    "mcp.tool.operately.list_projects",
    "mcp.tool.operately.get_project",
    "mcp.tool.operately.get_milestone",
    "mcp.tool.operately.list_milestone_tasks",
    "mcp.tool.operately.list_project_discussions",
    "mcp.tool.operately.get_project_discussion",
    "mcp.tool.operately.list_project_check_ins",
    "mcp.tool.operately.get_project_check_in",
    "mcp.tool.operately.list_goals",
    "mcp.tool.operately.list_project_contributors",
    "mcp.tool.operately.list_goal_discussions",
    "mcp.tool.operately.list_goal_check_ins",
    "mcp.tool.operately.get_goal",
    "mcp.tool.operately.get_goal_check_in",
    "mcp.tool.operately.list_tasks",
    "mcp.tool.operately.get_task",
    "mcp.tool.operately.list_space_discussions",
    "mcp.tool.operately.list_task_statuses",
    "mcp.tool.operately.get_space_discussion",
    "mcp.tool.operately.search",
    "mcp.tool.operately.search_full_text",
    "mcp.tool.operately.list_docs_and_files",
    "mcp.tool.operately.get_document",
    "mcp.tool.operately.get_file",
    "mcp.tool.operately.get_link",
    "mcp.tool.operately.search_docs_and_files",
    "mcp.tool.operately.list_document_versions",
    "mcp.tool.operately.get_document_version",
    "mcp.tool.operately.fetch",
    "mcp.tool.operately.list_project_templates",
    "mcp.tool.operately.get_project_template",
    "mcp.tool.operately.get_project_template_discussion",
    "mcp.tool.operately.list_project_template_comments",
    "mcp.tool.operately.create_task",
    "mcp.tool.operately.update_task_name",
    "mcp.tool.operately.update_task_description",
    "mcp.tool.operately.update_task_status",
    "mcp.tool.operately.update_task_due_date",
    "mcp.tool.operately.update_task_assignee",
    "mcp.tool.operately.update_task_milestone",
    "mcp.tool.operately.create_comment",
    "mcp.tool.operately.create_project_check_in",
    "mcp.tool.operately.create_goal_check_in",
    "mcp.tool.telos-bridge.memory_recall",
    "mcp.tool.telos-bridge.memory_record",
    "mcp.tool.telos-bridge.policy_check",
    "mcp.tool.telos-bridge.receipt_list",
    "mcp.tool.telos-bridge.orca_status",
    "mcp.tool.pangolin.pangolin_orgs",
    "mcp.tool.pangolin.pangolin_resources",
    "mcp.tool.pangolin.pangolin_roles",
    "mcp.tool.pangolin.pangolin_sites",
    "mcp.tool.pangolin.pangolin_targets",
    "mcp.tool.pangolin.pangolin_users",
    "mcp.tool.netbird.get_account",
    "mcp.tool.netbird.get_current_user",
    "mcp.tool.netbird.get_dns_record",
    "mcp.tool.netbird.get_dns_settings",
    "mcp.tool.netbird.get_dns_zone",
    "mcp.tool.netbird.get_group",
    "mcp.tool.netbird.get_nameserver_group",
    "mcp.tool.netbird.get_network",
    "mcp.tool.netbird.get_network_resource",
    "mcp.tool.netbird.get_network_router",
    "mcp.tool.netbird.get_peer",
    "mcp.tool.netbird.get_policy",
    "mcp.tool.netbird.get_posture_check",
    "mcp.tool.netbird.get_route",
    "mcp.tool.netbird.list_accessible_peers",
    "mcp.tool.netbird.list_all_network_routers",
    "mcp.tool.netbird.list_audit_events",
    "mcp.tool.netbird.list_countries",
    "mcp.tool.netbird.list_country_cities",
    "mcp.tool.netbird.list_dns_records",
    "mcp.tool.netbird.list_dns_zones",
    "mcp.tool.netbird.list_groups",
    "mcp.tool.netbird.list_nameserver_groups",
    "mcp.tool.netbird.list_network_resources",
    "mcp.tool.netbird.list_network_routers",
    "mcp.tool.netbird.list_networks",
    "mcp.tool.netbird.list_peers",
    "mcp.tool.netbird.list_policies",
    "mcp.tool.netbird.list_posture_checks",
    "mcp.tool.netbird.list_routes",
    "mcp.tool.netbird.list_users"
  ].contains(resource.name)
};

// profile code: the code agent: the repo and the tracker read (42 tools)
permit (
  principal == Margin::Agent::"agent-code",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.nexus.list_projects",
    "mcp.tool.nexus.list_tasks",
    "mcp.tool.nexus.get_task",
    "mcp.tool.operately.get_current_company",
    "mcp.tool.operately.get_me",
    "mcp.tool.operately.list_people",
    "mcp.tool.operately.get_person",
    "mcp.tool.operately.list_spaces",
    "mcp.tool.operately.get_space",
    "mcp.tool.operately.list_projects",
    "mcp.tool.operately.get_project",
    "mcp.tool.operately.get_milestone",
    "mcp.tool.operately.list_milestone_tasks",
    "mcp.tool.operately.list_project_discussions",
    "mcp.tool.operately.get_project_discussion",
    "mcp.tool.operately.list_project_check_ins",
    "mcp.tool.operately.get_project_check_in",
    "mcp.tool.operately.list_goals",
    "mcp.tool.operately.list_project_contributors",
    "mcp.tool.operately.list_goal_discussions",
    "mcp.tool.operately.list_goal_check_ins",
    "mcp.tool.operately.get_goal",
    "mcp.tool.operately.get_goal_check_in",
    "mcp.tool.operately.list_tasks",
    "mcp.tool.operately.get_task",
    "mcp.tool.operately.list_space_discussions",
    "mcp.tool.operately.list_task_statuses",
    "mcp.tool.operately.get_space_discussion",
    "mcp.tool.operately.search",
    "mcp.tool.operately.search_full_text",
    "mcp.tool.operately.list_docs_and_files",
    "mcp.tool.operately.get_document",
    "mcp.tool.operately.get_file",
    "mcp.tool.operately.get_link",
    "mcp.tool.operately.search_docs_and_files",
    "mcp.tool.operately.list_document_versions",
    "mcp.tool.operately.get_document_version",
    "mcp.tool.operately.fetch",
    "mcp.tool.operately.list_project_templates",
    "mcp.tool.operately.get_project_template",
    "mcp.tool.operately.get_project_template_discussion",
    "mcp.tool.operately.list_project_template_comments"
  ].contains(resource.name)
};

// profile security: the security/pentest agent: estate reads and the policy surface (39 tools)
permit (
  principal == Margin::Agent::"agent-security",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.pangolin.pangolin_orgs",
    "mcp.tool.pangolin.pangolin_resources",
    "mcp.tool.pangolin.pangolin_roles",
    "mcp.tool.pangolin.pangolin_sites",
    "mcp.tool.pangolin.pangolin_targets",
    "mcp.tool.pangolin.pangolin_users",
    "mcp.tool.netbird.get_account",
    "mcp.tool.netbird.get_current_user",
    "mcp.tool.netbird.get_dns_record",
    "mcp.tool.netbird.get_dns_settings",
    "mcp.tool.netbird.get_dns_zone",
    "mcp.tool.netbird.get_group",
    "mcp.tool.netbird.get_nameserver_group",
    "mcp.tool.netbird.get_network",
    "mcp.tool.netbird.get_network_resource",
    "mcp.tool.netbird.get_network_router",
    "mcp.tool.netbird.get_peer",
    "mcp.tool.netbird.get_policy",
    "mcp.tool.netbird.get_posture_check",
    "mcp.tool.netbird.get_route",
    "mcp.tool.netbird.list_accessible_peers",
    "mcp.tool.netbird.list_all_network_routers",
    "mcp.tool.netbird.list_audit_events",
    "mcp.tool.netbird.list_countries",
    "mcp.tool.netbird.list_country_cities",
    "mcp.tool.netbird.list_dns_records",
    "mcp.tool.netbird.list_dns_zones",
    "mcp.tool.netbird.list_groups",
    "mcp.tool.netbird.list_nameserver_groups",
    "mcp.tool.netbird.list_network_resources",
    "mcp.tool.netbird.list_network_routers",
    "mcp.tool.netbird.list_networks",
    "mcp.tool.netbird.list_peers",
    "mcp.tool.netbird.list_policies",
    "mcp.tool.netbird.list_posture_checks",
    "mcp.tool.netbird.list_routes",
    "mcp.tool.netbird.list_users",
    "mcp.tool.telos-bridge.policy_check",
    "mcp.tool.telos-bridge.receipt_list"
  ].contains(resource.name)
};

// profile discovery: the discovery agent: estate reads only (37 tools)
permit (
  principal == Margin::Agent::"agent-discovery",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.pangolin.pangolin_orgs",
    "mcp.tool.pangolin.pangolin_resources",
    "mcp.tool.pangolin.pangolin_roles",
    "mcp.tool.pangolin.pangolin_sites",
    "mcp.tool.pangolin.pangolin_targets",
    "mcp.tool.pangolin.pangolin_users",
    "mcp.tool.netbird.get_account",
    "mcp.tool.netbird.get_current_user",
    "mcp.tool.netbird.get_dns_record",
    "mcp.tool.netbird.get_dns_settings",
    "mcp.tool.netbird.get_dns_zone",
    "mcp.tool.netbird.get_group",
    "mcp.tool.netbird.get_nameserver_group",
    "mcp.tool.netbird.get_network",
    "mcp.tool.netbird.get_network_resource",
    "mcp.tool.netbird.get_network_router",
    "mcp.tool.netbird.get_peer",
    "mcp.tool.netbird.get_policy",
    "mcp.tool.netbird.get_posture_check",
    "mcp.tool.netbird.get_route",
    "mcp.tool.netbird.list_accessible_peers",
    "mcp.tool.netbird.list_all_network_routers",
    "mcp.tool.netbird.list_audit_events",
    "mcp.tool.netbird.list_countries",
    "mcp.tool.netbird.list_country_cities",
    "mcp.tool.netbird.list_dns_records",
    "mcp.tool.netbird.list_dns_zones",
    "mcp.tool.netbird.list_groups",
    "mcp.tool.netbird.list_nameserver_groups",
    "mcp.tool.netbird.list_network_resources",
    "mcp.tool.netbird.list_network_routers",
    "mcp.tool.netbird.list_networks",
    "mcp.tool.netbird.list_peers",
    "mcp.tool.netbird.list_policies",
    "mcp.tool.netbird.list_posture_checks",
    "mcp.tool.netbird.list_routes",
    "mcp.tool.netbird.list_users"
  ].contains(resource.name)
};

// profile verify: the verify agent: tracker reads and the policy surface (41 tools)
permit (
  principal == Margin::Agent::"agent-verify",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.operately.get_current_company",
    "mcp.tool.operately.get_me",
    "mcp.tool.operately.list_people",
    "mcp.tool.operately.get_person",
    "mcp.tool.operately.list_spaces",
    "mcp.tool.operately.get_space",
    "mcp.tool.operately.list_projects",
    "mcp.tool.operately.get_project",
    "mcp.tool.operately.get_milestone",
    "mcp.tool.operately.list_milestone_tasks",
    "mcp.tool.operately.list_project_discussions",
    "mcp.tool.operately.get_project_discussion",
    "mcp.tool.operately.list_project_check_ins",
    "mcp.tool.operately.get_project_check_in",
    "mcp.tool.operately.list_goals",
    "mcp.tool.operately.list_project_contributors",
    "mcp.tool.operately.list_goal_discussions",
    "mcp.tool.operately.list_goal_check_ins",
    "mcp.tool.operately.get_goal",
    "mcp.tool.operately.get_goal_check_in",
    "mcp.tool.operately.list_tasks",
    "mcp.tool.operately.get_task",
    "mcp.tool.operately.list_space_discussions",
    "mcp.tool.operately.list_task_statuses",
    "mcp.tool.operately.get_space_discussion",
    "mcp.tool.operately.search",
    "mcp.tool.operately.search_full_text",
    "mcp.tool.operately.list_docs_and_files",
    "mcp.tool.operately.get_document",
    "mcp.tool.operately.get_file",
    "mcp.tool.operately.get_link",
    "mcp.tool.operately.search_docs_and_files",
    "mcp.tool.operately.list_document_versions",
    "mcp.tool.operately.get_document_version",
    "mcp.tool.operately.fetch",
    "mcp.tool.operately.list_project_templates",
    "mcp.tool.operately.get_project_template",
    "mcp.tool.operately.get_project_template_discussion",
    "mcp.tool.operately.list_project_template_comments",
    "mcp.tool.telos-bridge.policy_check",
    "mcp.tool.telos-bridge.receipt_list"
  ].contains(resource.name)
};

// profile report: the report agent: tracker reads and writes plus the policy surface (51 tools)
permit (
  principal == Margin::Agent::"agent-report",
  action == Action::"invoke",
  resource is Margin::Capability
)
when {
  [
    "mcp.tool.operately.get_current_company",
    "mcp.tool.operately.get_me",
    "mcp.tool.operately.list_people",
    "mcp.tool.operately.get_person",
    "mcp.tool.operately.list_spaces",
    "mcp.tool.operately.get_space",
    "mcp.tool.operately.list_projects",
    "mcp.tool.operately.get_project",
    "mcp.tool.operately.get_milestone",
    "mcp.tool.operately.list_milestone_tasks",
    "mcp.tool.operately.list_project_discussions",
    "mcp.tool.operately.get_project_discussion",
    "mcp.tool.operately.list_project_check_ins",
    "mcp.tool.operately.get_project_check_in",
    "mcp.tool.operately.list_goals",
    "mcp.tool.operately.list_project_contributors",
    "mcp.tool.operately.list_goal_discussions",
    "mcp.tool.operately.list_goal_check_ins",
    "mcp.tool.operately.get_goal",
    "mcp.tool.operately.get_goal_check_in",
    "mcp.tool.operately.list_tasks",
    "mcp.tool.operately.get_task",
    "mcp.tool.operately.list_space_discussions",
    "mcp.tool.operately.list_task_statuses",
    "mcp.tool.operately.get_space_discussion",
    "mcp.tool.operately.search",
    "mcp.tool.operately.search_full_text",
    "mcp.tool.operately.list_docs_and_files",
    "mcp.tool.operately.get_document",
    "mcp.tool.operately.get_file",
    "mcp.tool.operately.get_link",
    "mcp.tool.operately.search_docs_and_files",
    "mcp.tool.operately.list_document_versions",
    "mcp.tool.operately.get_document_version",
    "mcp.tool.operately.fetch",
    "mcp.tool.operately.list_project_templates",
    "mcp.tool.operately.get_project_template",
    "mcp.tool.operately.get_project_template_discussion",
    "mcp.tool.operately.list_project_template_comments",
    "mcp.tool.operately.create_task",
    "mcp.tool.operately.update_task_name",
    "mcp.tool.operately.update_task_description",
    "mcp.tool.operately.update_task_status",
    "mcp.tool.operately.update_task_due_date",
    "mcp.tool.operately.update_task_assignee",
    "mcp.tool.operately.update_task_milestone",
    "mcp.tool.operately.create_comment",
    "mcp.tool.operately.create_project_check_in",
    "mcp.tool.operately.create_goal_check_in",
    "mcp.tool.telos-bridge.policy_check",
    "mcp.tool.telos-bridge.receipt_list"
  ].contains(resource.name)
};

// Belt and braces, mirroring telos-bridge's allowlist: the destructive memory
// tool is forbidden for every principal, even if a later edit adds a permit.
forbid (principal, action, resource)
when { resource.name == "mcp.tool.telos-bridge.memory_forget" };

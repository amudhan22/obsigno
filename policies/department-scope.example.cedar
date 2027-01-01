// Department scoping with Cedar.
//
// The built-in JSON/YAML rules match actor and tool only. To limit a call by
// its arguments, such as the department whose data it asks for, use Cedar (or
// OPA). Cedar denies by default, so a call with no department, or with another
// department, matches no permit below and is refused.
//
// principal: Agent::<actor>; action: Action::<tool>; resource: MCPTool::<tool>
// context.arguments holds the tool call's arguments.

@id("finance-compare-po")
permit (
  principal == Agent::"agent://analyst",
  action == Action::"read_report",
  resource == MCPTool::"read_report"
)
when {
  context.arguments has department &&
  context.arguments.department == "finance"
};

@id("finance-read-memory")
permit (
  principal == Agent::"agent://analyst",
  action == Action::"search_records",
  resource == MCPTool::"search_records"
)
when {
  context.arguments has department &&
  context.arguments.department == "finance"
};

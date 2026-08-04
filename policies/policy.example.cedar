// Native Cedar policy for MCP tool calls.
// principal: Agent::<actor>; action: Action::<tool>; resource: MCPTool::<tool>

@id("block-destructive")
forbid (
  principal,
  action == Action::"delete_database",
  resource
);

@id("allow-read-file")
permit (
  principal,
  action == Action::"read_file",
  resource
);

@id("allow-search")
permit (
  principal,
  action == Action::"search_web",
  resource
);

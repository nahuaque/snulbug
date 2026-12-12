local cap = {}

local function option_list(options, key)
  local value = options[key]
  if value == nil then
    return {}
  end
  if type(value) == "table" then
    return value
  end
  return { value }
end

local function optional_list(options, key)
  local values = option_list(options, key)
  if #values == 0 then
    return nil
  end
  return values
end

local function capability_task(call, options)
  if options.task ~= nil then
    return options.task
  end
  if call.tool ~= nil then
    return "Temporary MCP access for " .. tostring(call.tool)
  end
  if call.method ~= nil then
    return "Temporary MCP access for " .. tostring(call.method)
  end
  return "Temporary MCP access"
end

local function capability_request(call, options)
  local allow_tools = option_list(options, "allow_tools")
  if #allow_tools == 0 and call.tool ~= nil then
    allow_tools = { call.tool }
  end
  local task = capability_task(call, options)
  return {
    schema = "snulbug.capability_request.v1",
    kind = options.kind or "task_lease",
    task = task,
    method = call.method,
    tool = call.tool,
    argument_keys = mcp.arg_keys(call),
    reason_code = options.reason_code or "mcp.capability_request",
    suggested_lease = {
      task = task,
      ttl = options.ttl or "30m",
      max_calls = options.max_calls,
      allow_tools = allow_tools,
      allow_paths = optional_list(options, "allow_paths"),
      allow_hosts = optional_list(options, "allow_hosts"),
      allow_commands = optional_list(options, "allow_commands"),
    },
  }
end

local function rejection(options, body, reason_code)
  options = options_table(options)
  local decision_options = copy_options(options)
  decision_options.reason = options.reason or body
  decision_options.reason_code = options.reason_code or reason_code
  return decision.reject(options.status or 403, options.body or body, decision_options)
end

local function value_allowed(value, allowed)
  return list_contains(allowed, value)
end

function cap.allowed(value, allowed)
  return value_allowed(value, allowed)
end

function cap.request(request, options)
  options = options_table(options)
  local call = mcp.call(request or current_request)
  local request_details = capability_request(call, options)
  local prompt = options.prompt
    or ("Request temporary MCP capability for " .. tostring(call.tool or call.method or "this request") .. "?")
  local decision_options = copy_options(options)
  decision_options.reason = options.reason or "MCP capability requires approval"
  decision_options.reason_code = options.reason_code or "mcp.capability_request"
  decision_options.capability_request = request_details
  decision_options.context = merge_context({
    capability_request = request_details,
    tool = call.tool,
    method = call.method,
  }, options.context)
  return decision.confirm(prompt, decision_options)
end

function cap.method(request_or_method, allowed, options)
  local method = request_or_method
  if type(request_or_method) == "table" then
    method = mcp.method(request_or_method)
  end
  if value_allowed(method, allowed) then
    return nil
  end
  return rejection(options, "MCP method not allowed: " .. tostring(method), "mcp.method_not_allowed")
end

function cap.mcp_task_method(request_or_method, allowed, options)
  local method = request_or_method
  if type(request_or_method) == "table" then
    method = mcp.method(request_or_method)
  end
  if type(method) ~= "string" or not starts_with(method, "tasks/") then
    return nil
  end
  if value_allowed(method, allowed) then
    return nil
  end
  return rejection(options, "MCP task method not allowed: " .. tostring(method), "mcp.task_method_not_allowed")
end

function cap.completion_ref_type(request_or_type, allowed, options)
  local ref_type = request_or_type
  local is_completion = true
  if type(request_or_type) == "table" then
    local call = mcp.call(request_or_type)
    is_completion = call.is_completion_request == true
    ref_type = call.completion.ref_type
  end
  if not is_completion then
    return nil
  end
  if value_allowed(ref_type, allowed) then
    return nil
  end
  return rejection(
    options,
    "MCP completion reference type not allowed: " .. tostring(ref_type),
    "mcp.completion_ref_type_not_allowed"
  )
end

function cap.server_to_client_method(request_or_method, allowed, options)
  local method = request_or_method
  local is_server_to_client = false
  if type(request_or_method) == "table" then
    local call = mcp.call(request_or_method)
    method = call.method
    is_server_to_client = call.is_server_to_client_request == true
  else
    is_server_to_client = method == "sampling/createMessage"
      or method == "elicitation/create"
      or method == "roots/list"
  end
  if not is_server_to_client then
    return nil
  end
  if value_allowed(method, allowed) then
    return nil
  end
  return rejection(
    options,
    "MCP server-to-client method not allowed: " .. tostring(method),
    "mcp.server_to_client_method_not_allowed"
  )
end

function cap.tool(request_or_name, allowed, options)
  local name = request_or_name
  if type(request_or_name) == "table" then
    if not mcp.is_tool_call(request_or_name) then
      return nil
    end
    name = mcp.tool_name(request_or_name)
  end
  if value_allowed(name, allowed) then
    return nil
  end
  return rejection(options, "MCP tool not allowed: " .. tostring(name), "mcp.tool_not_allowed")
end

local function normalize_relative_path(path)
  while starts_with(path, "./") do
    path = string.sub(path, 3)
  end
  return path
end

local function contains_parent_segment(path)
  return path == ".."
    or starts_with(path, "../")
    or ends_with(path, "/..")
    or string.find(path, "/../", 1, true) ~= nil
end

local function path_under(path, root)
  if type(root) ~= "string" or root == "" then
    return false
  end
  if root == "." or root == "./" then
    return true
  end
  root = normalize_relative_path(root)
  while ends_with(root, "/") and root ~= "" do
    root = string.sub(root, 1, #root - 1)
  end
  if root == "" then
    return false
  end
  return path == root or starts_with(path, root .. "/")
end

function cap.path(path, allowed_paths, options)
  if type(path) ~= "string" or path == "" then
    return rejection(options, "path must be a non-empty string", "mcp.path_invalid")
  end
  path = normalize_relative_path(path)
  if starts_with(path, "/") then
    return rejection(options, "absolute paths are not allowed", "mcp.path_absolute")
  end
  if contains_parent_segment(path) then
    return rejection(options, "parent path traversal is not allowed", "mcp.path_traversal")
  end
  if value_allowed(path, allowed_paths) then
    return nil
  end
  if type(allowed_paths) == "table" then
    for _, root in ipairs(allowed_paths) do
      if path_under(path, root) then
        return nil
      end
    end
  end
  return rejection(options, "path not allowed: " .. path, "mcp.path_not_allowed")
end

local function argument_value(request_or_call, key)
  return mcp.arg(request_or_call, key)
end

local function argument_label(key)
  return "argument " .. tostring(key)
end

function cap.arg_string(request_or_call, key, options)
  local value = argument_value(request_or_call, key)
  if type(value) == "string" and value ~= "" then
    return nil
  end
  return rejection(options, argument_label(key) .. " must be a non-empty string", "mcp.argument_invalid")
end

function cap.arg_path(request_or_call, key, allowed_paths, options)
  local invalid = cap.arg_string(request_or_call, key, options)
  if invalid ~= nil then
    return invalid
  end
  return cap.path(argument_value(request_or_call, key), allowed_paths, options)
end

local function extract_host(value)
  if type(value) ~= "string" or value == "" then
    return nil
  end
  local host = string.match(value, "^[%a][%w+.-]*://([^/:/%?#]+)")
  if host == nil then
    host = string.match(value, "^([^/:/%?#]+)")
  end
  if host == nil or host == "" then
    return nil
  end
  return string.lower(host)
end

local function host_allowed(host, allowed_hosts)
  if value_allowed(host, allowed_hosts) then
    return true
  end
  if type(allowed_hosts) ~= "table" then
    return false
  end
  for _, allowed in ipairs(allowed_hosts) do
    if type(allowed) == "string" then
      allowed = string.lower(allowed)
      if starts_with(allowed, "*.") and ends_with(host, string.sub(allowed, 2)) then
        return true
      end
    end
  end
  return false
end

function cap.host(value, allowed_hosts, options)
  local host = extract_host(value)
  if host ~= nil and host_allowed(host, allowed_hosts) then
    return nil
  end
  return rejection(options, "host not allowed: " .. tostring(host), "mcp.host_not_allowed")
end

function cap.arg_host(request_or_call, key, allowed_hosts, options)
  local invalid = cap.arg_string(request_or_call, key, options)
  if invalid ~= nil then
    return invalid
  end
  return cap.host(argument_value(request_or_call, key), allowed_hosts, options)
end

local function command_name(command)
  if type(command) ~= "string" then
    return nil
  end
  return string.match(command, "^%s*([^%s]+)")
end

function cap.command(command, allowed_commands, options)
  local name = command_name(command)
  if value_allowed(name, allowed_commands) then
    return nil
  end
  return rejection(options, "command not allowed: " .. tostring(name), "mcp.command_not_allowed")
end

function cap.arg_command(request_or_call, key, allowed_commands, options)
  local invalid = cap.arg_string(request_or_call, key, options)
  if invalid ~= nil then
    return invalid
  end
  return cap.command(argument_value(request_or_call, key), allowed_commands, options)
end

safe_env.cap = cap

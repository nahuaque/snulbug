local mcp = {}

local current_body
function mcp.body(request)
  if request == current_request then return current_body end
  return nil
end

function mcp.json_type(value)
  return json_kind(value)
end

function mcp.call(request)
  if request.__mcp_call_cached then
    return request.__mcp_call
  end

  local body = mcp.body(request)
  local call = {
    body = body,
    params = {},
    args = {},
    invalid = false,
    batch = false,
    is_tool_call = false,
    is_read = false,
    is_write = false,
    is_task_augmented = false,
    is_task_method = false,
    is_task_notification = false,
    is_task_request = false,
    is_completion_request = false,
    is_progress_notification = false,
    is_cancelled_notification = false,
    is_server_to_client_request = false,
    is_sampling_request = false,
    is_elicitation_request = false,
    is_roots_request = false,
    is_resource_subscription = false,
    is_resource_notification = false,
    task = {},
    completion = {},
    progress = {},
    cancellation = {},
    sampling = {},
    elicitation = {},
    resource = {},
  }
  request.__mcp_call_cached = true
  request.__mcp_call = call

  if type(body) ~= "table" then
    call.invalid = true
    call.error = "invalid MCP JSON-RPC body"
    return call
  end

  if table_is_array(body) then
    call.batch = true
    call.error = "batch JSON-RPC request"
    return call
  end

  call.id = body.id
  if type(body.method) ~= "string" then
    call.invalid = true
    call.error = "missing JSON-RPC method"
    return call
  end

  call.method = body.method
  if json_kind(body.params) == "object" then
    call.params = body.params
  end

  if json_kind(call.params.task) == "object" then
    call.is_task_augmented = true
    call.is_task_request = true
    call.task = call.params.task
    if type(call.params.task.ttl) == "number" then
      call.task_ttl_ms = call.params.task.ttl
    end
  end
  if type(call.params.taskId) == "string" then
    call.task_id = call.params.taskId
  end
  if type(call.params.status) == "string" then
    call.task_status = call.params.status
  end
  if json_kind(call.params._meta) == "object" then
    if type(call.params._meta.progressToken) == "string" or type(call.params._meta.progressToken) == "number" then
      call.progress_token = call.params._meta.progressToken
    end
    local related_task = call.params._meta["io.modelcontextprotocol/related-task"]
    if json_kind(related_task) == "object" and type(related_task.taskId) == "string" then
      call.related_task_id = related_task.taskId
    end
  end

  if call.method == "notifications/progress" then
    call.is_progress_notification = true
    call.progress = {
      token = call.params.progressToken,
      value = call.params.progress,
      total = call.params.total,
    }
    if type(call.params.message) == "string" then
      call.progress.message = call.params.message
    end
    return call
  end

  if call.method == "notifications/cancelled" then
    call.is_cancelled_notification = true
    call.cancellation = {
      request_id = call.params.requestId,
    }
    if type(call.params.reason) == "string" then
      call.cancellation.reason = call.params.reason
    end
    return call
  end

  if call.method == "notifications/resources/updated" then
    call.is_resource_notification = true
    call.direction = "server_to_client"
    call.resource_operation = "updated"
    call.resource = {
      operation = "updated",
    }
    if type(call.params.uri) == "string" then
      call.resource_uri = call.params.uri
      call.resource.uri = call.params.uri
    end
    return call
  end

  if call.method == "notifications/resources/list_changed" then
    call.is_resource_notification = true
    call.direction = "server_to_client"
    call.resource_operation = "list_changed"
    call.resource = {
      operation = "list_changed",
    }
    return call
  end

  if call.method == "sampling/createMessage" then
    call.is_server_to_client_request = true
    call.is_sampling_request = true
    call.direction = "server_to_client"
    call.sampling = {}
    if json_kind(call.params.messages) == "array" then
      call.sampling.message_count = #call.params.messages
    end
    if type(call.params.maxTokens) == "number" then
      call.sampling.max_tokens = call.params.maxTokens
    end
    if type(call.params.includeContext) == "string" then
      call.sampling.include_context = call.params.includeContext
    end
    if type(call.params.systemPrompt) == "string" and call.params.systemPrompt ~= "" then
      call.sampling.has_system_prompt = true
    end
    if json_kind(call.params.tools) == "array" then
      call.sampling.tools_count = #call.params.tools
      call.sampling.tools_requested = #call.params.tools > 0
      call.sampling.tool_names = {}
      for _, tool in ipairs(call.params.tools) do
        if json_kind(tool) == "object" and type(tool.name) == "string" then
          table.insert(call.sampling.tool_names, tool.name)
        end
      end
      table.sort(call.sampling.tool_names)
    end
    if json_kind(call.params.toolChoice) == "object" and type(call.params.toolChoice.mode) == "string" then
      call.sampling.tool_choice_mode = call.params.toolChoice.mode
    end
    return call
  end

  if call.method == "elicitation/create" then
    call.is_server_to_client_request = true
    call.is_elicitation_request = true
    call.direction = "server_to_client"
    call.elicitation = {
      mode = "form",
    }
    if type(call.params.mode) == "string" and call.params.mode ~= "" then
      call.elicitation.mode = call.params.mode
    end
    if type(call.params.url) == "string" then
      call.elicitation.url = call.params.url
    end
    if type(call.params.elicitationId) == "string" then
      call.elicitation.id = call.params.elicitationId
    end
    if json_kind(call.params.requestedSchema) == "object" then
      call.elicitation.requested_schema = true
      if type(call.params.requestedSchema.type) == "string" then
        call.elicitation.requested_schema_type = call.params.requestedSchema.type
      end
    end
    return call
  end

  if call.method == "roots/list" then
    call.is_server_to_client_request = true
    call.is_roots_request = true
    call.direction = "server_to_client"
    call.is_read = true
    return call
  end

  if call.method == "completion/complete" then
    call.is_completion_request = true
    call.is_read = true
    call.completion = {
      context_argument_keys = {},
    }
    if json_kind(call.params.ref) == "object" then
      if type(call.params.ref.type) == "string" then
        call.completion.ref_type = call.params.ref.type
      end
      if type(call.params.ref.name) == "string" then
        call.completion.ref_name = call.params.ref.name
      end
      if type(call.params.ref.uri) == "string" then
        call.completion.ref_uri = call.params.ref.uri
      end
    end
    if json_kind(call.params.argument) == "object" then
      if type(call.params.argument.name) == "string" then
        call.completion.argument_name = call.params.argument.name
      end
      call.completion.argument_value = call.params.argument.value
    end
    if json_kind(call.params.context) == "object"
      and json_kind(call.params.context.arguments) == "object" then
      for key, _ in pairs(call.params.context.arguments) do
        table.insert(call.completion.context_argument_keys, tostring(key))
      end
      table.sort(call.completion.context_argument_keys)
    end
    return call
  end

  if starts_with(call.method, "tasks/") then
    call.is_task_method = true
    call.is_task_request = true
    call.task_operation = string.sub(call.method, 7)
    if call.method == "tasks/cancel" then
      call.is_write = true
    else
      call.is_read = true
    end
    return call
  end

  if call.method == "notifications/tasks/status" then
    call.is_task_notification = true
    call.is_task_request = true
    call.task_operation = "status"
    return call
  end

  if call.method == "tools/call" then
    call.is_tool_call = true
    call.is_write = true
    if type(call.params.name) == "string" then
      call.tool = call.params.name
    end
    if json_kind(call.params.arguments) == "object" then
      call.args = call.params.arguments
    end
    return call
  end

  if call.method == "subscriptions/listen" then
    call.is_resource_subscription = true
    call.is_write = true
    call.resource_operation = "listen"
    call.resource = { operation = "listen", notifications = call.params.notifications }
    return call
  end

  if call.method == "resources/subscribe" or call.method == "resources/unsubscribe" then
    call.is_resource_subscription = true
    call.is_write = true
    if call.method == "resources/subscribe" then
      call.resource_operation = "subscribe"
    else
      call.resource_operation = "unsubscribe"
    end
    call.resource = {
      operation = call.resource_operation,
    }
    if type(call.params.uri) == "string" then
      call.resource_uri = call.params.uri
      call.resource.uri = call.params.uri
    end
    return call
  end

  if call.method == "resources/read" then
    call.is_read = true
    call.resource_operation = "read"
    call.resource = {
      operation = "read",
    }
    if type(call.params.uri) == "string" then
      call.resource_uri = call.params.uri
      call.resource.uri = call.params.uri
    end
    return call
  end

  if call.method == "prompts/get" then
    call.is_read = true
    if type(call.params.name) == "string" then
      call.prompt = call.params.name
    end
    if json_kind(call.params.arguments) == "object" then
      call.args = call.params.arguments
    end
    return call
  end

  if call.method == "tools/list"
    or call.method == "resources/list"
    or call.method == "resources/templates/list"
    or call.method == "prompts/list" then
    call.is_read = true
  end

  return call
end

function mcp.method(request)
  return mcp.call(request).method
end

function mcp.params(request)
  return mcp.call(request).params
end

local function mcp_call_from(value)
  if type(value) ~= "table" then
    return { args = {} }
  end
  if type(value.args) == "table" and (value.method ~= nil or value.is_tool_call ~= nil or value.params ~= nil) then
    return value
  end
  return mcp.call(value)
end

function mcp.arg(request_or_call, key)
  local call = mcp_call_from(request_or_call)
  if type(call.args) ~= "table" then
    return nil
  end
  return call.args[key]
end

function mcp.arg_keys(request_or_call)
  local call = mcp_call_from(request_or_call)
  local keys = {}
  if type(call.args) ~= "table" then
    return keys
  end
  for key, _ in pairs(call.args) do
    table.insert(keys, tostring(key))
  end
  table.sort(keys)
  return keys
end

function mcp.is_method(request, method)
  return mcp.method(request) == method
end

function mcp.is_tool_call(request)
  return mcp.call(request).is_tool_call
end

function mcp.is_task_augmented(request)
  return mcp.call(request).is_task_augmented
end

function mcp.is_task_method(request)
  return mcp.call(request).is_task_method
end

function mcp.is_task_notification(request)
  return mcp.call(request).is_task_notification
end

function mcp.is_task_request(request)
  return mcp.call(request).is_task_request
end

function mcp.is_completion_request(request)
  return mcp.call(request).is_completion_request
end

function mcp.is_progress_notification(request)
  return mcp.call(request).is_progress_notification
end

function mcp.is_cancelled_notification(request)
  return mcp.call(request).is_cancelled_notification
end

function mcp.is_server_to_client_request(request)
  return mcp.call(request).is_server_to_client_request
end

function mcp.is_sampling_request(request)
  return mcp.call(request).is_sampling_request
end

function mcp.is_elicitation_request(request)
  return mcp.call(request).is_elicitation_request
end

function mcp.is_roots_request(request)
  return mcp.call(request).is_roots_request
end

function mcp.is_resource_subscription(request)
  return mcp.call(request).is_resource_subscription
end

function mcp.is_resource_notification(request)
  return mcp.call(request).is_resource_notification
end

function mcp.resource_uri(request)
  return mcp.call(request).resource_uri
end

function mcp.resource_operation(request)
  return mcp.call(request).resource_operation
end

function mcp.task_id(request)
  return mcp.call(request).task_id
end

function mcp.related_task_id(request)
  return mcp.call(request).related_task_id
end

function mcp.task_status(request)
  return mcp.call(request).task_status
end

function mcp.task_operation(request)
  return mcp.call(request).task_operation
end

function mcp.task_ttl_ms(request)
  return mcp.call(request).task_ttl_ms
end

function mcp.task_support()
  local info = current_intent
  if type(info) == "table" and type(info.execution) == "table" then
    return info.execution.taskSupport
  end
  return nil
end

function mcp.completion_ref_type(request)
  return mcp.call(request).completion.ref_type
end

function mcp.completion_ref_name(request)
  return mcp.call(request).completion.ref_name
end

function mcp.completion_ref_uri(request)
  return mcp.call(request).completion.ref_uri
end

function mcp.completion_argument_name(request)
  return mcp.call(request).completion.argument_name
end

function mcp.completion_argument_value(request)
  return mcp.call(request).completion.argument_value
end

function mcp.completion_context_keys(request)
  local keys = mcp.call(request).completion.context_argument_keys
  if type(keys) == "table" then
    return keys
  end
  return {}
end

function mcp.progress_token(request)
  return mcp.call(request).progress_token or mcp.call(request).progress.token
end

function mcp.progress_value(request)
  return mcp.call(request).progress.value
end

function mcp.progress_total(request)
  return mcp.call(request).progress.total
end

function mcp.progress_message(request)
  return mcp.call(request).progress.message
end

function mcp.cancelled_request_id(request)
  return mcp.call(request).cancellation.request_id
end

function mcp.cancelled_reason(request)
  return mcp.call(request).cancellation.reason
end

function mcp.sampling_tools_requested(request)
  return mcp.call(request).sampling.tools_requested == true
end

function mcp.sampling_tool_names(request)
  local names = mcp.call(request).sampling.tool_names
  if type(names) == "table" then
    return names
  end
  return {}
end

function mcp.sampling_tool_choice_mode(request)
  return mcp.call(request).sampling.tool_choice_mode
end

function mcp.elicitation_mode(request)
  return mcp.call(request).elicitation.mode
end

function mcp.elicitation_url(request)
  return mcp.call(request).elicitation.url
end

function mcp.tool_name(request)
  return mcp.call(request).tool
end

function mcp.tool_allowed(request, allowed)
  local name = mcp.tool_name(request)
  if name == nil then
    return true
  end
  return list_contains(allowed, name)
end

function mcp.reject_tool(request_or_name, status, body, options)
  local name = request_or_name
  if type(request_or_name) == "table" then
    name = mcp.tool_name(request_or_name)
  end
  options = options_table(options)
  local message = body or options.body or ("MCP tool not allowed: " .. tostring(name))
  local decision_options = copy_options(options)
  decision_options.reason = options.reason or message
  decision_options.reason_code = options.reason_code or "mcp.tool_not_allowed"
  return decision.reject(status or options.status or 403, message, decision_options)
end

function mcp.allow_tools(request, allowed, options)
  local name = mcp.tool_name(request)
  if name == nil or list_contains(allowed, name) then
    return nil
  end
  options = options_table(options)
  return mcp.reject_tool(name, options.status or 403, options.body, options)
end

safe_env.mcp = mcp

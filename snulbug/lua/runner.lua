local chunk, err
if loadstring then
  chunk, err = loadstring(source, source_name)
  if chunk then
    setfenv(chunk, safe_env)
  end
else
  chunk, err = load(source, source_name, "t", safe_env)
end
if not chunk then
  error(err)
end

local function limited_call(fn, ...)
  local instruction_count = 0
  local function check_instruction_limit()
    instruction_count = instruction_count + 1000
    if instruction_count > instruction_limit then
      error("Lua instruction limit exceeded")
    end
  end

  if debug and debug.sethook then
    debug.sethook(check_instruction_limit, "", 1000)
  end
  local ok, result = pcall(fn, ...)
  if debug and debug.sethook then
    debug.sethook()
  end
  return ok, result, instruction_count
end

local loaded, handler = limited_call(chunk)
if not loaded then
  error(handler)
end
if type(handler) ~= "function" then
  error("Lua script must return a function(request, context)")
end

return function(request, context, state, body)
  set_auth_context(context)
  set_lease_context(context)
  current_request = request
  current_body = body
  set_share_context(context)
  set_upstream_context(context)
  set_intent_context(context)
  local ok, result, instruction_count = limited_call(handler, request, context, state)
  set_auth_context({})
  set_lease_context({})
  current_request = {}
  current_body = nil
  set_share_context({})
  set_upstream_context({})
  set_intent_context({})

  if not ok then
    error(result)
  end
  return {
    decision = result,
    instruction_count = instruction_count,
  }
end, declared_capabilities, mark_array, json_null, json_kind

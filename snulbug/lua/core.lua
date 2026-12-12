local safe_env = {
  assert = assert,
  error = error,
  ipairs = ipairs,
  next = next,
  pairs = pairs,
  pcall = pcall,
  select = select,
  tonumber = tonumber,
  tostring = tostring,
  type = type,
  unpack = unpack or table.unpack,
  math = {
    abs = math.abs,
    ceil = math.ceil,
    floor = math.floor,
    max = math.max,
    min = math.min,
    random = math.random,
    sqrt = math.sqrt,
  },
  string = {
    byte = string.byte,
    char = string.char,
    find = string.find,
    format = string.format,
    gmatch = string.gmatch,
    gsub = string.gsub,
    len = string.len,
    lower = string.lower,
    match = string.match,
    rep = string.rep,
    sub = string.sub,
    upper = string.upper,
  },
  table = {
    concat = table.concat,
    insert = table.insert,
    remove = table.remove,
    sort = table.sort,
  },
}

-- JSON values come from the same decoder as the proxy. Tags are private
-- to the loader; in particular, [] and {} must remain distinguishable.
local array_tag = {}
local json_null = setmetatable({}, {
  __newindex = function() error("JSON null is immutable") end,
})
local function mark_array(value)
  return setmetatable(value, array_tag)
end

local function json_kind(value)
  if value == json_null then return "null" end
  if type(value) ~= "table" then return type(value) end
  if getmetatable(value) == array_tag then return "array" end
  return "object"
end

local function options_table(options)
  if type(options) == "table" then
    return options
  end
  return {}
end

local function copy_option(result, options, key)
  if options[key] ~= nil then
    result[key] = options[key]
  end
end

local function copy_options(options)
  local copied = {}
  options = options_table(options)
  for key, value in pairs(options) do
    copied[key] = value
  end
  return copied
end

local function with_options(result, options)
  options = options_table(options)
  copy_option(result, options, "reason")
  copy_option(result, options, "reason_code")
  copy_option(result, options, "context")
  copy_option(result, options, "headers")
  copy_option(result, options, "capability_request")
  return result
end

local function with_confirmation_options(result, options)
  options = options_table(options)
  copy_option(result, options, "confirm")
  copy_option(result, options, "prompt")
  copy_option(result, options, "remember_key")
  copy_option(result, options, "timeout_seconds")
  return result
end

local function list_contains(values, needle)
  if type(values) ~= "table" or needle == nil then
    return false
  end
  if values[needle] == true then
    return true
  end
  for _, value in ipairs(values) do
    if value == needle then
      return true
    end
  end
  return false
end

local function value_matches(value, allowed)
  if value == nil then
    return false
  end
  if type(allowed) == "table" then
    return list_contains(allowed, value)
  end
  return value == allowed
end

local function table_is_array(value)
  if type(value) ~= "table" then
    return false
  end
  return json_kind(value) == "array" or value[1] ~= nil
end

local declared_capabilities = {}

local function declare_capability_entry(key, spec)
  local item = {}
  if type(spec) == "string" then
    item.id = spec
    item.label = spec
  elseif type(spec) == "table" then
    item.id = spec.id or spec.name or key
    item.label = spec.label or item.id
    item.description = spec.description
    item.default = spec.default
  else
    return nil
  end
  if type(item.id) ~= "string" or item.id == "" then
    return nil
  end
  table.insert(declared_capabilities, item)
  return item
end

local capabilities = {}

function capabilities.declare(values)
  if type(values) == "string" then
    declare_capability_entry(nil, values)
    return values
  end
  if type(values) ~= "table" then
    return values
  end
  if table_is_array(values) then
    for _, value in ipairs(values) do
      declare_capability_entry(nil, value)
    end
  else
    for key, value in pairs(values) do
      declare_capability_entry(key, value)
    end
  end
  return values
end

safe_env.capabilities = capabilities

local function starts_with(value, prefix)
  return string.sub(value, 1, #prefix) == prefix
end

local function ends_with(value, suffix)
  return suffix == "" or string.sub(value, -#suffix) == suffix
end

local function selector_matches(configured, requested)
  if type(configured) ~= "string" or type(requested) ~= "string" then
    return false
  end
  if configured == requested or configured == "*" then
    return true
  end
  if ends_with(configured, "*") then
    return starts_with(requested, string.sub(configured, 1, #configured - 1))
  end
  return false
end

local decision = {}

decision["continue"] = function(options)
  return with_options({ action = "continue" }, options)
end

function decision.allow(reason_code, context)
  if type(reason_code) == "table" then
    return decision["continue"](reason_code)
  end
  return decision["continue"]({
    reason_code = reason_code,
    context = context,
  })
end

function decision.set_context(context, options)
  local result = { action = "set_context", context = context or {} }
  return with_options(result, options)
end

function decision.respond(status, body, options)
  local result = {
    action = "respond",
    status = status or 200,
    body = body or "",
  }
  return with_options(result, options)
end

function decision.reject(status, body, options)
  local message = body or "forbidden"
  local result = {
    action = "reject",
    status = status or 403,
    body = message,
    reason = message,
  }
  return with_confirmation_options(with_options(result, options), options)
end

function decision.challenge(options)
  options = options_table(options)
  local result = {
    action = "challenge",
    status = options.status or 401,
    body = options.body or "authentication required",
  }
  copy_option(result, options, "scheme")
  copy_option(result, options, "realm")
  copy_option(result, options, "error")
  copy_option(result, options, "error_description")
  return with_options(result, options)
end

function decision.redirect(location, options)
  local result = {
    action = "redirect",
    location = location,
    status = options_table(options).status or 307,
  }
  return with_options(result, options)
end

function decision.rate_limit(key, limit, window, options)
  local result = {
    action = "rate_limit",
    key = key,
    limit = limit,
    window = window,
  }
  return with_options(result, options)
end

function decision.confirm(prompt, options)
  options = options_table(options)
  local result = {
    action = "confirm",
    prompt = prompt or options.prompt,
    status = options.status or 403,
    body = options.body or "confirmation denied",
  }
  copy_option(result, options, "remember_key")
  copy_option(result, options, "timeout_seconds")
  return with_options(result, options)
end

safe_env.decision = decision

local current_auth = {}
local current_lease = {}
local current_request = {}
local current_share = {}
local current_upstream = {}
local current_intent = {}

local function merge_context(defaults, context)
  local merged = {}
  if type(defaults) == "table" then
    for key, value in pairs(defaults) do
      merged[key] = value
    end
  end
  if type(context) == "table" then
    for key, value in pairs(context) do
      merged[key] = value
    end
  end
  return merged
end

local function access_challenge(defaults, options)
  options = copy_options(options)
  options.status = options.status or defaults.status or 401
  options.body = options.body or defaults.body or "authentication required"
  options.reason = options.reason or defaults.reason or options.body
  options.reason_code = options.reason_code or defaults.reason_code
  options.context = merge_context(defaults.context, options.context)
  options.error = options.error or defaults.error
  options.error_description = options.error_description or defaults.error_description
  return decision.challenge(options)
end

local function access_reject(defaults, options)
  options = copy_options(options)
  local body = options.body or defaults.body or "forbidden"
  options.reason = options.reason or defaults.reason or body
  options.reason_code = options.reason_code or defaults.reason_code
  options.context = merge_context(defaults.context, options.context)
  return decision.reject(options.status or defaults.status or 403, body, options)
end

local function lease_context()
  return {
    lease_id = current_lease.id,
    lease_task = current_lease.task,
    lease_reason_code = current_lease.reason_code,
    lease_required = current_lease.required,
    lease_expires_at = current_lease.expires_at,
  }
end

local function share_context(details)
  return merge_context({
    contract_digest = current_share.contract_digest,
    contract_binding_digest = current_share.contract_binding_digest,
    contract_document_digest = current_share.contract_document_digest,
    contract_key_id = current_share.contract_key_id,
    contract_required = current_share.contract_required,
    contract_signed = current_share.contract_signed,
    contract_verified = current_share.contract_verified,
    contract_runtime_status = current_share.contract_runtime_status,
  }, details)
end

local function upstream_context(details)
  return merge_context({
    upstream = current_upstream.name,
    required_upstream = nil,
    tool = current_upstream.tool,
    upstream_tool = current_upstream.upstream_tool,
    tool_prefix = current_upstream.tool_prefix,
    transport = current_upstream.transport,
    route_revision = current_upstream.route_revision,
    route_fingerprint = current_upstream.route_fingerprint,
    tenant = current_auth.tenant,
    issuer = current_auth.issuer,
    profile_id = current_auth.profile_id,
  }, details)
end

local access = {}

function access.missing_scope(scope, options)
  return access_challenge({
    status = 403,
    body = "insufficient scope",
    reason_code = "oauth.missing_scope",
    error = "insufficient_scope",
    context = {
      missing_scope = scope,
      required_scope = scope,
    },
  }, options)
end

function access.scope_denied(selector, options)
  return access_challenge({
    status = 403,
    body = "insufficient scope",
    reason_code = "oauth.scope_map_denied",
    error = "insufficient_scope",
    context = {
      selector = selector,
    },
  }, options)
end

function access.wrong_subject(subjects, options)
  return access_reject({
    body = "subject not allowed",
    reason_code = "oauth.subject_denied",
    context = {
      subject = current_auth.subject,
      required_subject = subjects,
    },
  }, options)
end

function access.wrong_tenant(tenants, options)
  return access_reject({
    body = "tenant not allowed",
    reason_code = "oauth.tenant_denied",
    context = {
      tenant = current_auth.tenant,
      required_tenant = tenants,
    },
  }, options)
end

function access.wrong_group(groups, options)
  local current_groups = {}
  if type(current_auth.groups) == "table" then
    current_groups = current_auth.groups
  end
  return access_reject({
    body = "group not allowed",
    reason_code = "oauth.group_denied",
    context = {
      groups = current_groups,
      required_group = groups,
    },
  }, options)
end

function access.lease_required(options)
  return access_reject({
    body = "active task lease required",
    reason_code = current_lease.reason_code or "lease.required",
    context = lease_context(),
  }, options)
end

function access.expired_lease(options)
  return access_reject({
    body = "task lease expired",
    reason_code = "lease.expired",
    context = lease_context(),
  }, options)
end

function access.contract_required(options)
  return access_reject({
    body = "approved share contract required",
    reason_code = "share.contract_required",
    context = share_context(),
  }, options)
end

function access.contract_mismatch(details, options)
  if type(details) ~= "table" then
    details = { required_contract_digest = details }
  end
  return access_reject({
    body = "share contract mismatch",
    reason_code = "share.contract_mismatch",
    context = share_context(details),
  }, options)
end

function access.route_mismatch(details, options)
  if type(details) ~= "table" then
    details = { route = details }
  end
  return access_reject({
    body = "route not allowed for caller",
    reason_code = "access.route_mismatch",
    context = upstream_context(details),
  }, options)
end

safe_env.access = access

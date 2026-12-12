local function set_upstream_context(context)
  if type(context) == "table" and type(context.upstream) == "table" then
    current_upstream = context.upstream
  else
    current_upstream = {}
  end
end

local upstream = {}

function upstream.info()
  return current_upstream
end

function upstream.matched()
  return current_upstream.matched == true
end

function upstream.name()
  return current_upstream.name
end

function upstream.transport()
  return current_upstream.transport
end

function upstream.tool_prefix()
  return current_upstream.tool_prefix
end

function upstream.tool()
  return current_upstream.tool
end

function upstream.upstream_tool()
  return current_upstream.upstream_tool
end

function upstream.manifest_identity()
  return current_upstream.manifest_identity
end

function upstream.is(upstreams)
  return value_matches(upstream.name(), upstreams)
end

local function allowed_upstreams_for_identity(mapping, identity)
  if type(mapping) ~= "table" then
    return nil
  end
  local allowed = mapping[identity]
  if allowed == nil then
    allowed = mapping["*"]
  end
  return allowed
end

function upstream.require(upstreams, options)
  if upstream.is(upstreams) then
    return nil
  end
  return access.route_mismatch({
    required_upstream = upstreams,
  }, options)
end

function upstream.require_for_tenant(mapping, options)
  local tenant = auth.tenant()
  local allowed = allowed_upstreams_for_identity(mapping, tenant)
  if allowed ~= nil and upstream.is(allowed) then
    return nil
  end
  return access.route_mismatch({
    policy_dimension = "tenant",
    tenant = tenant,
    required_upstream = allowed,
  }, options)
end

function upstream.require_for_issuer(mapping, options)
  local issuer = auth.issuer()
  local allowed = allowed_upstreams_for_identity(mapping, issuer)
  if allowed ~= nil and upstream.is(allowed) then
    return nil
  end
  return access.route_mismatch({
    policy_dimension = "issuer",
    issuer = issuer,
    required_upstream = allowed,
  }, options)
end

function upstream.require_for_auth_profile(mapping, options)
  local profile_id = auth.profile_id()
  local allowed = allowed_upstreams_for_identity(mapping, profile_id)
  if allowed ~= nil and upstream.is(allowed) then
    return nil
  end
  return access.route_mismatch({
    policy_dimension = "auth_profile",
    profile_id = profile_id,
    required_upstream = allowed,
  }, options)
end

safe_env.upstream = upstream

local function set_share_context(context)
  if type(context) == "table" and type(context.share) == "table" then
    current_share = context.share
  else
    current_share = {}
  end
end

local share = {}

function share.info()
  return current_share
end

function share.bound()
  return current_share.contract_runtime_status == "bound"
    and current_share.contract_digest ~= nil
    and current_share.contract_digest ~= ""
end

function share.required()
  return current_share.contract_required == true
end

function share.signed()
  return current_share.contract_signed == true
end

function share.verified()
  return current_share.contract_verified == true
end

function share.runtime_status()
  return current_share.contract_runtime_status
end

function share.contract_digest()
  return current_share.contract_digest
end

function share.binding_digest()
  return current_share.contract_binding_digest or current_share.contract_digest
end

function share.document_digest()
  return current_share.contract_document_digest
end

function share.key_id()
  return current_share.contract_key_id
end

function share.require_contract_bound(options)
  if share.bound() then
    return nil
  end
  return access.contract_required(options)
end

function share.require_contract_digest(digest, options)
  if value_matches(share.contract_digest(), digest) or value_matches(share.binding_digest(), digest) then
    return nil
  end
  return access.contract_mismatch({
    required_contract_digest = digest,
    actual_contract_digest = share.contract_digest(),
    actual_contract_binding_digest = share.binding_digest(),
  }, options)
end

function share.require_contract_key_id(key_id, options)
  if value_matches(share.key_id(), key_id) then
    return nil
  end
  return access.contract_mismatch({
    required_contract_key_id = key_id,
    actual_contract_key_id = share.key_id(),
  }, options)
end

safe_env.share = share

local function set_lease_context(context)
  if type(context) == "table" and type(context.lease) == "table" then
    current_lease = context.lease
  else
    current_lease = {}
  end
end

local lease = {}

function lease.info()
  return current_lease
end

function lease.enabled()
  return current_lease.enabled == true
end

function lease.required()
  return current_lease.required == true
end

function lease.checked()
  return current_lease.checked == true
end

function lease.allowed()
  return current_lease.allowed == true
end

function lease.active()
  return lease.allowed()
end

function lease.id()
  return current_lease.id
end

function lease.task()
  return current_lease.task
end

function lease.capabilities()
  if type(current_lease.capabilities) == "table" then
    return current_lease.capabilities
  end
  return {}
end

function lease.has_capability(name)
  if type(name) ~= "string" then
    return false
  end
  local capabilities = lease.capabilities()
  for _, capability in ipairs(capabilities) do
    if capability == name then
      return true
    end
  end
  return false
end

function lease.reason_code()
  return current_lease.reason_code
end

function lease.require(options)
  if not lease.enabled() then
    return nil
  end
  if current_lease.method ~= "tools/call" then
    return nil
  end
  if lease.allowed() then
    return nil
  end
  if current_lease.reason_code == "lease.expired" then
    return access.expired_lease(options)
  end
  return access.lease_required(options)
end

safe_env.lease = lease

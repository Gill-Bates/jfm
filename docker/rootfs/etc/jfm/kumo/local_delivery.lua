-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native local routing. The base policy does not load this before installation activation.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}
local socket_path = '/run/jfm/lmtp/lmtp'
local max_targets_per_transaction = 20
local max_message_bytes = 25 * 1024 * 1024
local max_refused_domains = 256
-- A session measured one body copy per target plus about 12 more (10 and 25 targets, 19.55 MiB).
local session_overhead_copies = 12
-- Default for test policies only: the public listener, the sole production caller, passes its own bound.
local max_transaction_bytes = (max_targets_per_transaction + session_overhead_copies) * max_message_bytes

function module.received(message)
  message:set_force_sync(true)
end

local function with_projection(work)
  local db
  local ok, result = pcall(function()
    -- The pinned native binding accepts filesystem paths, not URI/open flags.
    -- Broker-owned read-only files plus query_only prevent engine writes.
    db = sqlite.open('/var/lib/jfm/projections/kumomta/current/policy.sqlite')
    db:execute('PRAGMA query_only = ON')
    return work(function(statement, value)
      -- The binding returns plain values for a single selected column.
      local rows = db:execute(statement, value)
      return type(rows) == 'table' and rows or {}
    end)
  end)
  if db then db:close() end
  if not ok then error('Local routing projection unavailable: ' .. tostring(result), 0) end
  return result
end

local function lookup(statement, value)
  return with_projection(function(query) return query(statement, value) end)
end

local function normalize(recipient)
  local local_part, domain = tostring(recipient):match('^(.*)@([^@]+)$')
  return domain and local_part .. '@' .. string.lower(domain)
end

-- The one recipient rule: every row must lead to a mailbox of the tenant owning the address.
-- nil means the rows that were read contradict it, which no retry repairs.
local function targets_of(query, address)
  local listed = query('SELECT COUNT(*) FROM recipients WHERE address = ?', address)[1]
  local targets = query([[SELECT r.target FROM recipients AS r
    JOIN domains AS d ON d.tenant_id = r.tenant_id AND d.name = substr(r.address, instr(r.address, '@') + 1)
    JOIN recipients AS m ON m.address = r.target AND m.target = r.target AND m.tenant_id = r.tenant_id
    JOIN domains AS md ON md.tenant_id = r.tenant_id AND md.name = substr(r.target, instr(r.target, '@') + 1)
    WHERE r.address = ? ORDER BY r.target]], address)
  if #targets ~= listed then return nil end
  return targets
end

local function is_local(query, domain)
  return #query('SELECT name FROM domains WHERE name = ?', domain) == 1
end

-- One message per distinct mailbox; a directly addressed mailbox keeps its own name in reports.
local function expand(query, recipients, keep_unlisted)
  local batches, accepted = {}, {}
  for _, recipient in ipairs(recipients) do
    local address = assert(normalize(recipient))
    local targets = targets_of(query, address)
    if not targets then return nil end
    -- 'external' keeps only addresses of foreign domains: an unlisted local one stays an error.
    if #targets == 0 and keep_unlisted and not (keep_unlisted == 'external' and is_local(query, address:match('@([^@]+)$')))
    then targets = { address } end
    assert(#targets > 0, 'Accepted recipient is no longer listed')
    for _, target in ipairs(targets) do
      if not accepted[target] then table.insert(batches, { target }) end
      if not accepted[target] or target == address then accepted[target] = address end
    end
  end
  return { batches = batches, accepted = accepted }
end

-- Reports to a local alias skip SMTP reception, so they need the same expansion.
local function expand_report(recipient)
  if not normalize(recipient) then return { batches = { { recipient } }, accepted = {} } end
  return with_projection(function(query) return expand(query, { recipient }, true) end)
end

-- The engine caches relay_to=false for the whole session and drops a later expanded target of that domain.
local function remember_refused(conn_meta, domain)
  local key = 'jfm_refused/' .. domain
  if conn_meta:get_meta(key) then return end
  local count = (conn_meta:get_meta('jfm_refused') or 0) + 1
  conn_meta:set_meta('jfm_refused', count)
  if count <= max_refused_domains then conn_meta:set_meta(key, true) end
end

-- Past the limit a domain can no longer be ruled out, so the session counts as stale.
local function was_refused(conn_meta, domain)
  return (conn_meta:get_meta('jfm_refused') or 0) > max_refused_domains
    or conn_meta:get_meta('jfm_refused/' .. domain) == true
end

-- A first recipient is always accepted; later ones must keep the distinct targets within the bound.
local function count_targets(conn_meta, targets)
  local held = conn_meta:get_meta('jfm_targets') or {}
  local total, added = 0, 0
  for _ in pairs(held) do total = total + 1 end
  for _, target in ipairs(targets) do
    if not held[target] then held[target], added = true, added + 1 end
  end
  if total > 0 and added > 0 and total + added > max_targets_per_transaction then
    kumo.reject(452, '4.5.3 Too many recipients, send this one in another transaction')
  end
  conn_meta:set_meta('jfm_targets', held)
end

-- A sender picks the destination, so no delivery may reach this host or a network only it can see.
module.internal_hosts = {
  '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
  '::1/128', '::/128', '::ffff:0:0/96', 'fc00::/7', 'fe80::/10',
}

-- hooks: may_relay(conn_meta), new_transaction(conn_meta, sender), check_recipient(conn_meta, address),
-- before_body(conn_meta, address),
-- before_copies(conn_meta, copies, message), max_transaction_bytes.
-- base_loaded: init.lua already owns the handler for re-enumerated spool entries.
function module.register(base_loaded, hooks)
  dofile('/etc/jfm/kumo/delivery_reports.lua').register(expand_report)
  if not base_loaded then kumo.on('spool_message_enumerated', module.received) end

  kumo.on('get_listener_domain', function(domain, _, conn_meta)
    local name = string.lower(domain)
    -- The engine asks between spool saves: answer expanded domains from the split's snapshot.
    local known = (conn_meta and conn_meta:get_meta('jfm_relay') or {})[name]
    if hooks and hooks.may_relay and conn_meta and hooks.may_relay(conn_meta) then known = true end
    if known == nil then known = with_projection(function(query) return is_local(query, name) end) end
    if not known and conn_meta then remember_refused(conn_meta, name) end
    return kumo.make_listener_domain { relay_to = known }
  end)

  kumo.on('smtp_server_mail_from', function(sender, conn_meta)
    conn_meta:set_meta('jfm_targets', {})
    if hooks then hooks.new_transaction(conn_meta, sender) end
  end)

  kumo.on('smtp_server_rcpt_to', function(recipient, conn_meta)
    local address = normalize(recipient)
    if not address then kumo.reject(550, 'Invalid local recipient') end
    local ok, targets = pcall(with_projection, function(query) return targets_of(query, address) end)
    if not ok or not targets then
      kumo.log_error('Recipient deferred: ', ok and 'contradictory recipient rows' or tostring(targets))
      kumo.reject(451, '4.3.0 Local recipient unavailable, try again')
    end
    if #targets == 0 and hooks and hooks.may_relay and hooks.may_relay(conn_meta)
      and not with_projection(function(query) return is_local(query, address:match('@([^@]+)$')) end) then
      targets = { address }
    end
    if #targets == 0 then kumo.reject(550, 'Unknown local recipient or relaying denied') end
    if hooks then hooks.check_recipient(conn_meta, address) end
    count_targets(conn_meta, targets)
    if hooks then hooks.before_body(conn_meta, address) end
  end)

  -- Native expansion: the engine creates, scans and spools one message per returned batch before 250.
  kumo.on('smtp_server_split_transaction', function(message, conn_meta)
    local ok, result = pcall(function()
      local recipients = message:recipient_list()
      local sender = string.lower(tostring(message:sender()):match('@([^@]*)$') or '')
      return with_projection(function(query)
        local external = hooks and hooks.may_relay and hooks.may_relay(conn_meta) and 'external'
        local expanded = assert(expand(query, recipients, external), 'Contradictory recipient rows')
        expanded.relay = { [sender] = is_local(query, sender) }
        for _, batch in ipairs(expanded.batches) do expanded.relay[batch[1]:match('@([^@]+)$')] = true end
        return expanded
      end)
    end)
    if not ok then
      kumo.log_error('Transaction deferred: ', tostring(result))
      kumo.reject(451, '4.3.0 Local recipients unavailable, try again')
    end
    for _, batch in ipairs(result.batches) do
      if was_refused(conn_meta, batch[1]:match('@([^@]+)$')) then
        kumo.log_error('Transaction deferred: the session holds an outdated unknown-domain answer')
        kumo.reject(421, '4.3.0 Local recipients changed, reconnect and try again')
      end
    end
    -- The engine exposes no message size: reading it costs one more copy of the body.
    local copies = #result.batches
    if copies > 1 and (copies + session_overhead_copies) * #message:get_data() > (hooks and hooks.max_transaction_bytes or max_transaction_bytes) then
      kumo.reject(552, '5.3.4 Message too large for this number of recipients')
    end
    if hooks then hooks.before_copies(conn_meta, copies, message) end
    conn_meta:set_meta('jfm_relay', result.relay)
    message:set_meta('jfm_accepted', result.accepted)
    message:set_meta('jfm_messages', #result.batches)
    return result.batches
  end)

  kumo.on('get_queue_config', function(domain, tenant, campaign)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', string.lower(domain))
    if #rows ~= 1 then
      -- Mail of signed-in users goes to the remote MX with the engine's retry and TLS defaults.
      if campaign == 'jfm-submission' then return kumo.make_queue_config {} end
      -- Generated reports transfer to the existing native SMTP spool, even when DNS is unavailable.
      if campaign == 'jfm-delivery-report' then return kumo.make_queue_config {} end
      error('No local delivery route')
    end
    return kumo.make_queue_config {
      -- The engine's 20 minutes suit remote MX hosts, not a local socket that is back after a restart.
      retry_interval = '1 minute',
      max_retry_interval = '1 hour',
      protocol = { smtp = { mx_list = {
        { name = 'localhost', addr = socket_path },
      } } },
    }
  end)

  kumo.on('get_egress_path_config', function(domain, source, site_name)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', string.lower(domain))
    if #rows ~= 1 or not site_name:find(socket_path, 1, true) then
      return kumo.make_egress_path { prohibited_hosts = module.internal_hosts }
    end
    return kumo.make_egress_path {
      use_lmtp = true,
      enable_tls = 'Disabled',
    }
  end)
end

return module

-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Public SMTP reception. The base policy does not load this: activation belongs to the setup seal.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

local limits = {
  -- Idle sessions are cheap; memory is bounded by memory_budget_bytes.
  max_connections = 100,
  max_sessions_per_source = 10,
  -- Budget from engine soft limit (75 % of the container) - other services - reserve. Measured 256 MiB for the
  -- resting container without clamd; 1200 MiB assumed for clamd with signatures; 512 MiB reserve.
  other_services_mib = 1456,
  reserve_mib = 512,
  -- The largest size must still fit one mail to an alias of this many targets into the budget.
  targets_at_largest_size = 10,
  -- A receive must be able to finish at this rate before its entry expires.
  slowest_receive_bytes_per_second = 256 * 1024,
  -- Measured: kumod grew to 2.2 GiB while 1.1 GiB was reserved (retained and still queued bodies).
  memory_per_reserved_percent = 200,
  -- Used when the container has no readable limit; also the smallest supported one.
  assumed_container_mib = 4096,
  -- One source may hold this part of the budget with bodies not yet complete.
  source_share_divisor = 8,
  -- Measured: 24 MiB of stalled DATA cost kumod about 26 MiB, reserved at RCPT TO as percent of the limit.
  receive_percent = 125,
  -- Body copies per transaction: a single recipient measured 4.5, several targets about one each plus 12.
  single_target_copies = 6,
  session_overhead_copies = 12,
  -- Entry lifetimes: idle reads client_timeout; a receive has no total deadline; processing has one.
  idle_entry_seconds = 90,
  refresh_slack_seconds = 30,
  receive_entry_seconds = 300,
  processing_entry_seconds = 180,
  data_processing_timeout = '2 minutes',
  -- Engine rate per IPv4 address or IPv6 /64. It does not bound how many sessions a source holds.
  source_connection_rate = 'local:30/min',
  -- Per read; RFC 5321 asks for more, but idle senders would hold the few sessions.
  client_timeout = '1 minute',
  -- RFC 5321 requires at least 100; the second value counts recipients over the whole session.
  max_recipients_per_message = 100,
  max_recipients_per_connection = 200,
  max_refused_recipients = 10,
  -- The engine checks its size limit between reads and prepends nothing we count.
  size_tolerance_bytes = 4096,
}
module.limits = limits

local PROJECTION = '/var/lib/jfm/projections/kumomta/current/policy.sqlite'

-- The engine counts the whole container against its limit, so the budget follows that limit.
local function memory_budget()
  local file = io.open '/sys/fs/cgroup/memory.max'
  local bytes = file and tonumber(file:read '*l')
  if file then file:close() end
  local mib = bytes and bytes // (1024 * 1024) or limits.assumed_container_mib
  local free = math.max(0, mib * 3 // 4 - limits.other_services_mib - limits.reserve_mib)
  return free * 100 // limits.memory_per_reserved_percent * 1024 * 1024
end

local function projected_size(ceiling, ledger, ledger_path)
  local db = sqlite.open(PROJECTION)
  local ok, rows = pcall(function()
    db:execute 'PRAGMA query_only = ON'
    return db:execute 'SELECT max_message_bytes FROM policy_settings'
  end)
  db:close()
  assert(ok and type(rows) == 'table' and #rows == 1, 'no projected size limit')
  local row = rows[1]
  local bytes = tonumber(type(row) == 'table' and (row.max_message_bytes or row[1]) or row)
  assert(bytes and bytes >= 1, 'invalid projected size limit')
  bytes = math.floor(bytes)
  if bytes > ceiling and ledger.changed(ledger_path, bytes) then
    kumo.log_error(string.format('Projected size limit %d exceeds %d, using the latter', bytes, ceiling))
  end
  return math.min(bytes, ceiling)
end

-- The engine builds its TLS acceptor only at STARTTLS, so a bad path would go unnoticed until then.
local function require_pem(path, marker)
  local file = path and io.open(path, 'rb')
  local content = file and file:read '*a'
  if file then file:close() end
  if not content or not content:find('%-%-%-%-%-BEGIN [%u ]*' .. marker .. '%-%-%-%-%-') then
    error('Public listener not opened: unreadable or invalid TLS ' .. marker:lower() .. ' file', 0)
  end
end

-- IPv6 sources are counted by /64.
function module.source_key(address)
  local v6 = address:match '^%[([%x:.]+)%]:%d+$'
  if not v6 then return address:match '^([%d.]+):%d+$' or 'unknown' end
  local head, tail = v6:match '^(.-)::(.*)$'
  local groups = {}
  for group in (head or v6):gmatch '[^:]+' do groups[#groups + 1] = tonumber(group, 16) or group end
  if head then
    local rest = {}
    for group in tail:gmatch '[^:]+' do rest[#rest + 1] = group end
    local width = #rest
    if tail:find('.', 1, true) then width = width + 1 end
    for _ = #groups + width + 1, 8 do groups[#groups + 1] = 0 end
    for _, group in ipairs(rest) do groups[#groups + 1] = tonumber(group, 16) or group end
  end
  return string.format('%s:%s:%s:%s', groups[1], groups[2], groups[3], groups[4])
end

local function received_header(message, conn_meta)
  -- Own trace line: the engine's names the recipient, which after expansion is an internal target.
  local helo = tostring(conn_meta:get_meta 'ehlo_domain' or 'unknown'):gsub('[^%w%.%-:%[%]]', '?')
  local peer = tostring(conn_meta:get_meta 'received_from' or 'unknown'):match '^%[?([%x%.:]-)%]?:%d+$'
  message:prepend_header('Received', string.format('from %s ([%s])\r\n\tby %s with ESMTP%s id %s;\r\n\t%s',
    helo, peer or 'unknown', tostring(conn_meta:get_meta 'hostname' or 'localhost'),
    conn_meta:get_meta 'tls_cipher' and 'S' or '', tostring(message:id()), os.date '!%a, %d %b %Y %H:%M:%S +0000'))
end

-- The one entry point for activation: call at policy load, then the returned function inside init.lua's
-- 'init' handler, because the engine allows only one.
-- options: listen (list), hostname, tls_certificate, tls_private_key, scan_url, ledger_path
function module.activate(options)
  local scan = dofile '/etc/jfm/kumo/inbound_scan.lua'
  scan.configure(options.scan_url)
  local delivery = dofile '/etc/jfm/kumo/local_delivery.lua'
  local ledger = dofile '/etc/jfm/kumo/smtp_ledger.lua'
  local path = options.ledger_path

  local budget = memory_budget()
  local size_ceiling = math.max(1024 * 1024,
    budget // (limits.targets_at_largest_size + limits.session_overhead_copies))

  -- source is '' once the body is complete: only unfinished receptions count against the source's share.
  local function reserve(id, source, bytes, seconds)
    local share = math.max(budget // limits.source_share_divisor, bytes)
    local ok, taken = pcall(ledger.take_bytes, path, 'b' .. id, source, bytes, budget, share, seconds)
    if not ok then kumo.log_error('Memory ledger unavailable: ', tostring(taken)) end
    return ok and taken
  end

  local function receive_bytes(conn_meta)
    return conn_meta:get_meta 'jfm_max_size' * limits.receive_percent // 100
  end

  local function receive_seconds(conn_meta)
    return math.max(limits.receive_entry_seconds,
      conn_meta:get_meta 'jfm_max_size' // limits.slowest_receive_bytes_per_second)
  end

  -- A transaction above the budget could never be reserved: refuse it for good instead of deferring it.
  local hooks = { max_transaction_bytes = budget }
  -- No hook can refuse at DATA: a 421 written instead of 354 makes the pinned engine panic.
  function hooks.before_body(conn_meta)
    local id = assert(conn_meta:get_meta 'jfm_session', 'session without ledger entry')
    local source = module.source_key(tostring(conn_meta:get_meta 'received_from' or ''))
    if not reserve(id, source, receive_bytes(conn_meta), receive_seconds(conn_meta)) then
      kumo.reject(452, '4.3.1 Insufficient system resources, try again later')
    end
    conn_meta:set_meta('jfm_held', true)
  end

  function hooks.before_copies(conn_meta, copies, message)
    local id = assert(conn_meta:get_meta 'jfm_session', 'session without ledger entry')
    local factor = copies == 1 and limits.single_target_copies or copies + limits.session_overhead_copies
    if not reserve(id, '', factor * #message:get_data(), limits.processing_entry_seconds) then
      kumo.reject(452, '4.3.1 Insufficient system resources, try again later')
    end
    local ok, err = pcall(ledger.refresh_session, path, 's' .. id,
      module.source_key(tostring(conn_meta:get_meta 'received_from' or '')), limits.processing_entry_seconds)
    conn_meta:set_meta('jfm_until', os.time() + limits.processing_entry_seconds)
    if not ok then kumo.log_error('Session ledger unavailable: ', tostring(err)) end
  end
  delivery.register(true, hooks)

  -- Read per connection: a new projected value applies to new sessions without a restart.
  kumo.on('smtp_server_get_dynamic_parameters', function(_, conn_meta)
    local ok, bytes = pcall(projected_size, size_ceiling, ledger, path)
    if not ok then
      kumo.log_error('Session deferred: ', tostring(bytes))
      kumo.reject(421, '4.3.0 Service not available, try again later')
    end
    conn_meta:set_meta('jfm_max_size', bytes)
    conn_meta:set_meta('hostname', options.hostname)
    return { max_message_size = bytes }
  end)

  kumo.on('smtp_server_connection_accepted', function(conn_meta)
    local source = module.source_key(tostring(conn_meta:get_meta 'received_from' or ''))
    local throttle = kumo.make_throttle('jfm-smtp-in-' .. source, limits.source_connection_rate)
    if throttle:throttle().throttled then
      kumo.reject(421, '4.7.0 Too many connections from your address, try again later')
    end
    local id = tostring(kumo.uuid.new_v4())
    local ok, taken = pcall(ledger.take_session, path, 's' .. id, source, limits.max_sessions_per_source,
      limits.idle_entry_seconds)
    if not ok then
      kumo.log_error('Session ledger unavailable: ', tostring(taken))
      kumo.reject(421, '4.3.0 Service not available, try again later')
    elseif not taken then
      kumo.reject(421, '4.7.0 Too many sessions from your address, try again later')
    end
    conn_meta:set_meta('jfm_session', id)
    conn_meta:set_meta('jfm_until', os.time() + limits.idle_entry_seconds)
  end)

  kumo.on('smtp_server_ehlo', function(_, conn_meta, extensions)
    table.insert(extensions, 'SIZE ' .. conn_meta:get_meta 'jfm_max_size')
    return extensions
  end)

  -- A 421 reply makes the engine close the session.
  kumo.on('smtp_server_rewrite_response', function(status, response, command, conn_meta)
    if status == 550 and command and command:sub(1, 4):upper() == 'RCPT' then
      local refused = (conn_meta:get_meta 'jfm_refused_recipients' or 0) + 1
      conn_meta:set_meta('jfm_refused_recipients', refused)
      if refused >= limits.max_refused_recipients then
        status, response = 421, '4.7.0 Too many invalid recipients'
      end
    end
    local id = conn_meta:get_meta 'jfm_session'
    if not id then return status, response end
    local source = module.source_key(tostring(conn_meta:get_meta 'received_from' or ''))
    local seconds = limits.idle_entry_seconds
    if status == 354 then
      -- Renews the entry for the receive; if it expired and no longer fits, the split refuses.
      seconds = receive_seconds(conn_meta)
      reserve(id, source, receive_bytes(conn_meta), seconds)
      conn_meta:set_meta('jfm_in_data', true)
      -- After an oversized body the engine keeps the transaction, so DATA can follow without RCPT TO.
      conn_meta:set_meta('jfm_held', true)
    elseif conn_meta:get_meta 'jfm_held'
      -- The pinned engine names no command for a successful RSET, only this text.
      and (conn_meta:get_meta 'jfm_in_data' or response == 'Reset state')
    then
      conn_meta:set_meta('jfm_in_data', false)
      local ok, err = pcall(ledger.release, path, 'b' .. id)
      if ok then conn_meta:set_meta('jfm_held', false) else kumo.log_error('Ledger release failed: ', tostring(err)) end
    end
    local ok, err
    if status == 221 or status == 421 then
      ok, err = pcall(ledger.release, path, 's' .. id)
    elseif math.abs(os.time() + seconds - conn_meta:get_meta 'jfm_until') >= limits.refresh_slack_seconds then
      -- Writing on every reply would make parallel sessions contend for the ledger's one write lock.
      ok, err = pcall(ledger.refresh_session, path, 's' .. id, source, seconds)
      if ok then conn_meta:set_meta('jfm_until', os.time() + seconds) end
    else
      ok = true
    end
    if not ok then kumo.log_error('Session ledger unavailable: ', tostring(err)) end
    return status, response
  end)

  kumo.on('smtp_server_message_received', function(message, conn_meta)
    delivery.received(message)
    local allowed = conn_meta:get_meta 'jfm_max_size' + limits.size_tolerance_bytes
    if #message:get_data() > allowed then
      kumo.reject(552, '5.3.4 message too big')
    end
    scan.check(message, conn_meta)
    received_header(message, conn_meta)
  end)

  return function()
    require_pem(options.tls_certificate, 'CERTIFICATE')
    require_pem(options.tls_private_key, 'PRIVATE KEY')
    ledger.reset(path)
    local none = function() return kumo.serde.json_parse '[]' end
    for _, listen in ipairs(options.listen) do
      kumo.start_esmtp_listener {
        listen = listen,
        hostname = options.hostname,
        -- Empty lists: the defaults trust loopback to relay and offer AUTH PLAIN under TLS.
        relay_hosts = none(),
        smtp_auth_mechanisms = none(),
        tls_certificate = options.tls_certificate,
        tls_private_key = options.tls_private_key,
        invalid_line_endings = 'Deny',
        trace_headers = { received_header = false, supplemental_header = false },
        max_connections = limits.max_connections,
        client_timeout = limits.client_timeout,
        data_processing_timeout = limits.data_processing_timeout,
        max_recipients_per_message = limits.max_recipients_per_message,
        max_messages_per_connection = limits.max_recipients_per_connection,
      }
    end
  end
end

return module

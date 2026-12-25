-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Public SMTP reception. The base policy does not load this: activation belongs to the setup seal.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

local limits = {
  -- Idle sessions are cheap; memory is bounded by the budget jfm-start writes.
  max_connections = 200,
  max_submission_connections = 100,
  max_auth_failures = 3,
  max_sessions_per_source = 10,
  -- One source may hold this part of the budget with bodies not yet complete.
  source_share_divisor = 8,
  -- Measured: 24 MiB of stalled DATA cost kumod about 26 MiB, reserved at RCPT TO as percent of the limit.
  receive_percent = 125,
  -- Body copies per transaction: a single recipient measured 4.5, several targets about one each plus 12.
  single_target_copies = 6,
  session_overhead_copies = 12,
  -- IPv6 /48 share, so that one site cannot take it all with many /64.
  aggregate_share_divisor = 4,
  -- Entry lifetimes; idle outlasts client_timeout. A held reservation is renewed only up to its total age.
  idle_entry_seconds = 90,
  held_max_seconds = 300,
  -- The engine gives a TLS handshake no deadline: a stalled one is counted this long, and so is a failed one.
  handshake_entry_seconds = 30 * 60,
  -- A receive must be able to finish at this rate before its entry expires.
  slowest_receive_bytes_per_second = 256 * 1024,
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

-- Written at container start by jfm-start, the one place that derives them from the memory limit.
local LIMITS = '/run/jfm/limits/'

local function start_limit(name)
  local file = io.open(LIMITS .. name, 'rb')
  local content = file and file:read '*a'
  if file then file:close() end
  return content and math.tointeger(tonumber(content:match '^(%d+)\n$'))
end

local function projected_size(ceiling, ledger, ledger_path)
  local db
  local ok, rows = pcall(function()
    db = sqlite.open(PROJECTION)
    db:execute 'PRAGMA query_only = ON'
    return db:execute 'SELECT max_message_bytes FROM policy_settings'
  end)
  local closed = not db or pcall(function() db:close() end)
  assert(ok and closed and type(rows) == 'table' and #rows == 1, 'no projected size limit')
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

-- A dual-stack socket reports an IPv4 peer as [::ffff:a.b.c.d].
local function unmapped(address)
  return (address:gsub('^%[::[fF][fF][fF][fF]:([%d.]+)%]:', '%1:'))
end

-- IPv6 sources are counted by /64.
function module.source_key(address)
  address = unmapped(address)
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
  local peer = unmapped(tostring(conn_meta:get_meta 'received_from' or 'unknown')):match '^%[?([%x%.:]-)%]?:%d+$'
  message:prepend_header('Received', string.format('from %s ([%s])\r\n\tby %s with ESMTP%s id %s;\r\n\t%s',
    helo, peer or 'unknown', tostring(conn_meta:get_meta 'hostname' or 'localhost'),
    conn_meta:get_meta 'tls_cipher' and 'S' or '', tostring(message:id()), os.date '!%a, %d %b %Y %H:%M:%S +0000'))
end

-- The one entry point for activation: call at policy load, then the returned function inside init.lua's
-- 'init' handler, because the engine allows only one.
-- options: listen (list), hostname, tls_certificate, tls_private_key, scan_url, ledger_path and optionally
-- submission = { starttls (list), implicit_tls (list), bridge_url, credential_path }
function module.activate(options)
  local scan = dofile '/etc/jfm/kumo/inbound_scan.lua'
  scan.configure(options.scan_url)
  local delivery = dofile '/etc/jfm/kumo/local_delivery.lua'
  local ledger = dofile '/etc/jfm/kumo/smtp_ledger.lua'
  local path = options.ledger_path
  local submission = options.submission
  local auth = submission and dofile '/etc/jfm/kumo/submission.lua'
  -- Read where it is used: the engine's other Lua states never run the function that opens the listeners.
  local function bridge_credential()
    local file = io.open(submission.credential_path, 'rb')
    local content = file and file:read '*a'
    if file then file:close() end
    return content and content:match '^(%x+)%s*$'
  end
  -- Each listening port has exactly one path; a session of any other port is refused.
  local paths = {}
  local function assign(list, name)
    for _, listen in ipairs(list) do
      local port = assert(listen:match ':(%d+)$', 'listen address without port')
      assert(not paths[port] or paths[port] == name, 'one port cannot serve reception and submission')
      paths[port] = name
    end
  end
  assign(options.listen, 'public')
  if submission then
    assign(submission.starttls, 'submission')
    assign(submission.implicit_tls or {}, 'submission')
  end

  local function peer_of(conn_meta)
    local address = unmapped(tostring(conn_meta:get_meta 'received_from' or ''))
    return address:match '^%[?([%x%.:]-)%]?:%d+$' or 'unknown'
  end

  -- True on a submission port, false on a public one; an unknown path never counts as either.
  local function submitting(conn_meta)
    local name = conn_meta:get_meta 'jfm_path'
    if name ~= 'public' and name ~= 'submission' then kumo.reject(421, '4.3.0 Service not available') end
    return name == 'submission'
  end

  local function signed_in(conn_meta, seconds)
    local user, at = conn_meta:get_meta 'authn_id', conn_meta:get_meta 'jfm_auth_at'
    if not user or not at then return nil end
    return user, os.time() - at < seconds
  end

  local function sender_tenant(address, user)
    local ok, tenant = pcall(auth.sender_tenant, address, user)
    if not ok then
      kumo.log_error(tostring(tenant))
      kumo.reject(451, '4.3.0 Sender cannot be checked, try again later')
    end
    if not tenant then kumo.reject(550, '5.7.1 You may not send as this address') end
    return tenant
  end

  local budget, size_ceiling = start_limit 'memory-budget-bytes', start_limit 'max-message-bytes'
  local usable = budget ~= nil and size_ceiling ~= nil and size_ceiling >= 1

  local function source_of(conn_meta)
    return module.source_key(tostring(conn_meta:get_meta 'received_from' or ''))
  end

  -- source is '' once the body is complete: only unfinished receptions count against the source's share.
  local function reserve(conn_meta, source, bytes, seconds)
    local id = assert(conn_meta:get_meta 'jfm_session', 'session without ledger entry')
    local prefix = source:match '^(%x+:%x+:%x+):%x+$'
    local share = math.max(budget // limits.source_share_divisor, bytes)
    local aggregate = math.max(budget // limits.aggregate_share_divisor, bytes)
    local ok, taken = pcall(ledger.take_bytes, path, 'b' .. id, source, bytes, budget, share,
      prefix and prefix .. ':%' or '', aggregate, seconds)
    if not ok then kumo.log_error('Memory ledger unavailable: ', tostring(taken)) end
    if ok and taken then conn_meta:set_meta('jfm_entry_until', os.time() + seconds) end
    return ok and taken
  end

  -- Reservation states: false, 'held' (RCPT accepted), 'receiving' (354 sent), 'processing' (split).
  local function reserve_receive(conn_meta, seconds)
    local bytes = conn_meta:get_meta 'jfm_max_size' * limits.receive_percent // 100
    return reserve(conn_meta, source_of(conn_meta), bytes, seconds)
  end

  local function release(conn_meta)
    local ok, err = pcall(ledger.release, path, 'b' .. conn_meta:get_meta 'jfm_session')
    if ok then conn_meta:set_meta('jfm_state', false) else kumo.log_error('Ledger release failed: ', tostring(err)) end
  end

  local function receive_seconds(conn_meta)
    return math.max(limits.receive_entry_seconds,
      conn_meta:get_meta 'jfm_max_size' // limits.slowest_receive_bytes_per_second)
  end

  -- These two refusals come from reading the body; only after them the engine keeps the transaction.
  local function transaction_kept(status, response)
    return status == 552 and response == '5.3.4 message too big'
      or status == 500 and response == '5.2.3 line too long'
  end

  local function too_long_open(conn_meta)
    release(conn_meta)
    return 421, '4.7.0 Transaction open too long'
  end

  -- Moves the reservation on for one reply of the engine and returns the reply to send. After 354 and the
  -- STARTTLS 220 the pinned engine uses the socket unchecked: a 421 there makes it panic and exit.
  local function follow_reply(conn_meta, status, response)
    local state = conn_meta:get_meta 'jfm_state'
    if status == 354 then
      reserve_receive(conn_meta, receive_seconds(conn_meta))
      conn_meta:set_meta('jfm_state', 'receiving')
    elseif not state or status == 220 and response == 'Ready to Start TLS' then
      return status, response
    -- The pinned engine names no command for a successful RSET, only this text.
    elseif status == 221 or status == 421 or response == 'Reset state' then
      release(conn_meta)
    elseif state ~= 'held' then
      if transaction_kept(status, response) then
        if not reserve_receive(conn_meta, limits.idle_entry_seconds) then return too_long_open(conn_meta) end
        conn_meta:set_meta('jfm_state', 'held')
      else
        release(conn_meta)
      end
    elseif os.time() - conn_meta:get_meta 'jfm_held_since' >= limits.held_max_seconds then
      return too_long_open(conn_meta)
    elseif os.time() + limits.idle_entry_seconds - conn_meta:get_meta 'jfm_entry_until' >= limits.refresh_slack_seconds
      and not reserve_receive(conn_meta, limits.idle_entry_seconds) then
      -- Without a renewed entry the transaction would go on unaccounted.
      return too_long_open(conn_meta)
    end
    return status, response
  end

  -- A transaction above the budget could never be reserved: refuse it for good instead of deferring it.
  local hooks = { max_transaction_bytes = budget }

  function hooks.may_relay(conn_meta)
    return conn_meta:get_meta 'jfm_path' == 'submission' and conn_meta:get_meta 'jfm_auth_at' ~= nil
  end

  function hooks.new_transaction(conn_meta, sender)
    if conn_meta:get_meta 'jfm_state' then release(conn_meta) end
    conn_meta:set_meta('jfm_scan_tenant', false)
    conn_meta:set_meta('jfm_checked_recipient', false)
    conn_meta:set_meta('jfm_sender_tenant', false)
    conn_meta:set_meta('jfm_counted', false)
    if not submitting(conn_meta) then return end
    local user, fresh = signed_in(conn_meta, auth.start_seconds)
    if not user then kumo.reject(530, '5.7.0 Authentication required') end
    if not fresh then kumo.reject(421, '4.7.0 Sign-in expired, reconnect') end
    conn_meta:set_meta('jfm_sender_tenant', sender_tenant(tostring(sender), user))
  end

  -- One scope per transaction, decided here (contracts/mixed-recipient-policy.md).
  function hooks.check_recipient(conn_meta, address, resolved)
    conn_meta:set_meta('jfm_checked_recipient', false)
    if submitting(conn_meta) then
      -- A signed-in sender's mail is checked in its own tenant, wherever it goes.
      local sender = conn_meta:get_meta 'jfm_sender_tenant'
      if not sender then kumo.reject(530, '5.7.0 Authentication required') end
      conn_meta:set_meta('jfm_checked_recipient', { address = address, tenant = sender })
      return
    end
    local tenant = resolved and resolved.address == address and resolved.state == 'ready' and resolved.tenant
    if not tenant then
      kumo.reject(451, '4.3.0 Local recipient unavailable, try again')
    end
    local scope = conn_meta:get_meta 'jfm_scan_tenant'
    if scope and scope ~= tenant then
      kumo.reject(452, '4.5.3 Send this recipient in another transaction')
    end
    conn_meta:set_meta('jfm_checked_recipient', { address = address, tenant = tenant })
  end

  function hooks.before_body(conn_meta, address)
    local checked = conn_meta:get_meta 'jfm_checked_recipient'
    conn_meta:set_meta('jfm_checked_recipient', false)
    if not checked or checked.address ~= address then
      kumo.reject(451, '4.3.0 Local recipient unavailable, try again')
    end
    if not conn_meta:get_meta 'jfm_state' then
      if not reserve_receive(conn_meta, limits.idle_entry_seconds) then
        kumo.reject(452, '4.3.1 Insufficient system resources, try again later')
      end
      conn_meta:set_meta('jfm_state', 'held')
      conn_meta:set_meta('jfm_held_since', os.time())
    end
    -- Reuse this RCPT's server-side lookup; a second projection read could lose the binding.
    conn_meta:set_meta('jfm_scan_tenant', checked.tenant)
    -- Last of all checks, so a recipient refused for another reason is not counted.
    if submitting(conn_meta) then
      local user = signed_in(conn_meta, auth.finish_seconds)
      if not user then kumo.reject(530, '5.7.0 Authentication required') end
      if not auth.count_recipient(user, not conn_meta:get_meta 'jfm_counted') then
        kumo.reject(451, '4.7.1 Sending limit reached, try again later')
      end
      conn_meta:set_meta('jfm_counted', true)
    end
  end

  function hooks.before_copies(conn_meta, copies, message)
    local factor = copies == 1 and limits.single_target_copies or copies + limits.session_overhead_copies
    if not reserve(conn_meta, '', factor * #message:get_data(), limits.processing_entry_seconds) then
      kumo.reject(452, '4.3.1 Insufficient system resources, try again later')
    end
    conn_meta:set_meta('jfm_state', 'processing')
    local ok, err = pcall(ledger.refresh_session, path, 's' .. conn_meta:get_meta 'jfm_session',
      source_of(conn_meta), limits.processing_entry_seconds)
    conn_meta:set_meta('jfm_until', os.time() + limits.processing_entry_seconds)
    if not ok then kumo.log_error('Session ledger unavailable: ', tostring(err)) end
  end
  delivery.register(true, hooks)

  -- Read per connection: a new projected value applies to new sessions without a restart.
  kumo.on('smtp_server_get_dynamic_parameters', function(listener, conn_meta)
    local name = paths[tostring(listener):match ':(%d+)$']
    if not name then
      kumo.log_error('Session refused: no path for listener ', tostring(listener))
      kumo.reject(421, '4.3.0 Service not available')
    end
    conn_meta:set_meta('jfm_path', name)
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
    local seconds = limits.idle_entry_seconds
    if status == 354 then
      seconds = receive_seconds(conn_meta)
    elseif status == 220 and response == 'Ready to Start TLS' then
      seconds = limits.handshake_entry_seconds
    end
    status, response = follow_reply(conn_meta, status, response)
    local source = source_of(conn_meta)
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

  if submission then
    kumo.on('smtp_server_auth_plain', function(authz, authc, password, conn_meta, mechanism)
      if not submitting(conn_meta) then return false end
      local failures = conn_meta:get_meta 'jfm_auth_failures' or 0
      if failures >= limits.max_auth_failures then kumo.reject(421, '4.7.0 Too many failed sign-ins') end
      local address = peer_of(conn_meta)
      -- The bridge judges, counts and limits every attempt, also those no password check could accept.
      local verdict = auth.authenticate(submission.bridge_url, bridge_credential() or '',
        authz, authc, password, address)
      if verdict == 'unavailable' then kumo.reject(454, '4.7.0 Temporary authentication failure') end
      if verdict ~= 'ok' then
        conn_meta:set_meta('jfm_auth_failures', failures + 1)
        auth.log_failure(address, tostring(mechanism):upper() == 'LOGIN' and 'LOGIN' or 'PLAIN', authc)
        return false
      end
      conn_meta:set_meta('jfm_auth_at', os.time())
      return true
    end)
  end

  -- Sender rules and scan of one submitted message; the client's address stays out of the trace line.
  local function submitted(message, conn_meta)
    local user, fresh = signed_in(conn_meta, auth.finish_seconds)
    if not user then kumo.reject(530, '5.7.0 Authentication required') end
    if not fresh then kumo.reject(451, '4.7.0 Sign-in expired, reconnect and send again') end
    local ok, from = pcall(function()
      assert(#message:get_all_named_header_values 'From' == 1)
      return assert(message:from_header().email)
    end)
    if not ok then kumo.reject(550, '5.6.0 Exactly one From address is required') end
    local tenant = sender_tenant(from, user)
    if tenant ~= conn_meta:get_meta 'jfm_sender_tenant' then
      kumo.reject(550, '5.7.1 You may not send as this address')
    end
    message:set_meta('campaign', auth.campaign)
    message:prepend_header('Received', string.format('by %s with ESMTPSA id %s;\r\n\t%s',
      tostring(conn_meta:get_meta 'hostname'), tostring(message:id()), os.date '!%a, %d %b %Y %H:%M:%S +0000'))
    scan.check(message, conn_meta, { user = user, tenant = tenant })
  end

  kumo.on('smtp_server_message_received', function(message, conn_meta)
    delivery.received(message)
    local allowed = conn_meta:get_meta 'jfm_max_size' + limits.size_tolerance_bytes
    if #message:get_data() > allowed then
      -- Not the engine's text: this refusal ends the transaction.
      kumo.reject(552, '5.3.4 Message exceeds the size limit')
    end
    if submitting(conn_meta) then return submitted(message, conn_meta) end
    scan.check(message, conn_meta)
    received_header(message, conn_meta)
  end)

  return function()
    if not usable then error('Public listener not opened: missing or invalid limit file in ' .. LIMITS, 0) end
    if budget < size_ceiling * limits.receive_percent // 100 then
      error('Public listener not opened: memory budget cannot hold one message, see ' .. LIMITS, 0)
    end
    require_pem(options.tls_certificate, 'CERTIFICATE')
    require_pem(options.tls_private_key, 'PRIVATE KEY')
    if submission and not bridge_credential() then
      error('Submission listener not opened: no bridge credential', 0)
    end
    ledger.reset(path)
    local none = function() return kumo.serde.json_parse '[]' end
    local listeners = {}
    for _, listen in ipairs(options.listen) do listeners[#listeners + 1] = { listen } end
    if submission then
      for _, listen in ipairs(submission.starttls) do listeners[#listeners + 1] = { listen, { 'PLAIN', 'LOGIN' } } end
      -- Implicit TLS (465) is off unless it is named.
      for _, listen in ipairs(submission.implicit_tls or {}) do
        listeners[#listeners + 1] = { listen, { 'PLAIN', 'LOGIN' }, 'ImplicitTls' }
      end
    end
    local submission_listeners = #listeners - #options.listen
    for _, entry in ipairs(listeners) do
      local listen, mechanisms, tls_mode = entry[1], entry[2], entry[3]
      kumo.start_esmtp_listener {
        listen = listen,
        hostname = options.hostname,
        -- Empty lists: the defaults trust loopback to relay and offer AUTH PLAIN under TLS.
        relay_hosts = none(),
        smtp_auth_mechanisms = mechanisms or none(),
        tls_mode = tls_mode,
        tls_certificate = options.tls_certificate,
        tls_private_key = options.tls_private_key,
        invalid_line_endings = 'Deny',
        trace_headers = { received_header = false, supplemental_header = false },
        -- The engine counts per listener.
        -- Submission has its own total, so activating it takes no place from reception.
        max_connections = mechanisms and limits.max_submission_connections // submission_listeners
          or limits.max_connections // (#listeners - submission_listeners),
        client_timeout = limits.client_timeout,
        data_processing_timeout = limits.data_processing_timeout,
        max_recipients_per_message = limits.max_recipients_per_message,
        max_messages_per_connection = limits.max_recipients_per_connection,
      }
    end
  end
end

return module

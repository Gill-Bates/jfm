-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Sign-in, sender binding and failure log of authenticated submission; public_listener.lua owns the handlers.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

local PROJECTION = '/var/lib/jfm/projections/kumomta/current/policy.sqlite'
local max_name_bytes = 254

module.campaign = 'jfm-submission'
-- A signed-in session starts no mail after the first age and completes none after the second.
module.start_seconds, module.finish_seconds = 4 * 60, 5 * 60
-- Recipients per mailbox and mail over all mailboxes; the engine keeps these counters until it restarts.
module.message_limits = { '2000/h', '20/s' }

-- Read on every count, so a change applies without a restart. since names a new counter after a change.
function module.mailbox_limits(mailbox)
  local db
  local ok, row = pcall(function()
    db = sqlite.open(PROJECTION)
    db:execute 'PRAGMA query_only = ON'
    -- A generation from before this table means the defaults, never unlimited.
    if #db:execute "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'send_limits'" == 0 then
      return nil
    end
    return db:execute([[SELECT hour || ' ' || hour_since || ' ' || day || ' ' || day_since
      FROM send_limits WHERE mailbox = ?1]], mailbox)[1]
  end)
  local closed = not db or pcall(function() db:close() end)
  if not ok or not closed then error('Sending limit projection unavailable: ' .. tostring(row), 0) end
  if row == nil then return { '100/h', '500/d', since = { '0', '0' } } end
  local hour, hour_since, day, day_since = tostring(row):match '^(%d+) (%d+) (%d+) (%d+)$'
  assert(hour, 'Invalid sending limit projection')
  return { hour .. '/h', day .. '/d', since = { hour_since, day_since } }
end

local function within(name, spec)
  return not kumo.make_throttle(name, 'local:' .. spec):throttle().throttled
end

-- Whether one more accepted recipient fits; first_of_mail also counts the mail itself. No throttle can be
-- asked without counting, so the mailbox is asked first: a full one then takes nothing from the others.
function module.count_recipient(user, first_of_mail)
  local mailbox = tostring(user):lower()
  local limits = module.mailbox_limits(mailbox)
  for index, spec in ipairs(limits) do
    local since = limits.since and limits.since[index] or '0'
    -- '#' is in no projected address, so a suffixed name cannot equal another mailbox's.
    local name = 'jfm-send-' .. index .. '-' .. mailbox .. (since ~= '0' and '#' .. since or '')
    if not within(name, spec) then
      if within('jfm-send-noted-' .. mailbox, '1/h') then
        kumo.log_warn('Sending limit reached, ', spec, ' recipients: ', mailbox)
      end
      return false
    end
  end
  for index, spec in ipairs(first_of_mail and module.message_limits or {}) do
    if not within('jfm-send-all-' .. index, spec) then return false end
  end
  return true
end

-- Identities keep the bridge's 320-character limit (at most 1280 UTF-8 bytes); passwords are
-- capped more strictly at 1024 bytes. Reject, never truncate: a prefix is a different credential.
local function valid_credential(value, max_bytes, max_characters, empty_allowed)
  if type(value) ~= 'string' or #value > max_bytes or not empty_allowed and #value == 0 then return false end
  local length = utf8.len(value)
  if not length or length > max_characters then return false end
  for _, code in utf8.codes(value) do
    if code < 32 or code >= 127 and code <= 159 then return false end
  end
  return true
end

-- The bridge alone decides valid credentials; anything but its two verdicts means unknown.
function module.authenticate(url, credential, authz, user, password, address)
  if not valid_credential(authz, 1280, 320, true) or not valid_credential(user, 1280, 320, false)
    or not valid_credential(password, 1024, 1024, false) then return 'denied' end
  local ok, verdict = pcall(function()
    local request = kumo.http.build_client({ timeout = '22s' }):post(url)
    request:header('Authorization', 'Bearer ' .. credential)
    request:body(kumo.serde.json_encode { authz = authz, user = user, password = password, rip = address })
    local response = request:send()
    return response:status_code() == 200 and response:text() or nil
  end)
  if ok and (verdict == 'ok' or verdict == 'denied') then return verdict end
  -- A refusal by limit stays quiet, so an attack cannot fill the log with these lines.
  if not ok then kumo.log_warn('Sign-in bridge gave no verdict') end
  return 'unavailable'
end

-- CrowdSec reads this line, so a client-chosen name must not be able to forge another address or line.
function module.log_failure(address, mechanism, user)
  local name = tostring(user):gsub('[%c,%[%]()<>{}]', '?'):sub(1, max_name_bytes)
  io.stderr:write(string.format('warning: unknown[%s]: SASL %s authentication failed: %s, sasl_username=%s\n',
    address, mechanism, 'credentials rejected', name))
  io.stderr:flush()
end

-- The tenant when the mailbox may send as this address: its own, or an alias leading only to it.
function module.sender_tenant(sender, user)
  local local_part, domain = tostring(sender):match '^(.*)@([^@]+)$'
  if not domain then return nil end
  local address, mailbox = local_part:lower() .. '@' .. domain:lower(), tostring(user):lower()
  local db
  local ok, tenant = pcall(function()
    db = sqlite.open(PROJECTION)
    db:execute 'PRAGMA query_only = ON'
    local rows = db:execute([[SELECT a.tenant_id FROM senders AS a
      JOIN senders AS m ON m.address = ?2 AND m.mailbox = m.address AND m.tenant_id = a.tenant_id
      JOIN domains AS d ON d.name = substr(a.address, instr(a.address, '@') + 1)
        AND d.tenant_id = a.tenant_id AND d.enabled = 1
      JOIN domains AS md ON md.name = substr(m.address, instr(m.address, '@') + 1)
        AND md.tenant_id = m.tenant_id AND md.enabled = 1
      JOIN occupied AS o ON o.address = a.address AND o.tenant_id = a.tenant_id
      JOIN occupied AS mo ON mo.address = m.address AND mo.tenant_id = m.tenant_id
        AND mo.kind = 'mailbox' AND mo.receive_state IN ('ready','receive_blocked')
      WHERE a.address = ?1 AND a.mailbox = ?2
        AND ((o.kind = 'mailbox' AND a.address = m.address)
          OR (o.kind = 'alias' AND o.receive_state = 'ready'))]], address, mailbox)
    assert(type(rows) == 'table' and #rows <= 1, 'Invalid sender projection result')
    if #rows == 0 then return nil end
    assert(type(rows[1]) == 'string', 'Invalid sender identity')
    return rows[1]
  end)
  local closed = not db or pcall(function() db:close() end)
  if not ok or not closed then error('Sender projection unavailable: ' .. tostring(tenant), 0) end
  return tenant
end

return module

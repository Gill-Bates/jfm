-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Inbound Rspamd verdict during SMTP DATA: anything but a complete scan is 451 before the final 250.
-- Not loaded by the base policy. Contract: tests/filter_core/scan_contract.py holds the same rule.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

-- KumoMTA's HTTP client has no Unix socket support, so the caller names the URL; unset means 451.
local scan_url
local PROJECTION = '/var/lib/jfm/projections/kumomta/current/policy.sqlite'
local DNS_FAILURES = { R_SPF_DNSFAIL = true, R_DKIM_TEMPFAIL = true, DMARC_DNSFAIL = true, ARC_DNSFAIL = true }
local ACCEPT = { ['no action'] = true, ['add header'] = true, ['rewrite subject'] = true, greylist = true }

local function defer()
  kumo.reject(451, '4.7.1 Message could not be checked, try again later')
end

local function tenant_of(address)
  local local_part, domain = address:match '^(.*)@([^@]+)$'
  if not domain then
    return nil
  end
  local db = sqlite.open(PROJECTION)
  local ok, rows = pcall(function()
    db:execute 'PRAGMA query_only = ON'
    return db:execute('SELECT tenant_id FROM recipients WHERE address = ?', local_part .. '@' .. domain:lower())
  end)
  db:close()
  if not ok or type(rows) ~= 'table' or #rows ~= 1 then
    return nil
  end
  local row = rows[1]
  return tostring(type(row) == 'table' and (row.tenant_id or row[1]) or row)
end

-- Returns 'accept', 'reject' or 'defer'.
function module.decide(status, reply)
  if status ~= 200 or type(reply) ~= 'table' or reply.error or reply.is_skipped ~= false then
    return 'defer'
  end
  if type(reply.symbols) ~= 'table' then
    return 'defer'
  end
  for name in pairs(reply.symbols) do
    if DNS_FAILURES[name] or (name:sub(-5) == '_FAIL' and name ~= 'R_SPF_FAIL') then
      return 'defer'
    end
  end
  if reply.action == 'reject' then
    return 'reject'
  end
  if not ACCEPT[reply.action] or not reply.symbols.JFM_BAYES_BACKEND_OK then
    return 'defer'
  end
  return 'accept'
end

local function scan(message, tenant, conn_meta)
  local request = kumo.http.build_client({}):post(scan_url)
  request:timeout '15 seconds'
  request:header('Jfm-Tenant', tenant)
  request:header('From', tostring(message:sender()))
  request:header('Rcpt', tostring(message:recipient()))
  local peer = tostring(conn_meta:get_meta 'received_from' or '')
  request:header('IP', (peer:match '^%[(.*)%]:%d+$' or peer:match '^([^:]+):%d+$' or peer))
  request:header('Helo', tostring(conn_meta:get_meta 'ehlo_domain' or ''))
  request:body(message:get_data())
  local response = request:send()
  local status = response:status_code()
  return status, status == 200 and kumo.serde.json_parse(response:text()) or nil
end

function module.check(message, conn_meta)
  local found, tenant = pcall(tenant_of, tostring(message:recipient()))
  if not found or not tenant then
    defer()
  end
  -- One scope per connection until RCPT TO enforces it (contracts/mixed-recipient-policy.md).
  local scope = conn_meta:get_meta 'jfm_scan_tenant'
  if scope and scope ~= tenant then
    defer()
  end
  conn_meta:set_meta('jfm_scan_tenant', tenant)
  local ok, status, reply = pcall(scan, message, tenant, conn_meta)
  local verdict = ok and module.decide(status, reply) or 'defer'
  if verdict == 'reject' then
    kumo.reject(550, '5.7.1 Message rejected by content filter')
  elseif verdict ~= 'accept' then
    if not ok then
      kumo.log_error('inbound scan failed: ', tostring(status))
    end
    defer()
  end
end

function module.register(url)
  scan_url = url
  kumo.on('smtp_server_message_received', module.check)
end

return module

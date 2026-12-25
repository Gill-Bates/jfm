-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Inbound Rspamd verdict during SMTP DATA: anything but a complete scan is 451 before the final 250.
-- Not loaded by the base policy. Contract: tests/filter_core/scan_contract.py holds the same rule.
local kumo = require 'kumo'
local delivery = dofile '/etc/jfm/kumo/local_delivery.lua'
local module = {}

-- KumoMTA's HTTP client has no Unix socket support, so the caller names the URL; unset means 451.
local scan_url
local credential
local DNS_FAILURES = { R_SPF_DNSFAIL = true, R_DKIM_TEMPFAIL = true, DMARC_DNSFAIL = true, ARC_DNSFAIL = true }
local ACCEPT = { ['no action'] = true, ['add header'] = true, ['rewrite subject'] = true }

local function defer()
  kumo.reject(451, '4.7.1 Message could not be checked, try again later')
end

-- Without a parsed peer Rspamd would take the address from a sender-written Received header.
local function peer_address(address)
  -- An IPv4 peer of a dual-stack socket has to reach the lists as IPv4.
  local peer = address:gsub('^%[::[fF][fF][fF][fF]:([%d.]+)%]:', '%1:')
  local v6 = peer:match '^%[([%x:.]+)%]:%d+$'
  if v6 and select(2, v6:gsub(':', '')) >= 2 then
    return v6
  end
  local a, b, c, d = peer:match '^(%d+)%.(%d+)%.(%d+)%.(%d+):%d+$'
  if a and tonumber(a) <= 255 and tonumber(b) <= 255 and tonumber(c) <= 255 and tonumber(d) <= 255 then
    return table.concat({ a, b, c, d }, '.')
  end
  return nil
end

local function tenant_of(address)
  local resolved = delivery.resolve_recipient(address)
  return resolved.state == 'ready' and resolved.tenant or nil
end

-- Require complete list accounting and at least one answered list; failed lists may remain.
local function block_lists_usable(symbols)
  local status, count = symbols.JFM_DNSBL_STATUS, {}
  for _, option in ipairs(type(status) == 'table' and type(status.options) == 'table' and status.options or {}) do
    local key, value = tostring(option):match '^(%l+)=(%d+)$'
    if key then
      count[key] = tonumber(value)
    end
  end
  return count.configured ~= nil and count.answered ~= nil and count.failed ~= nil and count.configured >= 2
    and count.answered >= 1 and count.answered + count.failed == count.configured
end

-- Returns 'accept', 'reject' or 'defer'.
-- authenticated: kumod signed the sender in itself, so no block list was asked about the client.
function module.decide(status, reply, authenticated)
  if status ~= 200 or type(reply) ~= 'table' or reply.error or reply.is_skipped ~= false then
    return 'defer'
  end
  if type(reply.symbols) ~= 'table' then
    return 'defer'
  end
  for name in pairs(reply.symbols) do
    local tolerated = name == 'R_SPF_FAIL' or name:match '^JFM_BL_[A-Z0-9_]+_FAIL$'
    if DNS_FAILURES[name] or (name:sub(-5) == '_FAIL' and not tolerated) then
      return 'defer'
    end
  end
  if not (authenticated or block_lists_usable(reply.symbols)) then
    return 'defer'
  end
  if reply.action == 'reject' then
    return 'reject'
  end
  -- Rspamd's task_timeout can cut a virus scan off without any _FAIL symbol.
  if reply.symbols.JFM_AV_ACTIVE and not reply.symbols.JFM_AV_FINISHED then
    return 'defer'
  end
  if not ACCEPT[reply.action] or not reply.symbols.JFM_BAYES_BACKEND_OK then
    return 'defer'
  end
  return 'accept'
end

local function scan(message, tenant, conn_meta, user)
  local request = kumo.http.build_client({}):post(scan_url)
  if scan_url == 'https://127.0.0.2:11333/checkv2' then
    if not credential then
      credential = kumo.secrets.load '/run/jfm/scan-identity/credential'
    end
    request:bearer_auth(credential)
  end
  request:timeout '15 seconds'
  request:header('Jfm-Tenant', tenant)
  if user then request:header('User', user) end
  request:header('From', tostring(message:sender()))
  local recipient = tostring(message:recipient())
  -- An expanded target is internal: rules and history apply to the address the sender used.
  request:header('Rcpt', (message:get_meta('jfm_accepted') or {})[recipient] or recipient)
  local peer = peer_address(tostring(conn_meta:get_meta 'received_from' or ''))
  request:header('IP', assert(peer, 'no peer address'))
  request:header('Helo', tostring(conn_meta:get_meta 'ehlo_domain' or ''))
  request:body(message:get_data())
  local response = request:send()
  local status = response:status_code()
  return status, status == 200 and kumo.serde.json_parse(response:text()) or nil
end

function module.apply_signature(message, reply)
  local symbols = reply.symbols
  local signature = reply['dkim-signature']
  if not symbols.JFM_DKIM_SELECTED then
    return symbols.JFM_DKIM_UNSIGNED ~= nil and signature == nil and symbols.JFM_DKIM_UNAVAILABLE == nil
      and symbols.DKIM_SIGNED == nil
  end
  if not symbols.DKIM_SIGNED or symbols.JFM_DKIM_UNAVAILABLE or symbols.JFM_DKIM_UNSIGNED then return false end
  if type(signature) == 'table' then
    if #signature ~= 1 then return false end
    signature = signature[1]
  end
  if type(signature) ~= 'string' or #signature > 16384 or signature:find '\0' then return false end
  -- Only an RFC header fold may introduce a line: no second header from a malformed scanner response.
  local unfolded = signature:gsub('\r?\n[ \t]+', ' ')
  if unfolded:find '[\r\n]' or not unfolded:match '^v=1;' then return false end
  message:remove_all_named_headers 'DKIM-Signature'
  message:prepend_header('DKIM-Signature', signature)
  return true
end

-- sender: { user, tenant } of a signed-in submission, whose recipient may be foreign.
function module.check(message, conn_meta, sender)
  local found, tenant = true, sender and sender.tenant
  if not sender then found, tenant = pcall(tenant_of, tostring(message:recipient())) end
  if not found or not tenant then
    defer()
  end
  -- Backstop for a policy without the RCPT TO hook (contracts/mixed-recipient-policy.md).
  local scope = conn_meta:get_meta 'jfm_scan_tenant'
  if scope and scope ~= tenant then
    defer()
  end
  conn_meta:set_meta('jfm_scan_tenant', tenant)
  local ok, status, reply = pcall(scan, message, tenant, conn_meta, sender and sender.user)
  local verdict = ok and module.decide(status, reply, sender ~= nil) or 'defer'
  if verdict == 'reject' then
    kumo.reject(550, '5.7.1 Message rejected by content filter')
  elseif verdict ~= 'accept' then
    if not ok then
      kumo.log_error('inbound scan failed for ', tostring(message:id()), ': ', tostring(status))
    end
    if not sender and ok and reply and type(reply.symbols) == 'table' and not block_lists_usable(reply.symbols) then
      kumo.log_warn 'inbound mail deferred: fewer than two DNS block lists configured or none answered'
    end
    defer()
  end
  if sender and scan_url == 'https://127.0.0.2:11333/checkv2' and not module.apply_signature(message, reply) then
    defer()
  end
  return reply
end

module.tenant_of = tenant_of

function module.configure(url)
  scan_url = url
end

function module.register(url)
  module.configure(url)
  kumo.on('smtp_server_message_received', module.check)
end

return module

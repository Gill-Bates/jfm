-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native local routing. The base policy does not load this before installation activation.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}
local socket_path = '/run/jfm/lmtp/lmtp'

function module.received(message)
  message:set_force_sync(true)
end

local function lookup(query, value)
  local db
  local ok, result = pcall(function()
    -- The pinned native binding accepts filesystem paths, not URI/open flags.
    -- Broker-owned read-only files plus query_only prevent engine writes.
    db = sqlite.open('/var/lib/jfm/projections/kumomta/current/policy.sqlite')
    db:execute('PRAGMA query_only = ON')
    return db:execute(query, value)
  end)
  if db then db:close() end
  if not ok then error('Local routing projection unavailable') end
  if type(result) ~= 'table' then return {} end
  return result
end

function module.register()
  dofile('/etc/jfm/kumo/delivery_reports.lua').register()
  kumo.on('smtp_server_message_received', module.received)

  kumo.on('get_listener_domain', function(domain)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', string.lower(domain))
    return kumo.make_listener_domain { relay_to = #rows == 1 }
  end)

  kumo.on('smtp_server_rcpt_to', function(recipient)
    -- This first route supports direct mailboxes only; aliases need their own expansion contract.
    local local_part, domain = tostring(recipient):match('^(.*)@([^@]+)$')
    if not domain then kumo.reject(550, 'Invalid local recipient') end
    local address = local_part .. '@' .. string.lower(domain)
    local rows = lookup([[SELECT r.address FROM recipients AS r
      JOIN domains AS d ON r.tenant_id = d.tenant_id
      WHERE r.address = ? AND r.target = r.address
      AND substr(r.address, instr(r.address, '@') + 1) = d.name]], address)
    if #rows ~= 1 then kumo.reject(550, 'Unknown local recipient or relaying denied') end
  end)

  kumo.on('get_queue_config', function(domain, tenant, campaign)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', string.lower(domain))
    if #rows ~= 1 then
      -- Generated reports transfer to the existing native SMTP spool, even when DNS is unavailable.
      if campaign == 'jfm-delivery-report' then return kumo.make_queue_config {} end
      error('No local delivery route')
    end
    return kumo.make_queue_config {
      protocol = { smtp = { mx_list = {
        { name = 'localhost', addr = socket_path },
      } } },
    }
  end)

  kumo.on('get_egress_path_config', function(domain, source, site_name)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', string.lower(domain))
    if #rows ~= 1 or not site_name:find(socket_path, 1, true) then
      return kumo.make_egress_path {}
    end
    return kumo.make_egress_path {
      use_lmtp = true,
      enable_tls = 'Disabled',
    }
  end)
end

return module

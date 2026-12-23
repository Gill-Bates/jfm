-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native local routing. The base policy does not load this before installation activation.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

local function lookup(query, value)
  local db = sqlite.open('/var/lib/jfm/projections/kumomta/current/policy.sqlite')
  local ok, result = pcall(function()
    db:execute('PRAGMA query_only = ON')
    return db:execute(query, value)
  end)
  db:close()
  if not ok then error('Local routing projection unavailable') end
  if type(result) ~= 'table' then return {} end
  return result
end

function module.register()
  kumo.on('get_listener_domain', function(domain)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', domain)
    return kumo.make_listener_domain { relay_to = #rows == 1 }
  end)

  kumo.on('smtp_server_rcpt_to', function(recipient)
    -- This first route supports direct mailboxes only; aliases need their own expansion contract.
    local rows = lookup([[SELECT r.address FROM recipients AS r
      JOIN domains AS d ON r.tenant_id = d.tenant_id
      WHERE r.address = ? AND r.target = r.address
      AND substr(r.address, instr(r.address, '@') + 1) = d.name]], tostring(recipient))
    if #rows ~= 1 then kumo.reject(550, 'Unknown local recipient or relaying denied') end
  end)

  kumo.on('get_queue_config', function(domain)
    local rows = lookup('SELECT name FROM domains WHERE name = ?', domain)
    if #rows ~= 1 then error('No local delivery route') end
    return kumo.make_queue_config {
      protocol = { smtp = { mx_list = {
        { name = 'localhost', addr = '/run/jfm/lmtp/lmtp' },
      } } },
    }
  end)

  kumo.on('get_egress_path_config', function()
    return kumo.make_egress_path {
      use_lmtp = true,
      enable_tls = 'Disabled',
    }
  end)
end

return module
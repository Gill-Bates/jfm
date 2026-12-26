-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
local kumo = require 'kumo'
kumo.on('main', function()
  local input = io.read(4097)
  assert(input and #input <= 4096, 'Invalid request')
  local request = kumo.serde.json_parse(input)
  local function domain(value)
    if type(value) ~= 'string' or #value > 253 or not value:find('.', 1, true)
      or value:find('..', 1, true) or value:sub(1,1) == '.' or value:sub(-1) == '.' then return false end
    for label in value:gmatch('[^.]+') do
      if #label > 63 or not label:match('^[a-z0-9][a-z0-9%-]*$') or not label:match('[a-z0-9]$') then return false end
    end
    return true
  end
  assert(domain(request.domain) and domain(request.hostname), 'Invalid domain')
  for key in pairs(request) do
    assert(key == 'domain' or key == 'hostname' or key == 'addresses', 'Invalid field')
  end
  assert(type(request.domain) == 'string' and type(request.hostname) == 'string'
    and type(request.addresses) == 'table' and #request.addresses <= 8, 'Invalid request')
  kumo.dns.define_resolver('monitor', {Hickory={name_servers={'127.0.0.1:5335'},
    options={timeout='1s', attempts=1, use_hosts_file='Never'}}})
  local rows = {}
  local seen = {}
  for index, ip in pairs(request.addresses) do
    assert(type(index) == 'number' and index >= 1 and index <= #request.addresses and index % 1 == 0
      and type(ip) == 'string' and #ip <= 45 and ip:match('^[0-9a-f:.]+$') and not seen[ip], 'Invalid address')
    seen[ip] = true
  end
  for _, ip in ipairs(request.addresses) do
    for _, sender in ipairs({'postmaster@' .. request.domain, ''}) do
      local msg = kumo.make_message(sender, 'postmaster@' .. request.domain, 'Subject: SPF observation\r\n\r\n')
      msg:set_meta('received_from', ip:find(':', 1, true) and '[' .. ip .. ']:25' or ip .. ':25')
      msg:set_meta('ehlo_domain', request.hostname)
      msg:set_meta('hostname', request.hostname)
      local result = kumo.spf.check_msg(msg, 'monitor')
      rows[#rows+1] = {address=ip, sender=sender, helo=request.hostname,
        policy=sender == '' and request.hostname or request.domain, disposition=result.disposition}
    end
  end
  print(kumo.serde.json_encode({protocol=1, queries=rows}))
end)

-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
local ucl = require 'ucl'
local resolver_module = require 'rspamd_resolver'
local ip_module = require 'rspamd_ip'
local parser = ucl.parser()
local input = io.read(4097)
assert(input and #input <= 4096, 'Invalid request')
assert(parser:parse_string(input), 'Invalid JSON')
local request = parser:get_object()
local function label(value)
  return type(value) == 'string' and #value >= 1 and #value <= 63
    and value:match('^[a-z0-9][a-z0-9%-]*$') and value:match('[a-z0-9]$')
end
local function domain(value)
  if type(value) ~= 'string' or #value > 253 or not value:find('.', 1, true)
    or value:find('..', 1, true) or value:sub(1, 1) == '.' or value:sub(-1) == '.' then return false end
  for part in value:gmatch('[^.]+') do if not label(part) then return false end end
  return true
end
assert(type(request) == 'table' and request.protocol == 1 and domain(request.domain)
  and type(request.selectors) == 'table' and #request.selectors <= 4, 'Invalid request')
for key in pairs(request) do
  assert(key == 'protocol' or key == 'domain' or key == 'selectors' or key == 'hostname' or key == 'addresses',
    'Invalid request field')
end
local queries = {{kind='mx', name=request.domain}, {kind='txt', name=request.domain}}
local seen = {}
for index, selector in pairs(request.selectors) do
  assert(type(index) == 'number' and index >= 1 and index <= #request.selectors
    and index % 1 == 0 and label(selector) and not seen[selector], 'Invalid selector')
  seen[selector] = true
end
for _, selector in ipairs(request.selectors) do
  local name = selector .. '._domainkey.' .. request.domain
  assert(#name <= 253, 'Invalid query name')
  queries[#queries + 1] = {kind='txt', name=name}
end
local targets = {}
if request.hostname ~= nil then
  assert(domain(request.hostname) and type(request.addresses) == 'table' and #request.addresses <= 8, 'Invalid host')
  for index in pairs(request.addresses) do
    assert(type(index) == 'number' and index % 1 == 0 and index >= 1 and index <= #request.addresses,
      'Invalid address index')
  end
  for _, row in ipairs({{kind='txt', name='_dmarc.' .. request.domain}, {kind='txt', name=request.hostname},
      {kind='a', name=request.hostname}, {kind='aaaa', name=request.hostname}}) do
    assert(#row.name <= 253, 'Invalid name')
    queries[#queries+1] = row
  end
  for _, address in ipairs(request.addresses) do
    local ip = assert(ip_module.from_string(address), 'Invalid IP')
    assert(ip:is_valid() and ip:tostring() == address and targets[address] == nil, 'Invalid canonical IP')
    local name = table.concat(ip:inversed_str_octets(), '.') ..
      (ip:get_version() == 4 and '.in-addr.arpa' or '.ip6.arpa')
    queries[#queries+1] = {kind='ptr', name=name}
    targets[name] = address
    targets[address] = true
  end
else assert(request.addresses == nil, 'Missing hostname') end
assert(rspamd_config:load_ucl('/etc/jfm/dns-observe.conf'), 'Cannot load DNS configuration')
assert(rspamd_config:parse_rcl(), 'Cannot parse DNS configuration')
local resolver = assert(resolver_module.init(rspamadm_ev_base, rspamd_config), 'Cannot initialize resolver')
local completed, emitted = 0, false
local function finish(row, records, err)
  if row.records ~= nil then return end
  row.records, row.error = records or {}, err or ''
  completed = completed + 1
  if completed == #queries and not emitted then
    emitted = true
    print(ucl.to_format({protocol=1, domain=request.domain, queries=queries}, 'json-compact'))
  end
end
for _, row in ipairs(queries) do
  local callback = function(_, name, records, err)
    if name ~= row.name then finish(row, nil, 'invalid callback')
    else
      if row.kind == 'a' or row.kind == 'aaaa' then
        local values = {}
        for _, value in ipairs(records or {}) do values[#values+1] = tostring(value) end
        records = values
      end
      finish(row, records, err)
    end
  end
  local params = {name=targets[row.name] or row.name, session=rspamadm_session, callback=callback}
  local scheduled
  if row.kind == 'aaaa' then scheduled = resolver:resolve('aaaa', params)
  else scheduled = resolver['resolve_' .. row.kind](resolver, params) end
  if not scheduled then
    finish(row, nil, 'request not scheduled')
  end
end

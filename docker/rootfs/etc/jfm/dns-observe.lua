-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
local ucl = require 'ucl'
local resolver_module = require 'rspamd_resolver'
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
  assert(key == 'protocol' or key == 'domain' or key == 'selectors', 'Invalid request field')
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
    else finish(row, records, err) end
  end
  local method = row.kind == 'mx' and resolver.resolve_mx or resolver.resolve_txt
  if not method(resolver, {name=row.name, session=rspamadm_session, callback=callback}) then
    finish(row, nil, 'request not scheduled')
  end
end

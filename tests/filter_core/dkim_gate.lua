-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Run with the pinned image's rspamadm LuaJIT; task doubles do not prove native HTTP caller isolation.
local gate = dofile '/etc/jfm/rspamd/dkim_gate.lua'
local credential = string.rep('a', 64)

local function task(worker, header)
  return {
    get_worker = function()
      return worker and { get_type = function() return worker end } or nil
    end,
    get_request_header = function(_, name)
      assert(name == 'Authorization')
      return header
    end,
  }
end

assert(gate.authenticated(task('normal', 'Bearer ' .. credential), credential))
for _, worker in ipairs { 'controller', 'proxy', 'rspamd_proxy' } do
  assert(not gate.authenticated(task(worker, 'Bearer ' .. credential), credential))
end
assert(not gate.authenticated(task(nil, 'Bearer ' .. credential), credential))
assert(not gate.authenticated(task('normal', nil), credential))
for _, header in ipairs {
  'Bearer ' .. string.rep('b', 64),
  'Bearer ' .. credential:sub(2),
  'bearer ' .. credential,
  'Bearer ' .. credential .. ',Bearer ' .. credential,
  'Bearer ' .. credential .. '\n',
  'Bearer ' .. credential .. '\0',
} do
  assert(not gate.authenticated(task('normal', header), credential))
end
for _, token in ipairs { '', credential .. 'a', string.rep('A', 64), string.rep('x', 64) } do
  assert(not gate.authenticated(task('normal', 'Bearer ' .. token), token))
end
assert(not gate.authenticated(task('normal', 'Bearer ' .. credential), nil))
assert(not gate.authenticated({ get_worker = function() error('worker unavailable') end }, credential))
assert(not gate.authenticated({ get_worker = function() return { get_type = function() error('unknown') end } end }, credential))
local original_open = io.open
io.open = function(path, mode)
  if path == '/run/jfm/scan-identity/server-credential' then
    return { read = function() return credential .. '\n' end, close = function() end }
  end
  return original_open(path, mode)
end
local settings = { version = 1, signing = {
  { domain = 'example.test', tenant_id = 'tenant1', selector = 'sel1',
  },
} }
package.loaded.ucl = { parser = function()
  return { parse_file = function() return true end, get_object = function() return settings end }
end }
package.loaded.rspamd_logger = { infox = function() end }
local request = task('normal', 'Bearer ' .. credential)
request.get_request_header = function(_, name)
  if name == 'Authorization' then return 'Bearer ' .. credential end
  if name == 'Jfm-Tenant' then return 'tenant1' end
end
request.get_user = function() return 'a@example.test' end
request.get_from = function() return { { domain = 'example.test' } } end
local signals = {}
request.insert_result = function(_, name) signals[name] = true end
local selected = gate.condition(request)
assert(selected and selected.selector == 'sel1' and selected.key == '/var/lib/jfm/dkim/example.test/sel1/private.key')
settings.signing[1].key_path = '/etc/shadow'
assert(gate.condition(request) == nil and signals.JFM_DKIM_UNAVAILABLE)
settings.signing[1].key_path = nil
settings.signing[1].tenant_id = 'foreign'
assert(gate.condition(request) == nil)
settings.signing = {}
assert(gate.condition(request) == nil and signals.JFM_DKIM_UNSIGNED)
request.get_user = function() return nil end
assert(gate.condition(request) == nil)
io.open = original_open
print('PASS native comparator and simulated signing-caller authorization')

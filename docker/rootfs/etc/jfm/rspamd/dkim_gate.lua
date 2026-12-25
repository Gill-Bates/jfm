-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Signing authorization is checked in the signer itself, never inferred from HTTP User or loopback.
local ffi = require 'ffi'
ffi.cdef 'int sodium_memcmp(const void *, const void *, size_t);'
local compare = ffi.C.sodium_memcmp
local module = {}
local TOKEN_BYTES = 64

function module.authenticated(task, credential)
  if type(credential) ~= 'string' or #credential ~= TOKEN_BYTES or not credential:match '^[a-f0-9]+$' then
    return false
  end
  local ok, permitted = pcall(function()
    local worker = task:get_worker()
    if not worker or worker:get_type() ~= 'normal' then return false end
    local supplied = task:get_request_header('Authorization')
    if supplied == nil then return false end
    supplied = tostring(supplied)
    if #supplied ~= TOKEN_BYTES + 7 or supplied:sub(1, 7) ~= 'Bearer ' then return false end
    return compare(supplied:sub(8), credential, TOKEN_BYTES) == 0
  end)
  return ok and permitted == true
end

function module.condition(task)
  local ok, selected = pcall(function()
    local file = assert(io.open('/run/jfm/scan-identity/server-credential', 'rb'))
    local credential = file:read(TOKEN_BYTES + 2)
    file:close()
    credential = credential and credential:gsub('\n$', '')
    if not module.authenticated(task, credential) then return nil end
    local user = task:get_user()
    if not user then return nil end
    local tenant = task:get_request_header('Jfm-Tenant')
    local header, envelope = task:get_from('mime'), task:get_from('smtp')
    if not tenant or not header or not header[1] or header[2] or not envelope or not envelope[1] then return nil end
    local domain = header[1].domain
    if type(domain) ~= 'string' or #domain > 253 or not domain:match '^[a-z0-9][a-z0-9.-]+$' then return nil end
    local parser = require('ucl').parser()
    assert(parser:parse_file('/var/lib/jfm/projections/rspamd/current/settings.json'))
    local settings = parser:get_object()
    assert(type(settings) == 'table' and type(settings.signing) == 'table')
    for _, entry in ipairs(settings.signing) do
      if entry.domain == domain then
        assert(entry.tenant_id == tostring(tenant))
        assert(type(entry.selector) == 'string' and #entry.selector >= 1 and #entry.selector <= 63)
        assert(entry.selector:match '^[a-z0-9][a-z0-9-]*$' and entry.selector:sub(-1) ~= '-')
        local path = '/var/lib/jfm/dkim/' .. domain .. '/' .. entry.selector .. '/private.key'
        assert(entry.key_path == nil)
        task:insert_result('JFM_DKIM_SELECTED', 1, entry.selector)
        return { domain = domain, selector = entry.selector, key = path }
      end
    end
    task:insert_result('JFM_DKIM_UNSIGNED', 1)
    require('rspamd_logger').infox(task, 'jfm_dkim: domain=%s has no active signing key', domain)
    return nil
  end)
  if not ok then
    task:insert_result('JFM_DKIM_UNAVAILABLE', 1)
    return nil
  end
  return selected
end

return module

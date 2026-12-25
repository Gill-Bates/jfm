-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- JFM_BAYES_BACKEND_OK: the store answered this scan's Bayes query. It does not prove that Bayes scored.
-- Wraps an internal interface of pinned Rspamd 4.3.4; if it changes, the symbol vanishes and mail is deferred.

dofile '/etc/jfm/rspamd/zip_guard.lua'

local backend = require "lua_bayes_redis"
local init_statfile = backend.lua_bayes_init_statfile

backend.lua_bayes_init_statfile = function(...)
  local classify, learn = init_statfile(...)
  if not classify then
    return classify, learn
  end
  return function(task, expanded_key, id, class_labels, stat_tokens, callback)
    return classify(task, expanded_key, id, class_labels, stat_tokens, function(cb_task, ok, data)
      cb_task:cache_set(ok and 'jfm_bayes_answered' or 'jfm_bayes_failed', true)
      return callback(cb_task, ok, data)
    end)
  end, learn
end

rspamd_config:register_symbol({
  name = 'JFM_BAYES_BACKEND_OK',
  type = 'postfilter',
  flags = 'empty,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    if task:cache_get('jfm_bayes_answered') and not task:cache_get('jfm_bayes_failed') then
      task:insert_result('JFM_BAYES_BACKEND_OK', 1.0)
    end
  end,
})

-- JFM_DNSBL_STATUS counts the block lists of this scan for the SMTP side (MP-ADR-025).
local rspamd_logger = require 'rspamd_logger'

for _, name in ipairs { 'JFM_DKIM_SELECTED', 'JFM_DKIM_UNSIGNED', 'JFM_DKIM_UNAVAILABLE' } do
  rspamd_config:register_symbol { name = name, type = 'virtual', score = 0 }
end
local rspamd_util = require 'rspamd_util'
local ucl = require 'ucl'
local SELECTION = rspamd_paths.CONFDIR .. '/jfm-dnsbl.inc'
local ENTRY_KEYS = { zone = true, codes = true, ipv6 = true }
local MAX_ZONE = 189 -- a reversed IPv6 address takes 64 of the 253 characters of a DNS name
local PROVISIONAL_SCORE = 3.0 -- W3.2 sets the final scores
local task_timeout = tonumber((rspamd_config:get_all_opt('options') or {}).task_timeout) or 8.0

local function printable(value)
  return (tostring(value):gsub('%c', '?'))
end

local function zone_error(zone)
  if type(zone) ~= 'string' or #zone > MAX_ZONE or not zone:find('.', 1, true) then
    return 'zone is not a DNS zone name'
  end
  for label in (zone .. '.'):gmatch '([^.]*)%.' do
    if #label > 63 or not label:match '^[a-z0-9-]+$' or label:match '^-' or label:match '-$' then
      return 'zone is not a lower-case DNS zone name without a trailing dot'
    end
  end
end

local function is_listing_code(code)
  local b, c, d = tostring(code):match '^127%.(%d+)%.(%d+)%.(%d+)$'
  if not b then
    return false
  end
  for _, octet in ipairs { b, c, d } do
    if tostring(tonumber(octet)) ~= octet or tonumber(octet) > 255 then
      return false
    end
  end
  return not (b == '255' and c == '255') -- 127.255.255.0/24 carries provider refusals
end

local function entry_error(name, entry, lists)
  if not tostring(name):match '^[a-z0-9_]+$' or type(entry) ~= 'table' then
    return 'name or block is invalid'
  end
  for key in pairs(entry) do
    if not ENTRY_KEYS[key] then
      return 'unsupported key ' .. printable(key)
    end
  end
  local problem = zone_error(entry.zone)
  if problem then
    return problem
  end
  if type(entry.ipv6) ~= 'boolean' then
    return 'ipv6 must be true or false'
  end
  if type(entry.codes) ~= 'table' or #entry.codes == 0 then
    return 'codes must be a non-empty array'
  end
  for _, code in pairs(entry.codes) do
    if not is_listing_code(code) then
      return 'not a listing code: ' .. printable(code)
    end
  end
  for _, other in ipairs(lists) do
    local a, b = '.' .. entry.zone, '.' .. other.zone
    if a:sub(-#b) == b or b:sub(-#a) == a then
      return 'zone overlaps list ' .. other.name
    end
  end
end

local function selected_lists()
  local parser = ucl.parser()
  local ok, err = parser:parse_file(SELECTION)
  local selection = ok and parser:get_object() or {}
  if not ok then
    rspamd_logger.errx(rspamd_config, 'jfm_dnsbl: %s is not readable: %s', SELECTION, err)
  end
  for key in pairs(selection) do
    if key ~= 'lists' then
      rspamd_logger.errx(rspamd_config, 'jfm_dnsbl: rejected unsupported section %s', printable(key))
    end
  end
  local entries, names, lists = type(selection.lists) == 'table' and selection.lists or {}, {}, {}
  for name in pairs(entries) do
    names[#names + 1] = name
  end
  table.sort(names, function(a, b) return tostring(a) < tostring(b) end)
  for _, name in ipairs(names) do
    local entry = entries[name]
    local problem = entry_error(name, entry, lists)
    if problem then
      rspamd_logger.errx(rspamd_config, 'jfm_dnsbl: rejected list %s: %s', printable(name), problem)
    else
      lists[#lists + 1] = { name = name, symbol = 'JFM_BL_' .. name:upper(), zone = entry.zone,
        codes = entry.codes, ipv6 = entry.ipv6 }
    end
  end
  return lists
end

local lists = selected_lists()
config['rbl'] = config['rbl'] or {}
config['rbl']['rbls'] = config['rbl']['rbls'] or {}
for _, list in ipairs(lists) do
  config['rbl']['rbls']['jfm_' .. list.name] = {
    symbol = list.symbol,
    rbl = list.zone,
    checks = { 'from' },
    ipv4 = true,
    ipv6 = list.ipv6,
    unknown = true,
    disable_monitoring = true,
    ignore_whitelist = true,
    exclude_local = false,
    exclude_users = true,
    returncodes = { [list.symbol .. '_LISTED'] = list.codes },
    returncodes_matcher = 'equality',
  }
  rspamd_config:set_metric_symbol {
    name = list.symbol .. '_LISTED',
    score = PROVISIONAL_SCORE,
    group = 'jfm_dnsbl',
    description = 'Client address is on a selected IP block list',
  }
end
for _, family in ipairs { 'ipv4', 'ipv6' } do
  local count = 0
  for _, list in ipairs(lists) do
    count = count + ((family == 'ipv4' or list.ipv6) and 1 or 0)
  end
  if count < 2 then
    rspamd_logger.errx(rspamd_config,
      'jfm_dnsbl: configuration error: %s IP block list(s) for %s, 2 required; inbound mail gets 451', count, family)
  end
end

-- Wraps resolve_a of pinned Rspamd 4.3.4, which the rbl module uses to submit: only a delivered and
-- processed answer marks a list. If the interface changes, no mark is set and mail is deferred.
local function observed_callback(task, zone, query, callback)
  return function(resolver, name, results, err, ...)
    callback(resolver, name, results, err, ...)
    if name ~= query then
      return
    end
    -- rdns reports NXDOMAIN as 'no records with this name'; an empty reply is 'requested record is not found'.
    local usable = err == 'no records with this name' or (not err and results and #results > 0)
    task:cache_set('jfm_dnsbl:' .. zone, usable and 'answered' or 'failed')
  end
end

local observing = false
local function observe_answers(task)
  local metatable = not observing and getmetatable(task:get_resolver())
  local methods = metatable and metatable.__index
  if type(methods) ~= 'table' or type(methods.resolve_a) ~= 'function' then
    return
  end
  local resolve_a = methods.resolve_a
  methods.resolve_a = function(self, params, ...)
    if type(params) == 'table' and params.task and params.callback then
      local ip = params.task:get_from_ip()
      if ip and ip:is_valid() then
        -- Match the native RBL from-IP query, not an SPF/other lookup below the same zone.
        -- The pinned native IP parser already normalizes IPv4-mapped IPv6 addresses.
        local reversed = table.concat(ip:inversed_str_octets(), '.')
        local ipv6 = ip:get_version() == 6
        for _, list in ipairs(lists) do
          if (list.ipv6 or not ipv6) and params.name == reversed .. '.' .. list.zone then
            local copy = {}
            for key, value in pairs(params) do
              copy[key] = value
            end
            copy.callback = observed_callback(params.task, list.zone, params.name, params.callback)
            return resolve_a(self, copy, ...)
          end
        end
      end
    end
    return resolve_a(self, params, ...)
  end
  observing = true
end

rspamd_config:register_symbol({
  name = 'JFM_DNSBL_OBSERVE',
  type = 'prefilter',
  flags = 'empty,nostat',
  priority = 5,
  score = 0.0,
  callback = observe_answers,
})

rspamd_config:register_symbol({
  name = 'JFM_DNSBL_STATUS',
  type = 'postfilter',
  flags = 'empty,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    if task:get_user() then
      return
    end
    local ip = task:get_from_ip()
    if not ip or not ip:is_valid() then
      return
    end
    local ipv6 = ip:get_version() == 6
    -- A task cut off by its timeout may still have other queries without any answer.
    local late = rspamd_util.get_time() - task:get_timeval(true) >= task_timeout * 0.9
    local configured, answered, failed, names = 0, 0, 0, {}
    for _, list in ipairs(lists) do
      if list.ipv6 or not ipv6 then
        configured = configured + 1
        local state = task:cache_get('jfm_dnsbl:' .. list.zone)
        if task:has_symbol(list.symbol .. '_FAIL') or task:has_symbol(list.symbol) or state == 'failed' then
          failed = failed + 1
          names[#names + 1] = list.symbol
        elseif state == 'answered' and not late then
          answered = answered + 1
        end
      end
    end
    if failed > 0 or answered + failed < configured then
      rspamd_logger.warnx(task, 'jfm_dnsbl: configured=%s answered=%s failed=%s failed_lists=%s',
        configured, answered, failed, table.concat(names, ','))
    end
    task:insert_result('JFM_DNSBL_STATUS', 1.0,
      { 'configured=' .. configured, 'answered=' .. answered, 'failed=' .. failed })
  end,
})

-- Kumo defers a mail whose scan has JFM_AV_ACTIVE without JFM_AV_FINISHED: the scan was cut off.
local antivirus = rspamd_config:get_all_opt('antivirus') or {}
if antivirus.clamav then
  rspamd_config:register_symbol({
    name = 'JFM_AV_ACTIVE',
    type = 'prefilter',
    flags = 'empty,nostat,ignore_passthrough',
    score = 0.0,
    callback = function(task)
      task:insert_result('JFM_AV_ACTIVE', 1.0)
    end,
  })
  rspamd_config:register_symbol({
    name = 'JFM_AV_FINISHED',
    type = 'normal',
    flags = 'empty,nostat,ignore_passthrough',
    score = 0.0,
    callback = function(task)
      task:insert_result('JFM_AV_FINISHED', 1.0)
    end,
  })
  for _, rule in pairs(antivirus) do
    if type(rule) == 'table' and rule.symbol then
      rspamd_config:register_dependency('JFM_AV_FINISHED', rule.symbol)
    end
  end
end

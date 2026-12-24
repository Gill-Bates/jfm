-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated network-none fixture: no public listener or unfiltered production activation.
local kumo = require 'kumo'
local state = '/run/jfm-fixture'
local native_queue_config = kumo.make_queue_config
-- Shorten only the fixture retry schedule; keep native queue/transport/recovery behavior.
kumo.make_queue_config = function(config)
  config.retry_interval = '1 second'
  config.max_retry_interval = '2 seconds'
  return native_queue_config(config)
end

local native_egress_path = kumo.make_egress_path
-- A short watchdog makes its interaction with a waiting report hand-over observable.
kumo.make_egress_path = function(config)
  local single = io.open(state .. '/single-slot')
  if single then
    single:close()
    config.connection_limit = 1
  end
  local short = io.open(state .. '/short-watchdog')
  if short then
    short:close()
    config.dispatcher_progress_watchdog_timeout = '15 seconds'
  end
  return native_egress_path(config)
end

local function note(name)
  local file = assert(io.open(state .. '/' .. name, 'a'))
  file:write('x')
  file:close()
end

local sqlite = require 'sqlite'
local native_open = sqlite.open
local reporting = false
sqlite.open = function(...)
  local broken = io.open(state .. '/projection-broken')
  if broken then broken:close() end
  if broken and reporting then
    note('projection-refusals')
    error('Fixture projection unreadable')
  end
  return native_open(...)
end

local native_generate = kumo.generate_rfc3464_message
kumo.generate_rfc3464_message = function(params, message, record)
  note('builds')
  -- Armed once: the projection fails from the expansion of this report until the test removes the flag.
  local armed, used = io.open(state .. '/break-report-projection'), io.open(state .. '/report-projection-used')
  if armed and not used then
    note('report-projection-used')
    assert(io.open(state .. '/projection-broken', 'w')):close()
  end
  if armed then armed:close() end
  if used then used:close() end
  return native_generate(params, message, record)
end

local function unix_queue(path, extra)
  extra = extra or {}
  extra.protocol = { smtp = { mx_list = { { name = 'localhost', addr = path } } } }
  return kumo.make_queue_config(extra)
end

local native_on = kumo.on
kumo.on = function(name, handler)
  if name == 'spool_message_enumerated' then
    return native_on(name, function(message)
      handler(message)
      local marker = io.open(state .. '/enumeration-check')
      if marker then
        marker:close()
        local file = assert(io.open(state .. '/enumerated-ids', 'a'))
        file:write(tostring(message:id()), '\n')
        file:close()
      end
    end)
  end
  if name == 'log_disposition_jfm_delivery_report' then
    -- Only the report hand-over sees the broken projection, so mail can still be accepted behind it.
    return native_on(name, function(message, record)
      reporting = true
      local ok, err = pcall(handler, message, record)
      reporting = false
      assert(ok, err)
    end)
  end
  if name == 'get_listener_domain' then
    return native_on(name, function(domain, listener, conn_meta)
      local broken = io.open(state .. '/relay-projection-broken')
      if not broken then return handler(domain, listener, conn_meta) end
      broken:close()
      local open = sqlite.open
      sqlite.open = function() error('Fixture projection unreadable') end
      local ok, result = pcall(handler, domain, listener, conn_meta)
      sqlite.open = open
      assert(ok, result)
      return result
    end)
  end
  if name ~= 'get_queue_config' then return native_on(name, handler) end
  return native_on(name, function(domain, tenant, campaign, routing_domain)
    if campaign == 'expire' then return unix_queue(state .. '/absent.sock', { max_age = '4 seconds' }) end
    if domain == 'pending.example.test' then
      -- A closed route makes the real native injection of a report to this domain fail.
      local open = io.open(state .. '/route-open')
      if not open then
        note('refusals')
        error('Fixture route closed')
      end
      open:close()
      return unix_queue(state .. '/sink.sock')
    end
    return handler(domain, tenant, campaign, routing_domain)
  end)
end
local local_delivery = dofile('/etc/jfm/kumo/local_delivery.lua')
local_delivery.register()
kumo.on = native_on

-- An error here fails QueueManager::insert: "once" consumes the fault, "always" keeps it.
kumo.on('throttle_insert_ready_queue', function(message)
  local fault = io.open(state .. '/insert-fault')
  if not fault then return end
  local target, mode = fault:read('*l'), fault:read('*l')
  fault:close()
  if tostring(message:recipient()) ~= target then return end
  if mode == 'once' then
    local used = io.open(state .. '/insert-fault-used')
    if used then return used:close() end
    note('insert-fault-used')
  end
  note('insert-faults')
  error('Fixture insert failure')
end)

kumo.on('smtp_server_message_received', function(message)
  local benchmark = io.open(state .. '/spool-benchmark')
  if benchmark then benchmark:close() else local_delivery.received(message) end
  local sync = io.open(state .. '/flush-enabled')
  if sync then
    sync:close()
    message:set_force_sync(true)
  end
  if message:get_first_named_header_value('X-Fixture') == 'expire' then message:set_meta('campaign', 'expire') end
end)

kumo.on('init', function()
  local marker = io.open(state .. '/flush-enabled')
  local benchmark = io.open(state .. '/spool-benchmark')
  local flush = benchmark == nil or marker ~= nil
  if benchmark then benchmark:close() end
  if marker then marker:close() end
  local full = io.open(state .. '/spool-full')
  local rocks_params
  local min_free
  local data_timeout
  if full then
    full:close()
    rocks_params = { write_buffer_size = 65536 }
    min_free = 0
    data_timeout = '10 seconds'
  end
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB', flush = flush,
    min_free_space = min_free, min_free_inodes = min_free, rocks_params = rocks_params }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB', flush = flush,
    min_free_space = min_free, min_free_inodes = min_free, rocks_params = rocks_params }
  kumo.configure_local_logs {
    log_dir = '/var/log/kumomta', max_segment_duration = '1 second', headers = { 'Message-ID' },
  }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525', relay_hosts = kumo.serde.json_parse('[]'),
    data_processing_timeout = data_timeout }
end)

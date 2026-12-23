-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated fixture only: loopback listener inside a network-none container, synthetic projection.
local kumo = require 'kumo'

-- The loopback TCP scan port exists in this fixture only.
dofile('/tmp/inbound_scan.lua').register 'http://127.0.0.1:11333/checkv2'

kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/tmp/scan-kumo/data', kind = 'RocksDB' }
  kumo.define_spool { name = 'meta', path = '/tmp/scan-kumo/meta', kind = 'RocksDB' }
  kumo.configure_local_logs { log_dir = '/tmp/scan-kumo/log', max_segment_duration = '1 second' }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525' }
end)

kumo.on('get_listener_domain', function()
  return kumo.make_listener_domain { relay_to = true }
end)

kumo.on('get_queue_config', function()
  -- Accepted fixture mail must never leave the spool.
  return kumo.make_queue_config { protocol = { custom_lua = { constructor = 'jfm.hold' } } }
end)

kumo.on('jfm.hold', function()
  return { send = function()
    kumo.reject(451, 'held by fixture')
  end }
end)

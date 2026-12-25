-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated fixture only: loopback listener inside a network-none container, synthetic projection.
local kumo = require 'kumo'

-- The loopback TCP scan port exists in this fixture only.
local shipped_dofile = dofile
dofile = function(path)
  if path == '/etc/jfm/kumo/local_delivery.lua' then path = '/tmp/local_delivery.lua' end
  return shipped_dofile(path)
end
dofile('/tmp/inbound_scan.lua').register 'http://127.0.0.1:11333/checkv2'

-- Only the production recipient check and expansion; routing stays the fixture's own.
local native_on = kumo.on
kumo.on = function(name, handler)
  if name == 'smtp_server_mail_from' or name == 'smtp_server_rcpt_to' or name == 'smtp_server_split_transaction' then
    return native_on(name, handler)
  end
end
dofile('/tmp/local_delivery.lua').register()
kumo.on = native_on

kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/tmp/scan-kumo/data', kind = 'RocksDB' }
  kumo.define_spool { name = 'meta', path = '/tmp/scan-kumo/meta', kind = 'RocksDB' }
  kumo.configure_local_logs { log_dir = '/tmp/scan-kumo/log', max_segment_duration = '1 second' }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525' }
  kumo.start_esmtp_listener { listen = '[::1]:2525' }
end)

-- Loopback clients skip SPF, so this EHLO name stands for a documentation address.
kumo.on('smtp_server_ehlo', function(domain, conn_meta)
  if domain == 'remote.sender.example.test' then
    conn_meta:set_meta('received_from', '192.0.2.25:40000')
  elseif domain == 'nopeer.sender.example.test' then
    conn_meta:set_meta('received_from', 'unknown')
  end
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

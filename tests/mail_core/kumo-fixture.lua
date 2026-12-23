-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated network-none fixture: no public listener or unfiltered production activation.
local kumo = require 'kumo'
local native_queue_config = kumo.make_queue_config
-- Shorten only the fixture retry schedule; keep native queue/transport/recovery behavior.
kumo.make_queue_config = function(config)
  config.retry_interval = '1 second'
  config.max_retry_interval = '2 seconds'
  return native_queue_config(config)
end
dofile('/etc/jfm/kumo/local_delivery.lua').register()
kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB' }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB' }
  kumo.configure_local_logs {
    log_dir = '/var/log/kumomta', max_segment_duration = '1 second', headers = { 'Message-ID' },
  }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525', relay_hosts = kumo.serde.json_parse('[]') }
end)
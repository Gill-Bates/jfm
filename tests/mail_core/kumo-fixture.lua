-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated network-none fixture: no public listener or unfiltered production activation.
dofile('/etc/jfm/kumo/local_delivery.lua').register()
local kumo = require 'kumo'
kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB' }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB' }
  kumo.configure_local_logs { log_dir = '/var/log/kumomta', max_segment_duration = '1 second' }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525', relay_hosts = kumo.serde.json_parse('[]') }
end)
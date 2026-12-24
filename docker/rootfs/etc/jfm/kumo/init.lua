--
-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
--
-- Base policy: durable spool and local logs. No SMTP listener until mail routing is configured.
local kumo = require 'kumo'

kumo.on('init', function()
  -- Kumo validates DNSSEC itself; the local cache is only its upstream.
  kumo.dns.configure_resolver { name_servers = { '127.0.0.1:5335' }, options = { validate = true } }
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB', flush = true }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB', flush = true }
  kumo.configure_local_logs { log_dir = '/var/log/kumomta', max_segment_duration = '1 minute' }
  -- Empty trusted_hosts: the default would grant every local UID the admin and inject APIs.
  kumo.start_http_listener { listen = '127.0.0.1:8000', use_tls = true, trusted_hosts = {} }
end)

kumo.on('spool_message_enumerated', function(message)
  -- The pinned engine reconstructs messages without their in-memory force_sync flag.
  message:set_force_sync(true)
end)

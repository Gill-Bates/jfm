--
-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
--
-- Base policy: durable spool and local logs. No SMTP listener until mail routing is configured.
local kumo = require 'kumo'
local open_mail
local file = io.open('/var/lib/jfm/projections/mail-runtime/kumomta/listener.json', 'rb')
if file then
  local content = file:read(4097)
  file:close()
  local ok, snapshot = pcall(kumo.serde.json_parse, content)
  if ok and #content <= 4096 and snapshot.enabled == true then
    open_mail = dofile('/etc/jfm/kumo/public_listener.lua').activate(snapshot.options)
  end
end

kumo.on('init', function()
  -- Kumo validates DNSSEC itself; the local cache is only its upstream.
  kumo.dns.configure_resolver { name_servers = { '127.0.0.1:5335' }, options = { validate = true } }
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB', flush = true }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB', flush = true }
  kumo.configure_local_logs { log_dir = '/var/log/kumomta', max_segment_duration = '1 minute' }
  -- Empty trusted_hosts: the default would grant every local UID the admin and inject APIs.
  kumo.start_http_listener { listen = '127.0.0.1:8000', use_tls = true, trusted_hosts = {} }
  if open_mail then open_mail() end
end)

kumo.on('spool_message_enumerated', function(message)
  -- The pinned engine reconstructs messages without their in-memory force_sync flag.
  message:set_force_sync(true)
end)

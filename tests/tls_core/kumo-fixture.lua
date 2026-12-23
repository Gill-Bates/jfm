-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Network-none fixture only; the product's listener and routing policy stay unchanged.
local kumo = require 'kumo'
local routes = {
  ['valid.example.test'] = { 2601, 'Opportunistic' },
  ['required-valid.example.test'] = { 2602, 'Required' },
  ['plain.example.test'] = { 2603, 'Opportunistic' },
  ['required-plain.example.test'] = { 2604, 'Required' },
  ['self-signed.example.test'] = { 2605, 'Opportunistic' },
  ['wrong-name.example.test'] = { 2606, 'Required' },
}

kumo.on('get_listener_domain', function(domain)
  return kumo.make_listener_domain { relay_to = routes[domain] ~= nil }
end)


kumo.on('get_queue_config', function(domain)
  local route = assert(routes[domain], 'Unknown TLS fixture destination')
  return kumo.make_queue_config {
    retry_interval = '1 second', max_retry_interval = '2 seconds',
    protocol = { smtp = { mx_list = {
      { name = domain:gsub('%.example%.test$', '.tls.example.test'),
        addr = '127.0.0.1:' .. tostring(route[1]) },
    } } },
  }
end)

kumo.on('get_egress_path_config', function(domain)
  local route = assert(routes[domain], 'Unknown TLS fixture destination')
  return kumo.make_egress_path {
    enable_tls = route[2], enable_mta_sts = false, enable_dane = false,
    prohibited_hosts = kumo.serde.json_parse('[]'), skip_hosts = kumo.serde.json_parse('[]'),
    opportunistic_tls_reconnect_on_failed_handshake = false,
    connect_timeout = '5 seconds', starttls_timeout = '5 seconds',
    connection_limit = 1, max_deliveries_per_connection = 1,
  }
end)

kumo.on('init', function()
  kumo.define_spool { name = 'data', path = '/var/spool/kumomta/data', kind = 'RocksDB' }
  kumo.define_spool { name = 'meta', path = '/var/spool/kumomta/meta', kind = 'RocksDB' }
  kumo.configure_local_logs {
    log_dir = '/var/log/kumomta', max_segment_duration = '1 second', headers = { 'Message-ID' },
  }
  kumo.start_esmtp_listener { listen = '127.0.0.1:2526', relay_hosts = kumo.serde.json_parse('[]') }
end)

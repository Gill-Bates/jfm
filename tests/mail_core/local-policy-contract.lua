-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native Lua contract check: keep local LMTP/TLS exceptions off other egress paths.
local native = require 'kumo'
native.on('main', function()
  local handlers = {}
  local fake = {
    on = function(name, handler) handlers[name] = handler end,
    make_egress_path = function(config) return config end,
    make_queue_config = function(config) return config end,
  }
  package.loaded['kumo'] = fake
  local delivery = dofile('/etc/jfm/kumo/local_delivery.lua')
  delivery.register()
  local egress = handlers['get_egress_path_config']
  local queue = handlers['get_queue_config']
  local synchronous = false
  delivery.received({set_force_sync = function(_, value) synchronous = value end})
  assert(synchronous == true)
  synchronous = false
  handlers['spool_message_enumerated']({set_force_sync = function(_, value) synchronous = value end})
  assert(synchronous == true)
  assert(type(queue('external.example.test', nil, 'jfm-delivery-report')) == 'table')
  assert(not pcall(queue, 'external.example.test', nil, nil))
  local local_path = egress('MAIL.EXAMPLE.TEST', 'unspecified', '/run/jfm/lmtp/lmtp')
  assert(local_path.use_lmtp == true and local_path.enable_tls == 'Disabled')
  for _, config in ipairs {
    egress('external.example.test', 'unspecified', 'mx.external.example.test'),
    egress('mail.example.test', 'unspecified', 'mx.external.example.test'),
  } do
    assert(config.use_lmtp ~= true and config.enable_tls ~= 'Disabled')
  end
  -- A sibling target that failed to spool answered 4xx to the client: no report.
  handlers['log_disposition_jfm_delivery_report']({get_meta = function() return nil end}, { response = {
    content = 'KumoMTA internal: Message::save failed for other messages in the same batch during reception: full',
  } })
  print('Local egress exception scoped to configured domain and native Unix LMTP socket')
end)

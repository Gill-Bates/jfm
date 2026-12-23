-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native Lua contract check: keep local LMTP/TLS exceptions off other egress paths.
local native = require 'kumo'
native.on('main', function()
  local handlers = {}
  local fake = {
    on = function(name, handler) handlers[name] = handler end,
    make_egress_path = function(config) return config end,
  }
  package.loaded['kumo'] = fake
  dofile('/etc/jfm/kumo/local_delivery.lua').register()
  local egress = handlers['get_egress_path_config']
  local local_path = egress('MAIL.EXAMPLE.TEST', 'unspecified', '/run/jfm/lmtp/lmtp')
  assert(local_path.use_lmtp == true and local_path.enable_tls == 'Disabled')
  for _, config in ipairs {
    egress('external.example.test', 'unspecified', 'mx.external.example.test'),
    egress('mail.example.test', 'unspecified', 'mx.external.example.test'),
  } do
    assert(config.use_lmtp ~= true and config.enable_tls ~= 'Disabled')
  end
  print('Local egress exception scoped to configured domain and native Unix LMTP socket')
end)
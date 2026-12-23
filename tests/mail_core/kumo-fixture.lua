-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Isolated network-none fixture: no public listener or unfiltered production activation.
dofile('/etc/jfm/kumo/init.lua')
dofile('/etc/jfm/kumo/local_delivery.lua').register()
local kumo = require 'kumo'
kumo.on('init', function()
  kumo.start_esmtp_listener { listen = '127.0.0.1:2525', relay_hosts = {} }
end)
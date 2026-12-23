-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native feasibility only: this hook has no proven failed-injection recovery owner.
local kumo = require 'kumo'
local module = {}

kumo.on('log_disposition_fixture_dsn', function(message, record)
  -- The pinned native JSON binding cannot round-trip an unbound Unix source address.
  -- Omit only this optional local transport field; retain recipient, peer and diagnostic.
  record.source_address = nil
  local report = kumo.generate_rfc3464_message({
    include_original_message = 'HeadersOnly',
    enable_bounce = true,
    enable_expiration = true,
    reporting_mta = { mta_type = 'dns', name = 'mail.example.test' },
  }, message, record)
  if report then
    if record.sender == 'second@mail.example.test' then
      -- Real native injection must fail resolving the deliberately unavailable fixture route.
      report:set_recipient('unavailable@unconfigured.example.test')
    end
    kumo.inject_message(report)
  end
end)

function module.configure()
  kumo.configure_log_disposition_hook {
    name = 'fixture_dsn',
    per_record = {
      Any = { enable = false },
      Bounce = { enable = true },
      Expiration = { enable = true },
    },
  }
end
return module

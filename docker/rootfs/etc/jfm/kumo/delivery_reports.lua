--
-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native RFC 3464 reports for terminal failures, owned by the original spool entry until queued.
local kumo = require 'kumo'
local module = {}
local max_delay_seconds = 30

local function reporting_domain(record)
  local recipient = record.recipient
  if type(recipient) == 'table' then recipient = recipient[1] end
  return (assert(tostring(recipient):match('@([^@]+)$'), 'Failed recipient has no domain'))
end

local function build(message, record)
  return kumo.generate_rfc3464_message({
    include_original_message = 'HeadersOnly',
    enable_bounce = true,
    enable_expiration = true,
    reporting_mta = { mta_type = 'dns', name = reporting_domain(record) },
  }, message, record)
end

local function hand_over(message, record)
  -- A rejected reception was already answered to the client; a report would be backscatter.
  if record.response.content:find('QueueManager::insert failed during reception', 1, true) then return end
  -- The pinned generator cannot reparse an unbound Unix address and drops non-ESMTP bounces.
  record.source_address = nil
  if record.type == 'Bounce' then record.delivery_protocol = 'ESMTP' end

  -- KumoMTA removes the original once this returns, even on error: return only after queue ownership.
  local report, delay = nil, 1
  while true do
    local ok, err = pcall(function()
      -- Reuse one report object so that retries overwrite its spool entry instead of adding copies.
      report = report or build(message, record)
      if report then
        report:set_force_sync(true)
        report:set_meta('campaign', 'jfm-delivery-report')
        kumo.inject_message(report)
      end
    end)
    if ok then return end
    pcall(kumo.log_error, string.format('Delivery report for %s not queued, original retained: %s',
      tostring(record.id), tostring(err)))
    pcall(kumo.sleep, delay)
    delay = math.min(delay * 2, max_delay_seconds)
  end
end

function module.register()
  kumo.on('log_disposition_jfm_delivery_report', hand_over)
  kumo.on('pre_init', function()
    kumo.configure_log_disposition_hook {
      name = 'jfm_delivery_report',
      per_record = {
        Any = { enable = false },
        Bounce = { enable = true },
        Expiration = { enable = true },
      },
    }
  end)
end

return module

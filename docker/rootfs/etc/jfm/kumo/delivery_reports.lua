--
-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Native RFC 3464 reports for terminal failures, owned by the original spool entry until queued.
local kumo = require 'kumo'
local module = {}
local max_delay_seconds = 30
local engine_prefix = 'KumoMTA internal: '

local function reporting_domain(record)
  local recipient = record.recipient
  if type(recipient) == 'table' then recipient = recipient[1] end
  return (assert(tostring(recipient):match('@([^@]+)$'), 'Failed recipient has no domain'))
end

local function copy_table(source)
  local result = {}
  for key, value in pairs(source) do result[key] = value end
  return result
end

-- An expanded target is internal: report the accepted address only, on a copy that leaves retries intact.
local function disclose_accepted_only(message, record)
  local recipient = record.recipient
  if type(recipient) == 'table' then recipient = recipient[1] end
  local accepted = (message:get_meta('jfm_accepted') or {})[tostring(recipient)]
  if not accepted or accepted == tostring(recipient) then return record, false end
  local shown, response = copy_table(record), copy_table(record.response or {})
  shown.recipient = type(record.recipient) == 'table' and { accepted } or accepted
  response.content = 'Delivery to this address failed'
  response.command = nil
  shown.response = response
  return shown, true
end

local function build(message, record, expanded)
  return kumo.generate_rfc3464_message({
    -- The original's Received header names the internal target.
    include_original_message = expanded and 'No' or 'HeadersOnly',
    enable_bounce = true,
    enable_expiration = true,
    reporting_mta = { mta_type = 'dns', name = reporting_domain(record) },
  }, message, record)
end

-- KumoMTA removes the original once the hook returns, even on error: return only after queue ownership.
local function inject_all(id, what, prepare)
  local pending, delay = nil, 1
  while true do
    local ok, err = pcall(function()
      -- Prepared once so that retries overwrite their spool entries instead of adding copies.
      pending = pending or prepare()
      while pending[1] do
        kumo.inject_message(pending[1])
        table.remove(pending, 1)
      end
    end)
    if ok then return end
    pcall(kumo.log_error, string.format('%s for %s not queued yet, retrying: %s', what, id, tostring(err)))
    pcall(kumo.sleep, delay)
    delay = math.min(delay * 2, max_delay_seconds)
  end
end

local function copy(message, recipient, accepted)
  local result = kumo.make_message(tostring(message:sender()), recipient, message:get_data())
  if accepted then result:set_meta('jfm_accepted', { [recipient] = accepted }) end
  local campaign = message:get_meta('campaign')
  if type(campaign) == 'string' then result:set_meta('campaign', campaign) end
  result:set_force_sync(true)
  return result
end

local function report_messages(message, record, expanded, expand)
  local report = build(message, record, expanded)
  if not report then return {} end
  report:set_force_sync(true)
  report:set_meta('campaign', 'jfm-delivery-report')
  local recipient = tostring(report:recipient())
  local routed = expand(recipient)
  if not routed then
    pcall(kumo.log_error, string.format('Delivery report for %s not sent: contradictory sender rows', record.id))
    return {}
  end
  if #routed.batches == 1 and routed.accepted[routed.batches[1][1]] == routed.batches[1][1] then
    return { report }
  end
  local copies = {}
  for _, batch in ipairs(routed.batches) do
    table.insert(copies, copy(report, batch[1], routed.accepted[batch[1]]))
  end
  return copies
end

local function engine_error(content, text)
  local expected = engine_prefix .. text
  return type(content) == 'string' and content:sub(1, #expected) == expected
end

local function hand_over(message, record, expand)
  local content = (record.response or {}).content
  if engine_error(content, 'QueueManager::insert failed during reception') then
    -- With sibling messages the client may get 250, so the engine's dropped one must go back.
    if (tonumber(message:get_meta('jfm_messages')) or 1) > 1 then
      inject_all(tostring(record.id), 'Dropped target', function()
        local recipient = tostring(message:recipient())
        return { copy(message, recipient, (message:get_meta('jfm_accepted') or {})[recipient]) }
      end)
    end
    return
  end
  -- A rejected reception was already answered to the client; a report would be backscatter.
  if engine_error(content, 'Message::save failed for other messages') then return end
  -- The pinned generator cannot reparse an unbound Unix address and drops non-ESMTP bounces.
  record.source_address = nil
  if record.type == 'Bounce' then record.delivery_protocol = 'ESMTP' end
  local shown, expanded
  inject_all(tostring(record.id), 'Delivery report', function()
    if not shown then shown, expanded = disclose_accepted_only(message, record) end
    return report_messages(message, shown, expanded, expand)
  end)
end

function module.register(expand)
  kumo.on('log_disposition_jfm_delivery_report', function(message, record) hand_over(message, record, expand) end)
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

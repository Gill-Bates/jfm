-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Independent Kumo DKIM implementation verifies the final IMAPS bytes signed by Rspamd.
local kumo = require 'kumo'
local function read(path)
  local file = assert(io.open(path, 'rb'))
  local text = file:read('*a'); file:close(); return text
end
kumo.on('main', function()
  local record = read '/tmp/dkim-record.txt'
  local chunks = {}
  for index = 1, #record, 200 do chunks[#chunks + 1] = '"' .. record:sub(index, index + 199) .. '"' end
  kumo.dns.configure_resolver { Test = { zones = {
    '$ORIGIN fixture.jfmfixture.\nclosed1._domainkey 60 IN TXT ' .. table.concat(chunks, ' '),
  } } }
  local body = read '/run/jfm/closed-message.eml'
  local message = kumo.make_message('reader@fixture.jfmfixture', 'postmaster@fixture.jfmfixture', body)
  assert(#message:get_all_named_header_values('DKIM-Signature') == 1)
  local results = message:dkim_verify()
  assert(#results == 1 and results[1].result == 'pass', kumo.json_encode(results))
  assert(results[1].props['header.s'] == 'closed1')
  local tampered = body:gsub('Synthetic product%-image mail', 'Tampered product-image mail', 1)
  assert(tampered ~= body)
  local changed = kumo.make_message('reader@fixture.jfmfixture', 'postmaster@fixture.jfmfixture', tampered):dkim_verify()
  assert(#changed == 1 and changed[1].result == 'permerror' and changed[1].reason == 'body hash did not verify',
    kumo.json_encode(changed))
  print('PASS final IMAPS message independently verifies and modified body fails')
end)

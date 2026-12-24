-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- ClamAV 1.4.7 silently truncates oversized deflated ZIP members (libclamav/unzip.c).
-- Inspect only Rspamd's native metadata; this is not recursive archive qualification.

local antivirus = rspamd_config:get_all_opt('antivirus') or {}
if not antivirus.clamav or antivirus.enabled == false then
  return
end

local clamd_config = '/etc/jfm/clamav/clamd.conf'
local file = assert(io.open(clamd_config, 'r'), 'Cannot read ' .. clamd_config)
local max_file_size
local parsed, parse_error = pcall(function()
  for line in file:lines() do
    if line:match '^%s*MaxFileSize%s' then
      local value, unit = line:match '^%s*MaxFileSize%s+(%d+)([KMG]?)%s*$'
      assert(value and not max_file_size, 'Invalid or duplicate MaxFileSize in ' .. clamd_config)
      -- ClamAV's size suffixes are binary, unlike UCL's unqualified M multiplier.
      max_file_size = (tonumber(value) + 0.0) * ({ K = 1024, M = 1024 ^ 2, G = 1024 ^ 3, [''] = 1 })[unit]
    end
  end
end)
file:close()
assert(parsed, parse_error)
assert(max_file_size and max_file_size > 0 and max_file_size < 2 ^ 53,
  'Missing or inexact MaxFileSize in ' .. clamd_config)

local function zip_failure(task)
  for _, part in ipairs(task:get_parts()) do
    local archive = part:get_archive()
    if archive and archive:get_type() == 'zip' then
      if archive:is_unreadable() ~= false then
        return 'zip_metadata_unavailable'
      end
      if archive:is_truncated() ~= false then
        return 'zip_metadata_truncated'
      end
      if archive:is_encrypted() ~= false then
        return 'zip_encrypted'
      end
      local files = archive:get_files_full()
      if type(files) ~= 'table' then
        return 'zip_metadata_unavailable'
      end
      -- Aliases can carry another declared size, so inspect them rather than skipping them.
      for _, member in ipairs(files) do
        local size = member.uncompressed_size
        if type(size) ~= 'number' or size < 0 or size ~= size or size % 1 ~= 0
          or type(member.encrypted) ~= 'boolean' then
          return 'zip_metadata_unavailable'
        end
        if member.encrypted then
          return 'zip_encrypted'
        end
        if size > max_file_size then
          return 'zip_member_exceeds_max_file_size'
        end
      end
    end
  end
end

-- One symbol for encrypted content, so the decision what to answer it with has one place; *_FAIL means 451.
rspamd_config:register_symbol({
  name = 'JFM_ENCRYPTED_FAIL',
  type = 'postfilter',
  flags = 'empty,nostat,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    for _, name in ipairs { 'CLAM_VIRUS_ENCRYPTED', 'CLAM_VIRUS_PART_ENCRYPTED' } do
      if task:has_symbol(name) then
        task:insert_result('JFM_ENCRYPTED_FAIL', 1.0, 'encrypted content cannot be examined')
        return
      end
    end
  end,
})

rspamd_config:register_symbol({
  name = 'JFM_ZIP_SCAN_FAIL',
  type = 'prefilter',
  flags = 'empty,nostat,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    local ok, reason = pcall(zip_failure, task)
    if not ok or reason then
      -- The existing inbound *_FAIL rule defers with 451, never calls this a virus.
      task:insert_result('JFM_ZIP_SCAN_FAIL', 1.0, ok and reason or 'zip_metadata_unavailable')
    end
  end,
})

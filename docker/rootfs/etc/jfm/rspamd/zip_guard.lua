-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- ClamAV 1.4.7 silently truncates oversized deflated ZIP members (libclamav/unzip.c).
-- Inspect only Rspamd's native metadata; this is not recursive archive qualification.

local rspamd_logger = require 'rspamd_logger'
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

-- ClamAV 1.4.7 finds members through the central directory only (unzip.c, cli_unzip): without one it
-- answers OK, and it skips methods it cannot unpack. Archives inside archives are not covered here.
local END_WINDOW = 65557 + 1024
local EXAMINED_METHODS = { [0] = true, [8] = true, [9] = true, [12] = true }

local function number_at(data, position, width)
  if position < 0 or position + width > #data then
    return nil
  end
  local value = 0
  for index = width, 1, -1 do
    value = value * 256 + data:byte(position + index)
  end
  return value
end

local function has(data, position, signature)
  return position >= 0 and position + 4 <= #data and data:sub(position + 1, position + 4) == signature
end

-- ClamAV unpacks what the local header says, so it has to say what the central entry says.
local function entry_failure(data, position, prefix, directory)
  local flags, method = number_at(data, position + 8, 2), number_at(data, position + 10, 2)
  local size, offset = number_at(data, position + 20, 4), number_at(data, position + 42, 4)
  if not (flags and method and size and offset) then
    return 'zip_without_central_directory'
  end
  local at = prefix + offset
  if not has(data, at, 'PK\3\4') or number_at(data, at + 6, 2) ~= flags or number_at(data, at + 8, 2) ~= method
    or (flags % 16 < 8 and number_at(data, at + 18, 4) ~= size) then
    return 'zip_headers_disagree'
  end
  -- ClamAV skips these three without an error.
  local name, extra = number_at(data, at + 26, 2), number_at(data, at + 28, 2)
  if size == 0xFFFFFFFF or number_at(data, position + 24, 4) == 0xFFFFFFFF
    or not (name and extra) or at + 30 + name + extra + size > directory or math.floor(flags / 8192) % 2 == 1 then
    return 'zip_member_not_examined'
  end
  -- Encrypted content is reported by the scanner itself, whatever its method.
  if flags % 2 == 0 and not EXAMINED_METHODS[method] then
    return 'zip_method_not_examined'
  end
end

local function directory_failure(data, max_entries)
  local tail = math.max(0, #data - END_WINDOW)
  local window, last, from = data:sub(tail + 1), nil, 1
  while true do
    local found = window:find('PK\5\6', from, true)
    if not found then
      break
    end
    last, from = tail + found - 1, found + 1
  end
  local count = last and number_at(data, last + 10, 2)
  local size = last and number_at(data, last + 12, 4)
  local offset = last and number_at(data, last + 16, 4)
  if not (count and size and offset) or not number_at(data, last + 20, 2) then
    return 'zip_without_end_record'
  end
  if count == 0 and size == 0 and last == 0 then
    return nil
  end
  -- A zip64 end record and its locator sit between the directory and the classic end record.
  local finish = has(data, last - 20, 'PK\6\7') and has(data, last - 76, 'PK\6\6') and last - 76 or last
  local position = finish - size
  local prefix = position - offset
  if count == 0 or count > max_entries or prefix < 0 or (prefix > 0 and has(data, 0, 'PK\3\4')) or not has(data, position, 'PK\1\2') or (prefix > 0 and not has(data, prefix, 'PK\3\4')) then
    return 'zip_without_central_directory'
  end
  for _ = 1, count do
    local name, extra, comment =
      number_at(data, position + 28, 2), number_at(data, position + 30, 2), number_at(data, position + 32, 2)
    if not has(data, position, 'PK\1\2') or not (name and extra and comment) then
      return 'zip_without_central_directory'
    end
    local reason = entry_failure(data, position, prefix, finish - size)
    if reason then
      return reason
    end
    position = position + 46 + name + extra + comment
  end
  if position ~= finish then
    return 'zip_without_central_directory'
  end
end

local function zip_failure(task)
  for _, part in ipairs(task:get_parts()) do
    local archive = part:get_archive()
    local content = part:get_content()
    local data = content and tostring(content) or ''
    if data:sub(1, 4) == 'PK\3\4' or (archive and archive:get_type() == 'zip') then
      local reason = directory_failure(data, 10000)
      if reason then
        return reason
      end
    end
    if archive and archive:get_type() == 'zip' then
      if archive:is_unreadable() ~= false then
        return 'zip_metadata_unavailable'
      end
      if archive:is_truncated() ~= false then
        return 'zip_metadata_truncated'
      end
      local files = archive:get_files_full()
      if type(files) ~= 'table' then
        return 'zip_metadata_unavailable'
      end
      -- Aliases can carry another declared size, so inspect them rather than skipping them.
      for _, member in ipairs(files) do
        local size = member.uncompressed_size
        if type(size) ~= 'number' or size < 0 or size ~= size or size % 1 ~= 0 then
          return 'zip_metadata_unavailable'
        end
        if size > max_file_size then
          return 'zip_member_exceeds_max_file_size'
        end
      end
    end
  end
end

-- The one place for the answer to a find and to encrypted content: the first is refused, the second passes.
rspamd_config:register_symbol({
  name = 'JFM_ENCRYPTED',
  type = 'postfilter',
  flags = 'empty,nostat,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    if task:has_symbol('CLAM_VIRUS') or task:has_symbol('CLAM_VIRUS_PART') then
      task:set_pre_result('reject', 'virus found', 'clamav')
    elseif task:has_symbol('CLAM_VIRUS_ENCRYPTED') or task:has_symbol('CLAM_VIRUS_PART_ENCRYPTED') then
      rspamd_logger.warnx(task, 'accepted with password-protected content that could not be examined')
      task:insert_result('JFM_ENCRYPTED', 1.0)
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

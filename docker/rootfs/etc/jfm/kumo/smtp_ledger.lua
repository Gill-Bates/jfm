-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- Expiring entries over all SMTP sessions: the engine offers Lua no releasable lease with an expiry.
local kumo = require 'kumo'
local sqlite = require 'sqlite'
local module = {}

-- Bounds one ledger operation to about 3 s; SQLite's own wait starves some of many parallel writers.
local busy_timeout_ms, attempts = 100, 20
local first_wait, longest_wait = 0.01, 0.2

local function attempt(path, work)
  local db = sqlite.open(path, busy_timeout_ms)
  local ok, result = pcall(function()
    db:execute 'PRAGMA synchronous = OFF'
    -- No journal file per write: the content is worthless after a crash anyway.
    db:execute 'PRAGMA journal_mode = MEMORY'
    return work(db)
  end)
  db:close()
  return ok, result
end

local function run(path, work)
  local ok, result
  for try = 1, attempts do
    ok, result = attempt(path, work)
    if ok then return result end
    if not tostring(result):find('database is locked', 1, true) then break end
    -- Exponential with jitter, so that parallel writers spread out.
    if try < attempts then kumo.sleep(math.min(first_wait * 2 ^ (try - 1), longest_wait) * (0.5 + math.random())) end
  end
  error(result, 0)
end

-- Entries of an earlier engine process describe sessions that no longer exist.
function module.reset(path)
  run(path, function(db)
    db:execute 'CREATE TABLE IF NOT EXISTS held (id TEXT PRIMARY KEY, source TEXT, bytes INTEGER, expires INTEGER)'
    db:execute 'CREATE TABLE IF NOT EXISTS noted (bytes INTEGER PRIMARY KEY)'
    db:execute 'DELETE FROM held'
    db:execute 'DELETE FROM noted'
  end)
end

-- One statement each, so SQLite's write lock makes check and take atomic. Returns false when full.
function module.take_session(path, id, source, limit, seconds)
  return run(path, function(db)
    local now = os.time()
    db:execute('DELETE FROM held WHERE expires <= ?', now)
    return db:execute([[INSERT INTO held SELECT ?1, ?2, 0, ?3
      WHERE (SELECT COUNT(*) FROM held WHERE bytes = 0 AND source = ?2) < ?4]], id, source, now + seconds, limit) == 1
  end)
end

function module.take_bytes(path, id, source, bytes, budget, share, pattern, aggregate, seconds)
  return run(path, function(db)
    local now = os.time()
    return db:execute([[INSERT OR REPLACE INTO held SELECT ?1, ?2, ?3, ?4
      WHERE (SELECT COALESCE(SUM(bytes), 0) FROM held WHERE expires > ?5 AND id <> ?1) + ?3 <= ?6
      AND (?2 = '' OR (SELECT COALESCE(SUM(bytes), 0) FROM held
        WHERE expires > ?5 AND id <> ?1 AND source = ?2) + ?3 <= ?7)
      AND (?8 = '' OR (SELECT COALESCE(SUM(bytes), 0) FROM held
        WHERE expires > ?5 AND id <> ?1 AND source LIKE ?8) + ?3 <= ?9)]],
      id, source, bytes, now + seconds, now, budget, share, pattern, aggregate) == 1
  end)
end

-- An expired row may already be gone: the session is alive, so it is written again.
function module.refresh_session(path, id, source, seconds)
  run(path, function(db)
    db:execute('INSERT OR REPLACE INTO held VALUES (?1, ?2, 0, ?3)', id, source, os.time() + seconds)
  end)
end

function module.release(path, id)
  run(path, function(db) db:execute('DELETE FROM held WHERE id = ?', id) end)
end

-- True the first time a value is seen since the last different one.
function module.changed(path, value)
  return run(path, function(db)
    -- Read first: this runs for every connection and a write would take the lock.
    local seen = db:execute('SELECT COUNT(*) FROM noted WHERE bytes = ?', value)
    if seen[1] == 1 then return false end
    db:execute('DELETE FROM noted WHERE bytes <> ?', value)
    return db:execute('INSERT OR IGNORE INTO noted VALUES (?)', value) == 1
  end)
end

return module

-- Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
-- SPDX-License-Identifier: MPL-2.0
-- JFM_BAYES_BACKEND_OK: the store answered this scan's Bayes query. It does not prove that Bayes scored.
-- Wraps an internal interface of pinned Rspamd 4.3.4; if it changes, the symbol vanishes and mail is deferred.

local backend = require "lua_bayes_redis"
local init_statfile = backend.lua_bayes_init_statfile

backend.lua_bayes_init_statfile = function(...)
  local classify, learn = init_statfile(...)
  if not classify then
    return classify, learn
  end
  return function(task, expanded_key, id, class_labels, stat_tokens, callback)
    return classify(task, expanded_key, id, class_labels, stat_tokens, function(cb_task, ok, data)
      cb_task:cache_set(ok and 'jfm_bayes_answered' or 'jfm_bayes_failed', true)
      return callback(cb_task, ok, data)
    end)
  end, learn
end

rspamd_config:register_symbol({
  name = 'JFM_BAYES_BACKEND_OK',
  type = 'postfilter',
  flags = 'empty,ignore_passthrough',
  score = 0.0,
  callback = function(task)
    if task:cache_get('jfm_bayes_answered') and not task:cache_get('jfm_bayes_failed') then
      task:insert_result('JFM_BAYES_BACKEND_OK', 1.0)
    end
  end,
})

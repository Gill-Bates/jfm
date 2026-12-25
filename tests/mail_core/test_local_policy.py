#!/usr/bin/env python3
#
# tests/mail_core/test_local_policy.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Execute shipped Lua with real SQLite SQL and a host binding; not native Kumo evidence."""

import ctypes
import ctypes.util
import sqlite3
from contextlib import closing
from pathlib import Path

from app.broker import builder

ROOT = Path(__file__).resolve().parents[2]


def lua_library():
    library = ctypes.util.find_library("lua5.4")
    if not library:
        message = "Existing Lua 5.4 library unavailable; policy contract cannot run"
        raise RuntimeError(message)
    lua = ctypes.CDLL(library)
    pointer = ctypes.c_void_p
    lua.luaL_newstate.restype = pointer
    for name in ("luaL_openlibs", "lua_close"):
        getattr(lua, name).argtypes = [pointer]
    lua.lua_gettop.argtypes = [pointer]
    lua.lua_tolstring.argtypes = [pointer, ctypes.c_int, pointer]
    lua.lua_tolstring.restype = ctypes.c_char_p
    lua.lua_pushstring.argtypes = [pointer, ctypes.c_char_p]
    lua.lua_pushinteger.argtypes = [pointer, ctypes.c_longlong]
    lua.lua_pushnil.argtypes = [pointer]
    lua.lua_createtable.argtypes = [pointer, ctypes.c_int, ctypes.c_int]
    lua.lua_rawseti.argtypes = [pointer, ctypes.c_int, ctypes.c_longlong]
    lua.lua_setglobal.argtypes = [pointer, ctypes.c_char_p]
    callback_type = ctypes.CFUNCTYPE(ctypes.c_int, pointer)
    lua.lua_pushcclosure.argtypes = [pointer, callback_type, ctypes.c_int]
    lua.luaL_loadstring.argtypes = [pointer, ctypes.c_char_p]
    lua.lua_pcallk.argtypes = [pointer, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong, pointer]
    return lua, callback_type


def test_reception_sender_split_and_report_contract_with_real_sql():
    lua, callback_type = lua_library()
    records = {
        "box@one.test": ("one", "mailbox", "ready"),
        "send@one.test": ("one", "mailbox", "receive_blocked"),
        "nopw@one.test": ("one", "mailbox", "no_password"),
        "paused@one.test": ("one", "mailbox", "mailbox_disabled"),
        "dead@one.test": ("one", "alias", "no_live_target"),
        "alias@one.test": ("one", "alias", "ready"),
        "box@two.test": ("two", "mailbox", "ready"),
        "box@off.test": ("one", "mailbox", "domain_disabled"),
    }
    policy = {
        "domains": [
            {"tenant_id": tenant, "name": domain, "enabled": enabled}
            for tenant, domain, enabled in (
                ("one", "one.test", True),
                ("two", "two.test", True),
                ("one", "off.test", False),
            )
        ],
        "occupied": [
            {"address": address, "tenant_id": tenant, "kind": kind, "receive_state": status}
            for address, (tenant, kind, status) in records.items()
        ],
        "recipients": [
            {"address": address, "tenant_id": tenant, "targets": ["box@one.test" if kind == "alias" else address]}
            for address, (tenant, kind, status) in records.items()
            if status == "ready"
        ],
        "senders": [
            {"address": address, "tenant_id": tenant, "mailbox": "box@one.test" if kind == "alias" else address}
            for address, (tenant, kind, status) in records.items()
            if status in ("ready", "receive_blocked")
        ],
        "catchalls": [
            {"domain": domain, "tenant_id": tenant, "target": "box@" + domain}
            for domain, tenant in (("one.test", "one"), ("two.test", "two"))
        ],
        "required_tls_domains": [],
        "max_message_bytes": 1024,
    }
    with closing(sqlite3.connect(":memory:")) as database:
        database.deserialize(builder.build("kumomta", policy))
        errors = []

        @callback_type
        def query(state):
            try:
                arguments = [
                    lua.lua_tolstring(state, index, None).decode() for index in range(1, lua.lua_gettop(state) + 1)
                ]
                rows = database.execute(arguments[0], arguments[1:]).fetchall()
                lua.lua_createtable(state, len(rows), 0)
                for index, row in enumerate(rows, 1):
                    (value,) = row
                    if isinstance(value, int):
                        lua.lua_pushinteger(state, value)
                    else:
                        lua.lua_pushstring(state, str(value).encode())
                    lua.lua_rawseti(state, -2, index)
            except (sqlite3.Error, ValueError, AttributeError) as error:
                errors.append(error)
                lua.lua_pushnil(state)
                lua.lua_pushstring(state, str(error).encode())
                return 2
            else:
                return 1

        state = lua.luaL_newstate()
        if not state:
            message = "Cannot create Lua state"
            raise RuntimeError(message)
        try:
            lua.luaL_openlibs(state)
            lua.lua_pushcclosure(state, query, 0)
            lua.lua_setglobal(state, b"sql_query")
            lua.lua_pushstring(state, str(ROOT).encode())
            lua.lua_setglobal(state, b"jfm_root")
            loaded = lua.luaL_loadstring(state, CONTRACT.encode())
            if loaded or lua.lua_pcallk(state, 0, 0, 0, 0, None):
                message = lua.lua_tolstring(state, -1, None).decode()
                raise AssertionError(message)
            if len(errors) != 1 or str(errors[0]) != "no such table: catchalls":
                raise AssertionError(errors)
        finally:
            lua.lua_close(state)


CONTRACT = r"""
local original_dofile, original_open = dofile, io.open
local handlers, opened, closed, failure = {}, 0, 0, nil
local report_recipient, injected = 'unknown@one.test', 0
local kumo = {
  on = function(name, handler) handlers[name] = handler end,
  reject = function(code) error({code = code}) end,
  log_error = function() end, log_warn = function() end,
  make_listener_domain = function(value) return value end,
  make_queue_config = function(value) return value end,
  make_egress_path = function(value) return value end,
  sleep = function() error('Unexpected report retry') end,
  generate_rfc3464_message = function()
    return { recipient = function() return report_recipient end, sender = function() return '' end,
      set_force_sync = function() end, set_meta = function() end, get_meta = function() end,
      get_data = function() return 'body' end }
  end,
  make_message = function(_, recipient)
    return { recipient = function() return recipient end, set_meta = function() end,
      set_force_sync = function() end }
  end,
  inject_message = function(message) injected = injected + 1; assert(message:recipient() == 'box@one.test') end,
}
package.loaded.kumo = kumo
package.loaded.sqlite = { open = function()
  if failure == 'open' then error('open failed') end
  opened = opened + 1
  return { execute = function(_, statement, ...)
    if failure == 'query' then error('query failed') end
    if statement:find('PRAGMA', 1, true) then return {} end
    return assert(sql_query(statement, ...))
  end, close = function() closed = closed + 1; if failure == 'close' then error('close failed') end end }
end }
dofile = function(path)
  if path == '/etc/jfm/kumo/smtp_ledger.lua' then
    return { take_bytes = function() return true end, release = function() end }
  end
  if path:sub(1,14) == '/etc/jfm/kumo/' then return original_dofile(jfm_root .. '/docker/rootfs' .. path) end
  return original_dofile(path)
end
io.open = function(path, mode)
  if path:match('/run/jfm/limits/') then
    return {read = function() return path:find('memory-budget',1,true) and '1048576\n' or '1024\n' end,
      close = function() end}
  end
  return original_open(path, mode)
end
local delivery = dofile('/etc/jfm/kumo/local_delivery.lua')
local submission = dofile('/etc/jfm/kumo/submission.lua')
local scan = dofile('/etc/jfm/kumo/inbound_scan.lua')
local signed_headers = {}
local signing_message = {
  remove_all_named_headers = function(_,name) assert(name == 'DKIM-Signature'); signed_headers = {} end,
  prepend_header = function(_,name,value) signed_headers[#signed_headers+1] = {name,value} end,
}
local signature = 'v=1; a=rsa-sha256;\r\n\ts=sel; d=one.test; b=abc'
local signing_reply = {symbols = {JFM_DKIM_SELECTED = {}, DKIM_SIGNED = {}}, ['dkim-signature'] = signature}
assert(scan.apply_signature(signing_message, signing_reply))
assert(#signed_headers == 1 and signed_headers[1][2] == signature)
signing_reply['dkim-signature'] = {signature, signature}
assert(not scan.apply_signature(signing_message, signing_reply))
signing_reply['dkim-signature'] = 'v=1;\r\nInjected: value'
assert(not scan.apply_signature(signing_message, signing_reply))
assert(not scan.apply_signature(signing_message, {symbols = {JFM_DKIM_SELECTED = {}, DKIM_SIGNED = {}}}))
assert(not scan.apply_signature(signing_message, {symbols = {}}))
assert(scan.apply_signature(signing_message, {symbols = {JFM_DKIM_UNSIGNED = {}}}))
assert(not scan.apply_signature(signing_message, {symbols = {JFM_DKIM_UNSIGNED = {}, DKIM_SIGNED = {}}}))
assert(delivery.resolve_recipient('UNKNOWN@ONE.TEST').targets[1] == 'box@one.test')
assert(scan.tenant_of('unknown@one.test') == 'one')
for _, address in ipairs {'send@one.test','nopw@one.test','paused@one.test','dead@one.test','unknown@off.test'} do
  assert(delivery.resolve_recipient(address).state == 'blocked')
  assert(scan.tenant_of(address) == nil)
end
assert(delivery.resolve_recipient('unknown@remote.test').state == 'foreign')
for given, expected in pairs {
  ['Mixed.Case@Remote.TEST'] = 'Mixed.Case@remote.test', ["o'brien@remote.test"] = "o'brien@remote.test",
  ['a=b@remote.test'] = 'a=b@remote.test', ['"A b@c"@remote.test'] = '"A b@c"@remote.test',
  ['a@[192.0.2.21]'] = 'a@[192.0.2.21]', ['a@[IPv6:2001:db8::1]'] = 'a@[ipv6:2001:db8::1]',
} do
  local found = delivery.resolve_recipient(given)
  assert(found.state == 'foreign' and found.address == expected, given)
end
for _, address in ipairs {'a b@remote.test','a>b@remote.test','a..b@remote.test','.a@remote.test',
  'a\r\nRSET@remote.test','a\0@remote.test','"a\n"@remote.test','a@b@remote.test','a@remote.test.',
  'a@[tag:x@one.test]','a@[192.0.2.1]x','\195\164@remote.test'} do
  assert(not pcall(delivery.resolve_recipient, address), address)
end
for _, address in ipairs {"o'brien@one.test",'a=b@ONE.TEST','"box"@one.test'} do
  assert(delivery.resolve_recipient(address).state == 'invalid', address)
end
assert(submission.sender_tenant('send@one.test','send@one.test') == 'one')
assert(submission.sender_tenant('alias@one.test','box@one.test') == 'one')
assert(submission.sender_tenant('unknown@one.test','box@one.test') == nil)
assert(submission.sender_tenant('box@two.test','box@one.test') == nil)
local listener = dofile('/etc/jfm/kumo/public_listener.lua')
listener.activate { listen = {}, ledger_path = '/unused', scan_url = 'http://unused' }
local function meta()
  local values = {jfm_session = 's', jfm_max_size = 1024, jfm_path = 'public'}
  return {values = values, get_meta = function(_,key) return values[key] end,
    set_meta = function(_,key,value) values[key] = value end}
end
local function refusal(work, code)
  local ok, err = pcall(work); assert(not ok and type(err) == 'table' and err.code == code)
end
local conn = meta()
handlers.smtp_server_mail_from('',conn)
local before = opened
handlers.smtp_server_rcpt_to('unknown@one.test',conn)
assert(opened == before + 1 and conn.values.jfm_scan_tenant == 'one')
refusal(function() handlers.smtp_server_rcpt_to('unknown@two.test',conn) end,452)
assert(conn.values.jfm_scan_tenant == 'one')
for _, address in ipairs {'send@one.test','dead@one.test','unknown@off.test','unknown@remote.test'} do
  refusal(function() handlers.smtp_server_rcpt_to(address,conn) end,550)
end
for _, address in ipairs {'Some=One@remote.test','"box"@one.test'} do
  refusal(function() handlers.smtp_server_rcpt_to(address,conn) end,550)
end
local message = {recipient_list = function() return {'unknown@one.test'} end, sender = function() return '' end,
  get_data = function() return 'body' end, set_meta = function() end}
local split = handlers.smtp_server_split_transaction
local result = split(message,conn)
assert(#result == 1 and result[1][1] == 'box@one.test')
local captured
message.set_meta = function(_,key,value) if key == 'jfm_accepted' then captured = value end end
split(message,conn)
assert(captured['box@one.test'] == 'unknown@one.test')
assert(sql_query("UPDATE catchalls SET target = 'box@two.test' WHERE domain = 'one.test'"))
refusal(function() handlers.smtp_server_rcpt_to('fresh@one.test',conn) end,451)
assert(sql_query("UPDATE catchalls SET target = 'box@one.test' WHERE domain = 'one.test'"))
assert(sql_query("UPDATE occupied SET receive_state = 'ready' WHERE address = 'dead@one.test'"))
refusal(function() handlers.smtp_server_rcpt_to('dead@one.test',conn) end,451)
assert(sql_query("UPDATE occupied SET receive_state = 'no_live_target' WHERE address = 'dead@one.test'"))
conn.values.jfm_recipient_routes['unknown@one.test'].targets = {['other@one.test'] = true}
refusal(function() split(message,conn) end,451)
conn.values.jfm_recipient_routes['unknown@one.test'] = {tenant = 'two',targets = {['box@one.test'] = true}}
refusal(function() split(message,conn) end,451)
for _, problem in ipairs {'open','query','close'} do
  failure = problem
  refusal(function() handlers.smtp_server_rcpt_to('unknown@one.test',conn) end,451)
  assert(conn.values.jfm_scan_tenant == 'one')
  assert(not pcall(submission.sender_tenant,'send@one.test','send@one.test'))
  failure = nil
end
assert(opened == closed)
delivery.register(true)
local report = handlers.log_disposition_jfm_delivery_report
local failed = {id = 'id', type = 'Expiration', recipient = 'box@one.test', response = {content = 'failed'}}
report({get_meta = function() return nil end},failed)
assert(injected == 1)
report_recipient = 'send@one.test'
report({get_meta = function() return nil end},failed)
assert(injected == 1)
local reports = dofile('/etc/jfm/kumo/delivery_reports.lua')
local privacy
reports.register(function() return {batches = {}} end)
local generate = kumo.generate_rfc3464_message
kumo.generate_rfc3464_message = function(...)
  privacy = select(3,...)
  return generate(...)
end
local report_message = {get_meta = function(_,key)
  if key == 'jfm_accepted' then return {['box@one.test'] = 'unknown@one.test'} end
  if key == 'campaign' then return 'jfm-delivery-report' end
end}
handlers.log_disposition_jfm_delivery_report(report_message,failed)
assert(not privacy, 'A delivery report generated a report about itself')
report_message.get_meta = function(_,key)
  if key == 'jfm_accepted' then return {['box@one.test'] = 'unknown@one.test'} end
end
handlers.log_disposition_jfm_delivery_report(report_message,failed)
assert(privacy.recipient == 'unknown@one.test' and privacy.response.content == 'Delivery to this address failed',
  'Report leaked the expanded recipient or internal response')
assert(sql_query('DROP TABLE catchalls'))
refusal(function() handlers.smtp_server_rcpt_to('box@one.test',conn) end,451)
"""

--[[
AdiosPanel sender lists. Installed by AdiosPanel; do not edit.

adios-agent writes these maps to $LOCAL_CONFDIR/adios/ and Rspamd re-reads
them when they change:
  user-block.map, user-allow.map      "<recipient domain>|<sender>" per line
  global-block.map, global-allow.map  "<sender>" per line
  global-block-ip.map                 client IP addresses and networks
A sender is "user@domain" or "@domain"; "@domain" also covers subdomains.

Blocks match the envelope sender or the From header, and refuse the message
when every recipient domain blocked the sender. Allow entries count only when
the sender is authenticated for the address that matched: SPF for the
envelope sender, DKIM or DMARC for the From header. A forged From address
therefore never passes because someone allowed it.
]]

local N = 'adios_senders'
local dir = rspamd_paths['LOCAL_CONFDIR'] .. '/adios/'

local function set_map(file, desc)
  return rspamd_config:add_map({ type = 'set', url = dir .. file, description = desc })
end

local maps = {
  user_block = set_map('user-block.map', 'AdiosPanel: senders blocked by account owners'),
  user_allow = set_map('user-allow.map', 'AdiosPanel: senders allowed by account owners'),
  global_block = set_map('global-block.map', 'AdiosPanel: senders blocked on this server'),
  global_allow = set_map('global-allow.map', 'AdiosPanel: senders allowed on this server'),
  global_ip = rspamd_config:add_map({
    type = 'radix', url = dir .. 'global-block-ip.map',
    description = 'AdiosPanel: client networks blocked on this server',
  }),
}

-- Lookup keys for the envelope sender and the From header: the address,
-- then "@domain" for the domain and each parent domain (not the bare TLD).
local function sender_keys(task)
  local out = {}
  for _, via in ipairs({ 'smtp', 'mime' }) do
    local from = task:get_from(via)
    local f = from and from[1]
    if f and f.addr and f.addr ~= '' and f.domain and f.domain ~= '' then
      local dom = string.lower(f.domain)
      table.insert(out, { key = string.lower(f.addr), via = via, domain = dom })
      local d = dom
      while d and d:find('.', 1, true) do
        table.insert(out, { key = '@' .. d, via = via, domain = dom })
        d = d:match('^[^.]+%.(.+)$')
      end
    end
  end
  return out
end

local function rcpt_domains(task)
  local rcpts = task:get_recipients('smtp') or task:get_recipients('mime') or {}
  local seen, out = {}, {}
  for _, r in ipairs(rcpts) do
    local d = r.domain and string.lower(r.domain)
    if d and d ~= '' and not seen[d] then
      seen[d] = true
      table.insert(out, d)
    end
  end
  return out
end

local function has(map, key)
  return map and map:get_key(key) and true or false
end

-- True when the sender is authenticated for the address that matched.
local function authenticated(task, s)
  if s.via == 'smtp' then
    return task:has_symbol('R_SPF_ALLOW')
  end
  if task:has_symbol('DMARC_POLICY_ALLOW') then
    return true
  end
  local dkim = task:get_symbol('R_DKIM_ALLOW')
  for _, sym in ipairs(dkim or {}) do
    for _, opt in ipairs(sym.options or {}) do
      if string.lower(opt:match('^([^:]+)') or '') == s.domain then
        return true
      end
    end
  end
  return false
end

local block_id = rspamd_config:register_symbol({
  name = 'ADIOS_BLOCK_CHECK',
  type = 'prefilter',
  priority = 8,
  callback = function(task)
    local ip = task:get_from_ip()
    if ip and ip:is_valid() and maps.global_ip and maps.global_ip:get_key(ip) then
      task:insert_result('ADIOS_GLOBAL_BLOCK', 1.0, tostring(ip))
      task:set_pre_result('reject', 'Sender blocked by this server', N)
      return
    end
    local senders = sender_keys(task)
    for _, s in ipairs(senders) do
      if has(maps.global_block, s.key) then
        task:insert_result('ADIOS_GLOBAL_BLOCK', 1.0, s.key)
        task:set_pre_result('reject', 'Sender blocked by this server', N)
        return
      end
    end
    local doms = rcpt_domains(task)
    local blocked, hit = 0, nil
    for _, d in ipairs(doms) do
      for _, s in ipairs(senders) do
        if has(maps.user_block, d .. '|' .. s.key) then
          blocked, hit = blocked + 1, s.key
          break
        end
      end
    end
    if blocked > 0 and blocked == #doms then
      task:insert_result('ADIOS_USER_BLOCK', 1.0, hit)
      task:set_pre_result('reject', 'Sender blocked by the recipient', N)
    elseif blocked > 0 then
      task:insert_result('ADIOS_USER_BLOCK_PARTIAL', 1.0, hit)
    end
  end,
})

local allow_id = rspamd_config:register_symbol({
  name = 'ADIOS_ALLOW_CHECK',
  type = 'callback',
  callback = function(task)
    local senders = sender_keys(task)
    for _, s in ipairs(senders) do
      if has(maps.global_allow, s.key) and authenticated(task, s) then
        task:insert_result('ADIOS_GLOBAL_ALLOW', 1.0, s.key)
        return
      end
    end
    for _, d in ipairs(rcpt_domains(task)) do
      for _, s in ipairs(senders) do
        if has(maps.user_allow, d .. '|' .. s.key) and authenticated(task, s) then
          task:insert_result('ADIOS_USER_ALLOW', 1.0, s.key)
          return
        end
      end
    end
  end,
})
-- DMARC runs after SPF and DKIM, so their results are known here.
rspamd_config:register_dependency('ADIOS_ALLOW_CHECK', 'DMARC_CALLBACK')

local function virtual(name, parent, score, desc)
  rspamd_config:register_symbol({ name = name, type = 'virtual', parent = parent })
  rspamd_config:set_metric_symbol({ name = name, score = score, group = 'adios', description = desc })
end

virtual('ADIOS_GLOBAL_BLOCK', block_id, 0.0, 'Sender or client blocked by the server admin')
virtual('ADIOS_USER_BLOCK', block_id, 0.0, 'Sender blocked by the recipient')
virtual('ADIOS_USER_BLOCK_PARTIAL', block_id, 6.0, 'Sender blocked by some of the recipients')
virtual('ADIOS_GLOBAL_ALLOW', allow_id, -20.0, 'Authenticated sender allowed by the server admin')
virtual('ADIOS_USER_ALLOW', allow_id, -15.0, 'Authenticated sender allowed by the recipient')

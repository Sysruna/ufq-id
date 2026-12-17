-- Atomic Window Resync CAS (POST /v1/resync)
-- KEYS[1]: ufq:{<session_id>}:state
-- ARGV[1]: expected_seed_hex
-- ARGV[2]: new_tb
-- ARGV[3]: new_counter

if redis.call('EXISTS', KEYS[1]) == 0 then
  return {401, 'UNKNOWN_SESSION'}
end

local cur_seed = redis.call('HGET', KEYS[1], 'seed_hex')
if cur_seed ~= ARGV[1] then
  return {401, 'INVALID_RESYNC_STATE'}
end

redis.call('HSET', KEYS[1], 'last_tb', ARGV[2], 'counter', ARGV[3])
return {200, ARGV[2], tostring(tonumber(ARGV[3]) + 1)}

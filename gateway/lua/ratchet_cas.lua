-- Atomic Single-Slot Hybrid Ratchet CAS Transition
-- All keys share the same Redis Cluster hashtag: ufq:{<session_id>}:*
-- KEYS[1]: ufq:{<session_id>}:state
-- KEYS[2]: ufq:{<session_id>}:consumed
-- ARGV[1]: expected_seed_hex (CAS guard against concurrent race)
-- ARGV[2]: candidate_id (ufq1_...)
-- ARGV[3]: next_seed_hex
-- ARGV[4]: target_tb
-- ARGV[5]: target_counter
-- ARGV[6]: server_tb
-- ARGV[7]: max_counter_drift
-- ARGV[8]: consumed_ttl_sec

if redis.call('EXISTS', KEYS[1]) == 0 then
  return {401, 'UNKNOWN_SESSION'}
end

if redis.call('SISMEMBER', KEYS[2], ARGV[2]) == 1 then
  return {401, 'REPLAY_DETECTED'}
end

local cur_seed = redis.call('HGET', KEYS[1], 'seed_hex')
if cur_seed ~= ARGV[1] then
  return {401, 'CAS_CONFLICT_OR_STALE_SEED'}
end

local target_tb = tonumber(ARGV[4])
local server_tb = tonumber(ARGV[6])
if math.abs(target_tb - server_tb) > 1 then
  return {422, 'TIME_BUCKET_OUT_OF_WINDOW'}
end

local last_counter = tonumber(redis.call('HGET', KEYS[1], 'counter') or '-1')
local target_counter = tonumber(ARGV[5])
local max_drift = tonumber(ARGV[7])

if target_counter <= last_counter then
  return {401, 'NON_MONOTONIC_COUNTER'}
end

if target_counter > (last_counter + max_drift) then
  return {422, 'COUNTER_DRIFT_OUT_OF_WINDOW'}
end

redis.call('HSET', KEYS[1], 'seed_hex', ARGV[3], 'counter', tostring(target_counter), 'last_tb', tostring(target_tb))
redis.call('SADD', KEYS[2], ARGV[2])
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[8]))

return {200, tostring(target_tb), tostring(target_counter + 1)}

-- Atomic Window Resync CAS (POST /v1/resync) with Replay Protection
-- All keys share the same Redis Cluster hashtag: ufq:{<session_id>}:*
-- KEYS[1]: ufq:{<session_id>}:state
-- KEYS[2]: ufq:{<session_id>}:used_resync
-- ARGV[1]: expected_seed_hex
-- ARGV[2]: new_tb
-- ARGV[3]: new_counter (the next counter the client will use)
-- ARGV[4]: proof_hash (digest of proofHex so raw proof is never stored)
-- ARGV[5]: server_tb
-- ARGV[6]: max_resync_tb_skew
-- ARGV[7]: used_resync_ttl_sec

if redis.call('EXISTS', KEYS[1]) == 0 then
  return {401, 'UNKNOWN_SESSION'}
end

local cur_seed = redis.call('HGET', KEYS[1], 'seed_hex')
if cur_seed ~= ARGV[1] then
  return {401, 'INVALID_RESYNC_STATE'}
end

if redis.call('SISMEMBER', KEYS[2], ARGV[4]) == 1 then
  return {401, 'RESYNC_PROOF_REPLAYED'}
end

local new_tb = tonumber(ARGV[2])
local server_tb = tonumber(ARGV[5])
local max_skew = tonumber(ARGV[6])
if math.abs(new_tb - server_tb) > max_skew then
  return {422, 'RESYNC_TB_OUT_OF_RANGE'}
end

local last_counter = tonumber(redis.call('HGET', KEYS[1], 'counter') or '-1')
local new_counter = tonumber(ARGV[3])
if new_counter <= last_counter then
  return {401, 'NON_MONOTONIC_RESYNC_COUNTER'}
end
local MAX_RESYNC_COUNTER_JUMP = 1024
if (new_counter - last_counter) > MAX_RESYNC_COUNTER_JUMP then
  return {422, 'RESYNC_COUNTER_JUMP_TOO_LARGE'}
end

redis.call('HSET', KEYS[1], 'last_tb', tostring(new_tb), 'counter', tostring(new_counter - 1))
redis.call('SADD', KEYS[2], ARGV[4])
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[7]))

return {200, tostring(new_tb), tostring(new_counter)}

-- Atomic TOFU Claim (Single-Slot Redis Cluster)
-- KEYS[1]: ufq:{<k_init_hash>}:claim
-- KEYS[2]: ufq:{<session_id>}:state  (NOTE: in Cluster mode, use claim key in separate call or same hashtag)
-- ARGV[1]: session_id
-- ARGV[2]: claim_ttl_sec
local claimed = redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', tonumber(ARGV[2]))
if not claimed then
  return {0, 'ALREADY_CLAIMED'}
end
return {1, 'OK'}

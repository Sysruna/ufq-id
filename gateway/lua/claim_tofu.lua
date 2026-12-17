-- Atomic TOFU Claim (Single-Slot per k_init hash)
-- KEYS[1]: ufq:{<k_init_hash>}:claim
-- ARGV[1]: session_id
-- ARGV[2]: claim_ttl_sec
--
-- NOTE: In Redis Cluster mode, `claim` key uses `{<k_init_hash>}` while session
-- state uses `{<session_id>}` (different hash slots). The gateway creates
-- `ufq:{<session_id>}:state` immediately after this succeeds and rolls back
-- `KEYS[1]` if state creation fails so k_init is never orphaned.
local claimed = redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', tonumber(ARGV[2]))
if not claimed then
  return {0, 'ALREADY_CLAIMED'}
end
return {1, 'OK'}

/**
 * Decoupled OpenID AuthZEN 1.0 compatible PolicyGuard hook.
 */
export class AllowListPolicyGuard {
  constructor(allowedActions = ['verify:ingress', 'resync:session']) {
    this.allowedActions = new Set(allowedActions);
  }

  async evaluate({ subjectId, action, resourceId }) {
    const decision = this.allowedActions.has(action);
    return {
      decision,
      subjectId,
      action,
      resourceId,
      reason: decision ? undefined : 'action_not_permitted',
    };
  }
}

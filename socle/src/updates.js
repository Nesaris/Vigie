// An expiring, read-only hint. The Hub alone authenticates the operator
// and resolves the actual update at the time of the request.
export class UpdateNotice {
  set(body) {
    if (body?.clear === true) { this.current = null; return true; }
    const { instance, version, hub, image, replacement, advisories = [] } = body || {};
    if (typeof instance !== 'string' || !/^i_[a-zA-Z0-9_-]{1,96}$/.test(instance) ||
        typeof hub !== 'string' || hub.length > 512) return false;
    // Known flaws of the version in place: announced even while no update exists.
    if (!Array.isArray(advisories) || advisories.length > 20 || !advisories.every(a =>
      typeof a?.id === 'string' && /^[A-Za-z0-9][A-Za-z0-9-]{2,39}$/.test(a.id) &&
      ['critical', 'high', 'medium', 'low'].includes(a.severity) &&
      (a.score === null || (typeof a.score === 'number' && a.score >= 0 && a.score <= 10)) &&
      typeof a.fixed === 'boolean')) return false;
    const update = typeof version === 'string' && /^[0-9][0-9a-zA-Z.+_-]{0,63}$/.test(version);
    if (!update && (version !== undefined || !advisories.length)) return false;
    let base;
    try { base = new URL(hub); } catch { return false; }
    if (!['https:', 'http:'].includes(base.protocol) || base.origin !== hub) return false;
    this.current = { instance, version: update ? version : '', hub, image: image === true,
      replacement: typeof replacement === 'string' ? replacement.slice(0, 80) : '',
      advisories: advisories.map(({ id, severity, score, fixed }) => ({ id, severity, score, fixed })) };
    this.until = Date.now() + 180000;
    return true;
  }
  get() {
    return Date.now() < this.until ? this.current || null : null;
  }
}

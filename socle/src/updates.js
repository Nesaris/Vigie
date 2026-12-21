// An expiring, read-only hint. The Hub alone authenticates the operator
// and resolves the actual update at the time of the request.
export class UpdateNotice {
  set(body) {
    if (body?.clear === true) { this.current = null; return true; }
    const { instance, version, hub, image, replacement } = body || {};
    if (typeof instance !== 'string' || !/^i_[a-zA-Z0-9_-]{1,96}$/.test(instance) ||
        typeof version !== 'string' || !/^[0-9][0-9a-zA-Z.+_-]{0,63}$/.test(version) ||
        typeof hub !== 'string' || hub.length > 512) return false;
    let base;
    try { base = new URL(hub); } catch { return false; }
    if (!['https:', 'http:'].includes(base.protocol) || base.origin !== hub) return false;
    this.current = { instance, version, hub, image: image === true,
      replacement: typeof replacement === 'string' ? replacement.slice(0, 80) : '' };
    this.until = Date.now() + 180000;
    return true;
  }
  get() {
    return Date.now() < this.until ? this.current || null : null;
  }
}

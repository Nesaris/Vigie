export function updateNotice(endpoint, user = '') {
  const labels = {
    en: ['Update available', 'Update', 'Later', 'Open in Hub to confirm', 'New build'],
    fr: ['Mise à jour disponible', 'Mettre à jour', 'Plus tard', 'Ouvrir dans le Hub pour confirmer', 'Nouvelle image'],
    es: ['Actualización disponible', 'Actualizar', 'Más tarde', 'Abrir en Hub para confirmar', 'Nueva imagen'],
    de: ['Update verfügbar', 'Aktualisieren', 'Später', 'Zur Bestätigung im Hub öffnen', 'Neues Image'],
    pt: ['Atualização disponível', 'Atualizar', 'Mais tarde', 'Abrir no Hub para confirmar', 'Nova imagem'],
    it: ['Aggiornamento disponibile', 'Aggiorna', 'Più tardi', 'Apri in Hub per confermare', 'Nuova immagine'],
  };
  const flaws = {
    en: ['Security flaw in this version', 'Our teams are working on it', 'Fixed in the update', { critical: 'critical', high: 'high', medium: 'medium', low: 'low' }],
    fr: ['Faille de sécurité dans cette version', 'Nos équipes travaillent dessus', 'Corrigée dans la mise à jour', { critical: 'critique', high: 'haute', medium: 'moyenne', low: 'faible' }],
    es: ['Fallo de seguridad en esta versión', 'Nuestros equipos están trabajando en ello', 'Corregido en la actualización', { critical: 'crítico', high: 'alto', medium: 'medio', low: 'bajo' }],
    de: ['Sicherheitslücke in dieser Version', 'Unsere Teams arbeiten daran', 'Im Update behoben', { critical: 'kritisch', high: 'hoch', medium: 'mittel', low: 'niedrig' }],
    pt: ['Falha de segurança nesta versão', 'As nossas equipas estão a trabalhar nisso', 'Corrigida na atualização', { critical: 'crítica', high: 'alta', medium: 'média', low: 'baixa' }],
    it: ['Falla di sicurezza in questa versione', 'I nostri team ci stanno lavorando', 'Corretta nell’aggiornamento', { critical: 'critica', high: 'alta', medium: 'media', low: 'bassa' }],
  };
  const make = (tag, cls, text) => {
    const node = document.createElement(tag);
    node.className = cls;
    if (text) node.textContent = text;
    return node;
  };
  const bar = make('div', 'update-notice update-bar');
  const settings = make('div', 'update-notice update-settings');
  bar.setAttribute('role', 'status');
  bar.hidden = settings.hidden = true;
  let active, last, key, deferred, stamp, busy = false, expires;
  const render = () => {
    const lang = document.documentElement.lang.split('-')[0];
    const signature = JSON.stringify([lang, active]);
    if (last !== signature) {
      last = signature;
      bar.replaceChildren();
      settings.replaceChildren();
      if (active) {
        const [title, update, later, confirm, image] = labels[lang] || labels.en;
        const [flaw, working, fixed, levels] = flaws[lang] || flaws.en;
        const list = active.advisories || [];
        const named = a => a.id + ' · ' + levels[a.severity] + (a.score === null ? '' : ' ' + a.score);
        const state = done => (done ? fixed : working);
        const url = new URL(active.hub);
        // Without a published Hub name, the host ports share one machine.
        if (url.hostname === 'hub') url.hostname = location.hostname;
        url.hash = 'update/' + active.instance;
        key = 'hub:later:' + user + ':' + active.instance;
        stamp = JSON.stringify([active.version, active.image, active.replacement, ...list.map(a => [a.id, a.fixed])]);
        try { deferred = localStorage.getItem(key); } catch { /* memory only */ }
        for (const host of [bar, settings]) {
          const info = make('div', 'update-info');
          const offer = [active.replacement, 'v' + active.version, active.image && image].filter(Boolean).join(' · ');
          const solved = active.version && list.every(a => a.fixed);
          host.classList.toggle('update-flaw', list.length > 0);
          // Worst first: its severity gives the colour, as in the Hub.
          if (list.length) host.dataset.gravite = list[0].severity; else delete host.dataset.gravite;
          if (list.length) {
            info.append(make('strong', '', flaw));
            // The bar holds on one line: the worst flaw, how many more, and where the fix stands.
            if (host === bar) info.append(make('span', '', named(list[0]) + (list.length > 1 ? ' +' + (list.length - 1) : '')), make('em', '', solved ? fixed + ' · ' + offer : working));
            else for (const a of list) {
              const line = make('p', '');
              line.append(make('span', '', named(a)), make('em', '', state(a.fixed)));
              info.append(line);
            }
          }
          if (active.version && list.length) { if (host !== bar || !solved) info.append(make('em', '', title + ' · ' + offer)); }
          else if (active.version) info.append(make('strong', '', title), make('span', '', offer));
          const link = make('a', 'update-apply', update);
          Object.assign(link, { href: url.href, target: '_blank', rel: 'noopener noreferrer', title: confirm });
          const actions = make('div', 'update-actions');
          if (active.version) actions.append(link);
          if (host === bar) {
            const button = make('button', 'update-later', list.length ? '×' : later);
            button.title = later;
            button.setAttribute('aria-label', later);
            button.type = 'button';
            button.onclick = () => {
              deferred = stamp;
              try { localStorage.setItem(key, stamp); } catch { /* memory only */ }
              render();
            };
            actions.append(button);
          }
          host.append(info, actions);
        }
      }
    }
    settings.hidden = !active;
    bar.hidden = !active || deferred === stamp;
  };
  async function check() {
    if (busy || document.hidden) return;
    busy = true;
    try {
      const r = await fetch(endpoint, { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(8000) });
      if (!r.ok && ![401, 403, 404].includes(r.status)) return;
      active = r.ok ? (await r.json()).update : null;
      clearTimeout(expires);
      if (active) expires = setTimeout(() => { active = null; render(); }, 180000);
      render();
    } catch { /* temporary outage: let the previous hint expire */ }
    finally { busy = false; }
  }
  const timer = setInterval(check, 60000);
  const sync = e => { if (e.key === key) { deferred = e.newValue; render(); } };
  const lang = new MutationObserver(render);
  lang.observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  document.addEventListener('visibilitychange', check);
  window.addEventListener('storage', sync);
  check();
  return { bar, settings, stop() {
    clearInterval(timer); clearTimeout(expires); lang.disconnect();
    document.removeEventListener('visibilitychange', check);
    window.removeEventListener('storage', sync);
    bar.remove(); settings.remove();
  } };
}

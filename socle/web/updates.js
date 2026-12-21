export function updateNotice(endpoint, user = '') {
  const labels = {
    en: ['Update available', 'Update', 'Later', 'Open in Hub to confirm', 'New build'],
    fr: ['Mise à jour disponible', 'Mettre à jour', 'Plus tard', 'Ouvrir dans le Hub pour confirmer', 'Nouvelle image'],
    es: ['Actualización disponible', 'Actualizar', 'Más tarde', 'Abrir en Hub para confirmar', 'Nueva imagen'],
    de: ['Update verfügbar', 'Aktualisieren', 'Später', 'Zur Bestätigung im Hub öffnen', 'Neues Image'],
    pt: ['Atualização disponível', 'Atualizar', 'Mais tarde', 'Abrir no Hub para confirmar', 'Nova imagem'],
    it: ['Aggiornamento disponibile', 'Aggiorna', 'Più tardi', 'Apri in Hub per confermare', 'Nuova immagine'],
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
        const url = new URL(active.hub);
        // Without a published Hub name, the host ports share one machine.
        if (url.hostname === 'hub') url.hostname = location.hostname;
        url.hash = 'update/' + active.instance;
        key = 'hub:later:' + user + ':' + active.instance;
        stamp = JSON.stringify([active.version, active.image, active.replacement]);
        try { deferred = localStorage.getItem(key); } catch { /* memory only */ }
        for (const host of [bar, settings]) {
          const info = make('div', 'update-info');
          info.append(make('strong', '', title), make('span', '', [active.replacement, 'v' + active.version, active.image && image].filter(Boolean).join(' · ')));
          const link = make('a', 'update-apply', update);
          Object.assign(link, { href: url.href, target: '_blank', rel: 'noopener noreferrer', title: confirm });
          const actions = make('div', 'update-actions');
          actions.append(link);
          if (host === bar) {
            const button = make('button', 'update-later', later);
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

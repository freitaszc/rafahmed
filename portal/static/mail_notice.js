(() => {
  const url = document.currentScript.dataset.mail;
  let busy = false, next = 0, stopped = false, scope, last;
  const banner = document.createElement('div');
  banner.setAttribute('role','status');
  banner.style.cssText = 'position:fixed;right:16px;bottom:24px;z-index:9999;max-width:calc(100vw - 32px);border-radius:12px;background:#10375b;box-shadow:0 3px 15px #102c4530;font:500 14px/1.5 system-ui';
  document.body.append(banner);
  function notify() {
    const link = document.createElement('a');
    link.href = url;
    link.style.cssText = 'display:block;padding:11px 17px;color:white;text-decoration:none;border-left:4px solid #4ed9bd;border-radius:12px';
    link.textContent = 'Novo e-mail na caixa de entrada';
    banner.replaceChildren(link);
    setTimeout(() => { if (document.activeElement !== link) link.remove(); }, 6500);
    link.onblur = () => link.remove();
  }
  async function check() {
    if (busy || stopped || document.hidden || Date.now() < next) return;
    busy = true;
    next = Date.now()+60000;
    try {
      const res = await fetch(url+'?notice=1',{cache:'no-store',redirect:'manual'});
      if (res.status===204 || res.type==='opaqueredirect') { stopped=true; return; }
      if (!res.ok) return;
      const data = await res.json();
      if (!Number.isSafeInteger(data.latest) || !data.scope) return;
      if (scope && scope!==data.scope) { stopped=true; return; }
      scope = data.scope;
      const key = 'rm-mail-'+scope;
      try { last ??= JSON.parse(sessionStorage.getItem(key)); } catch {}
      if (last != null && data.latest>last && !document.hidden) notify();
      if (!document.hidden) {
        last = Math.max(last || 0,data.latest);
        try { sessionStorage.setItem(key,String(last)); } catch {}
      }
    } catch {} finally { busy=false; }
  }
  document.addEventListener('visibilitychange',check);
  setInterval(check,60000);
  check();
})();

/* Unlock: the site's data, scripts and scans are encrypted (AES-256-GCM, key from the passphrase by PBKDF2-SHA256).
   lock.json: {salt, iter, check, files:[...]}. Each .enc file is 12-byte IV + ciphertext + 16-byte tag. */
(() => {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  let key = null, meta = null; const urls = {};
  async function derive(pass){
    const base = await crypto.subtle.importKey('raw', enc.encode(pass.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({name: 'PBKDF2', salt: b64(meta.salt), iterations: meta.iter, hash: 'SHA-256'}, base, {name: 'AES-GCM', length: 256}, true, ['decrypt']);
  }
  async function open(path){
    const buf = new Uint8Array(await fetch(path + '.enc?b=' + meta.build).then(r => { if (!r.ok) throw new Error(path); return r.arrayBuffer(); }));
    return crypto.subtle.decrypt({name: 'AES-GCM', iv: buf.slice(0, 12)}, key, buf.slice(12));
  }
  const lock = {
    async json(p){ return JSON.parse(dec.decode(await open(p))); },
    async text(p){ return dec.decode(await open(p)); },
    async url(p){ if (!urls[p]) urls[p] = URL.createObjectURL(new Blob([await open(p)], {type: 'image/jpeg'})); return urls[p]; },
    forget(){ sessionStorage.removeItem('lock-key'); location.reload(); }
  };
  async function tryKey(k){
    key = k;
    try { const ok = dec.decode(await crypto.subtle.decrypt({name: 'AES-GCM', iv: b64(meta.check.iv)}, key, b64(meta.check.data))); return ok === 'ok'; } catch (e) { return false; }
  }
  async function start(){
    window.__lock = lock;
    const code = []; for (const p of meta.scripts) code.push(await lock.text(p));
    for (const c of code){ const s = document.createElement('script'); s.textContent = c; document.body.appendChild(s); }
    document.getElementById('lock').remove();
  }
  function fail(e){
    sessionStorage.removeItem('lock-key');
    const box = document.getElementById('lock'); box.hidden = false;
    box.querySelector('.msg').textContent = 'The tree could not be opened (' + (e && e.message || e) + '). Reload the page and try again.';
  }
  async function init(){
    meta = await fetch('lock.json', {cache: 'no-store'}).then(r => r.json());
    const saved = sessionStorage.getItem('lock-key');
    if (saved){ const k = await crypto.subtle.importKey('raw', b64(saved), 'AES-GCM', true, ['decrypt']); if (await tryKey(k)) return start().catch(fail); }
    const box = document.getElementById('lock'); box.hidden = false;
    const form = box.querySelector('form'), inp = form.querySelector('input'), msg = box.querySelector('.msg');
    inp.focus();
    form.onsubmit = async e => {
      e.preventDefault(); msg.textContent = 'Checking…';
      const k = await derive(inp.value);
      if (await tryKey(k)){ sessionStorage.setItem('lock-key', btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', k))))); msg.textContent = ''; start().catch(fail); }
      else { msg.textContent = 'That is not the passphrase. Check the spelling and spaces.'; inp.select(); }
    };
  }
  init().catch(fail);
})();

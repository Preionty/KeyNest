(function ($, C) {
  'use strict';
  const state = { csrf: '', user: null, vault: null, key: null, items: [], view: 'vault', recoveryMode: false, copyTimer: null };
  const api = (action, data, method) => {
    method = method || (data ? 'POST' : 'GET');
    return $.ajax({ url: `api.php?action=${encodeURIComponent(action)}`, method, contentType: 'application/json', headers: method === 'GET' ? {} : { 'X-CSRF-Token': state.csrf }, data: data ? JSON.stringify(data) : undefined });
  };
  const esc = (v) => $('<div>').text(v == null ? '' : String(v)).html();
  const toast = (message) => { $('#toast').text(message).addClass('show'); clearTimeout(toast.timer); toast.timer = setTimeout(() => $('#toast').removeClass('show'), 2600); };
  const errText = (xhr) => xhr.responseJSON?.error || 'Something went wrong. Please try again.';
  const dateText = (s) => s ? new Date(s.replace(' ', 'T') + (s.includes('Z') ? '' : 'Z')).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';
  const uuid = C.uuid;

  function showAuth(tab) {
    $('#app').addClass('hidden'); $('#auth-screen').removeClass('hidden');
    $('.auth-tab').removeClass('active').filter(`[data-auth-tab="${tab || 'login'}"]`).addClass('active');
    $('.auth-form').addClass('hidden'); $(`#${tab === 'register' ? 'register' : 'login'}-form`).removeClass('hidden');
  }
  function showForgot() { $('.auth-form').addClass('hidden'); $('#forgot-form').removeClass('hidden'); }
  async function enterApp(user) {
    state.user = user;
    $('#auth-screen').addClass('hidden'); $('#app').removeClass('hidden'); $('#profile-avatar').text((user.name || user.email || 'K').slice(0,1).toUpperCase());
    if (user.role === 'admin') $('#admin-nav').removeClass('hidden'); else $('#admin-nav').addClass('hidden');
    await loadVault();
  }
  async function loadVault() {
    const result = await api('vault');
    state.vault = result.vault; state.key = null;
    if (!result.vault) { openUnlock(true, null); return; }
    state.pending = result; openUnlock(false, result);
  }
  function openUnlock(setup, result) {
    state.pending = result;
    state.recoveryMode = false;
    $('#unlock-title').text(setup ? 'Set up your vault' : 'Unlock your vault');
    $('#unlock-copy').text(setup ? 'Create a strong Master Password. It is never sent to the server and cannot be reset by KeyNest.' : 'Your Master Password is processed only in this browser.');
    $('#confirm-wrap').toggle(setup); $('#confirm-wrap input').prop('required', setup);
    $('#recovery-setup').toggle(setup); $('#unlock-form button[type=submit]').text(setup ? 'Set up vault' : 'Unlock vault');
    $('#unlock-form [name=master_password]').attr('autocomplete', setup ? 'new-password' : 'current-password').attr('placeholder', setup ? 'At least 12 characters' : 'Master Password');
    $('#unlock-error').text('');
    $('#unlock-dialog').attr('data-setup', setup ? '1' : '0').prop('open', true);
    if (!setup) {
      if (!$('#use-recovery').length) $('<button id="use-recovery" class="text-button" type="button">Use recovery key instead</button>').insertBefore('#unlock-error');
    } else $('#use-recovery').remove();
  }
  function showRecoverySecret(secret) {
    $('#recovery-key-value').text(secret); $('#recovery-key-dialog').prop('open', true);
    $('#ack-recovery').off('click').on('click', function () { $('#recovery-key-value').empty(); $('#recovery-key-dialog').prop('open', false); $('#unlock-dialog').prop('open', false); state.key = state.newKey; state.newKey = null; state.items = []; render(); });
    $('#download-recovery').off('click').on('click', function () { const blob = new Blob([`KeyNest Recovery Key\n\n${secret}\n\nKeep this secret offline. Anyone who has it may unlock your vault.\n`], { type: 'text/plain' }); downloadBlob(blob, 'keynest-recovery-key.txt'); });
  }
  function downloadBlob(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }

  $('.auth-tab').on('click', function () { showAuth($(this).data('auth-tab')); });
  $('.forgot-link').on('click', showForgot); $('.back-link').on('click', () => showAuth('login'));
  $('#register-form').on('submit', async function (e) {
    e.preventDefault(); const f = this;
    try { const r = await api('register', { full_name: f.full_name.value, email: f.email.value, password: f.password.value }); toast(r.message); f.reset(); showAuth('login'); if (r.development_verification_link) alert(`Local development verification link:\n${r.development_verification_link}`); }
    catch (x) { toast(errText(x)); }
  });
  $('#login-form').on('submit', async function (e) {
    e.preventDefault(); const f = this;
    try { const r = await api('login', { email: f.email.value, password: f.password.value, device_label: navigator.userAgentData?.platform || 'Browser' }); state.csrf = r.csrf; await enterApp(r.user); }
    catch (x) { toast(errText(x)); }
  });
  $('#forgot-form').on('submit', async function (e) { e.preventDefault(); try { const r = await api('forgot-account-password', { email: this.email.value }); toast(r.message); if (r.development_reset_link) alert(`Local development reset link:\n${r.development_reset_link}`); } catch (x) { toast(errText(x)); } });

  $('#unlock-form').on('submit', async function (e) {
    e.preventDefault(); const f = this, setup = $('#unlock-dialog').attr('data-setup') === '1'; const secret = f.master_password.value;
    $('#unlock-error').text('');
    if (setup && secret !== f.confirm_password.value) { $('#unlock-error').text('The Master Passwords do not match.'); return; }
    const submit = $('#unlock-form button[type=submit]'); submit.prop('disabled', true).text('Deriving key…');
    try {
      if (setup) {
        const made = await C.makeVault(state.user.id, secret);
        await api('vault', made.vaultPayload);
        await api('recovery-save', made.recoveryPayload);
        state.vault = { vault_id: made.vaultId }; state.newKey = made.dek;
        state.pending = await api('vault');
        f.reset(); $('#unlock-dialog').prop('open', false); showRecoverySecret(made.recoveryKey);
      } else {
        state.key = state.recoveryMode ? await C.unlockRecovery(state.user.id, state.vault.vault_id, state.pending.recovery, secret) : await C.unlockVault(state.user.id, state.vault, secret);
        f.reset(); $('#unlock-dialog').prop('open', false); await decryptItems(state.pending.items); render();
      }
    } catch (x) { $('#unlock-error').text(setup ? 'Vault setup failed. Check the browser crypto support and try again.' : 'That key did not unlock this vault.'); }
    finally { submit.prop('disabled', false).text(setup ? 'Set up vault' : (state.recoveryMode ? 'Unlock with recovery key' : 'Unlock vault')); }
  });
  $(document).on('click', '#use-recovery', function () {
    if (!state.pending?.recovery) { $('#unlock-error').text('No recovery key is configured for this vault.'); return; }
    state.recoveryMode = !state.recoveryMode;
    $('#unlock-title').text(state.recoveryMode ? 'Use recovery key' : 'Unlock your vault');
    $('#unlock-copy').text(state.recoveryMode ? 'Paste the recovery key you saved during vault setup.' : 'Your Master Password is processed only in this browser.');
    $('#unlock-form [name=master_password]').attr('placeholder', state.recoveryMode ? 'Recovery key' : 'Master Password');
    $('#unlock-form button[type=submit]').text(state.recoveryMode ? 'Unlock with recovery key' : 'Unlock vault'); $('#unlock-error').text('');
  });

  async function decryptItems(rows) {
    const out = [];
    for (const row of rows) { try { out.push({ id: row.item_id, data: await C.decryptItem(state.key, state.user.id, row) }); } catch (e) { console.error('An encrypted item failed integrity verification.'); } }
    state.items = out;
    $('#item-count').text(out.filter((x) => x.data.kind === 'login').length);
  }
  async function saveItem(data) {
    const id = data.id || uuid(); delete data.id;
    const encrypted = await C.encryptItem(state.key, state.user.id, id, data);
    await api('item-save', { item_id: id, ciphertext: encrypted.ciphertext, nonce: encrypted.nonce });
    if (state.pending) {
      const serverItem = { item_id: id, payload_ciphertext: encrypted.ciphertext, nonce: encrypted.nonce, payload_version: 1, created_at: new Date().toISOString(), updated_at: new Date().toISOString() };
      const pendingIndex = state.pending.items.findIndex((x) => x.item_id === id);
      if (pendingIndex < 0) state.pending.items.unshift(serverItem); else state.pending.items[pendingIndex] = serverItem;
    }
    const index = state.items.findIndex((x) => x.id === id); const record = { id, data };
    if (index < 0) state.items.unshift(record); else state.items[index] = record;
    $('#item-count').text(state.items.filter((x) => x.data.kind === 'login').length); render();
  }
  async function clearClipboardIfMatching(value) {
    if (!value || !navigator.clipboard?.readText || !navigator.clipboard?.writeText) return;
    try { if (await navigator.clipboard.readText() === value) await navigator.clipboard.writeText(''); } catch (e) {}
  }
  function scheduleClipboardClear(value) {
    clearTimeout(state.copyTimer); state.copyValue = value;
    state.copyTimer = setTimeout(() => { if (state.copyValue === value) { state.copyValue = null; clearClipboardIfMatching(value); } }, 30000);
  }
  function clearVaultUi() {
    $('#item-dialog,#note-dialog,#recovery-key-dialog').prop('open', false);
    $('#item-form,#note-form').each(function(){ this.reset(); });
    $('#content').empty(); $('#generated-value').val(''); $('#recovery-key-value').empty(); state.newKey = null;
    clearTimeout(state.copyTimer); const copied = state.copyValue; state.copyValue = null; clearClipboardIfMatching(copied);
  }
  function lockVault(message) { state.key = null; state.items = []; state.pending = null; clearVaultUi(); $('#unlock-dialog').prop('open', false); if (state.user) loadVault().catch(() => showAuth('login')); if (message) toast(message); }
  $('#lock-button').on('click', () => lockVault('Vault locked.'));
  $('#logout-button').on('click', async () => { try { await api('logout', {}); } finally { state.key = null; state.items = []; state.pending = null; state.user = null; clearVaultUi(); showAuth('login'); } });
  let idleTimer; const resetIdle = () => { clearTimeout(idleTimer); if (state.key) idleTimer = setTimeout(() => lockVault('Vault locked after inactivity.'), 5 * 60 * 1000); };
  ['pointerdown','keydown','touchstart'].forEach((ev) => document.addEventListener(ev, resetIdle, { passive: true }));
  document.addEventListener('visibilitychange', () => { if (document.hidden && state.key) setTimeout(() => { if (document.hidden) lockVault('Vault locked when the page was hidden.'); }, 60000); });

  $('#main-nav').on('click', '.nav-item', function () { state.view = $(this).data('view'); $('.nav-item').removeClass('active'); $(this).addClass('active'); render(); });
  function pageHead(title, subtitle, action) { return `<div class="page-head"><div><h1>${title}</h1><p>${subtitle}</p></div>${action || ''}</div>`; }
  function render() {
    if (!state.key) return;
    const view = state.view;
    const title = ({ vault:'All items',notes:'Secure notes',generator:'Password generator',health:'Password health',recovery:'Recovery assistant',backup:'Backup & restore',activity:'Security activity',profile:'Profile & sessions',admin:'Administration' })[view] || 'All items';
    $('#page-title').text(title);
    const target = $('#content');
    if (view === 'vault') return renderVault('login');
    if (view === 'notes') return renderVault('note');
    if (view === 'generator') return renderGenerator();
    if (view === 'health') return renderHealth();
    if (view === 'recovery') return renderRecovery();
    if (view === 'backup') return renderBackup();
    if (view === 'activity') return renderActivity();
    if (view === 'profile') return renderProfile();
    if (view === 'admin') return renderAdmin();
    target.empty();
  }
  function renderVault(kind) {
    const isNote = kind === 'note', records = state.items.filter((x) => x.data.kind === kind);
    const title = isNote ? 'Secure notes' : 'Your vault';
    const action = `<button class="button primary primary-action" id="add-record">＋ ${isNote ? 'New note' : 'Add login'}</button>`;
    $('#content').html(`${pageHead(title, isNote ? 'Private notes encrypted with your vault key.' : 'Your logins, encrypted before they leave this browser.', action)}
      ${!isNote ? `<div class="stats-row"><div class="stat-card"><div class="stat-top">Saved logins <span class="stat-icon">▤</span></div><div class="stat-value">${records.length}</div><div class="stat-sub">Encrypted vault items</div></div><div class="stat-card"><div class="stat-top">Favorites <span class="stat-icon">☆</span></div><div class="stat-value">${records.filter(x=>x.data.favorite).length}</div><div class="stat-sub">Quick access accounts</div></div><div class="stat-card"><div class="stat-top">Vault status <span class="stat-icon">◇</span></div><div class="stat-value" style="font-size:18px">Protected</div><div class="stat-sub">AES-GCM · client-side</div></div></div>` : ''}
      <div class="section-head"><h3>${isNote ? 'Your notes' : 'Saved accounts'}</h3><span>${records.length} ${isNote ? 'notes' : 'items'}</span></div>
      <div class="search-row"><div class="search"><input id="record-search" placeholder="Search ${isNote?'notes':'vault items'}…" autocomplete="off"></div>${!isNote?'<select class="filter-select" id="category-filter"><option value="">All categories</option><option>Personal</option><option>Work</option><option>Finance</option><option>Shopping</option><option>Social</option><option>Other</option></select>':''}</div>
      <div class="item-list" id="record-list">${records.length ? records.map((x)=>itemMarkup(x,isNote)).join('') : `<div class="empty-state"><div class="empty-mark">${isNote?'▧':'▤'}</div><h3>${isNote?'No secure notes yet':'Your vault is ready'}</h3><p>${isNote?'Keep private information encrypted and close at hand.':'Add your first login. It will be encrypted on this device.'}</p><button class="button secondary" id="empty-add">${isNote?'Create a note':'Add your first login'}</button></div>`}</div>`);
    $('#add-record,#empty-add').on('click', () => openRecordForm(kind));
    $('#record-search,#category-filter').on('input change', applyFilter);
    $('#record-list').on('click','.edit-record',function(){const row=state.items.find(x=>x.id===$(this).closest('[data-id]').data('id')); if(row)openRecordForm(kind,row);});
    $('#record-list').on('click','.delete-record',async function(){const id=$(this).closest('[data-id]').data('id'); if(!confirm('Delete this item from your vault?'))return; try{await api('item-delete',{item_id:id});state.items=state.items.filter(x=>x.id!==id);if(state.pending)state.pending.items=state.pending.items.filter(x=>x.item_id!==id);render();toast('Item deleted.');}catch(x){toast(errText(x));}});
    $('#record-list').on('click','.toggle-favorite',async function(){const row=state.items.find(x=>x.id===$(this).closest('[data-id]').data('id'));if(!row)return;try{row.data.favorite=!row.data.favorite;await saveItem({...row.data,id:row.id});toast(row.data.favorite?'Added to favorites.':'Removed from favorites.');}catch(x){toast(errText(x));}});
    $('#record-list').on('click','.copy-password',async function(){const row=state.items.find(x=>x.id===$(this).closest('[data-id]').data('id'));if(!row)return;try{const password=row.data.password||'';await navigator.clipboard.writeText(password);scheduleClipboardClear(password);toast('Password copied. Clipboard clears in 30 seconds when supported.');}catch(e){toast('Clipboard access is unavailable in this browser.');}});
  }
  function itemMarkup(x,isNote){const d=x.data;return `<article class="item-card" data-id="${esc(x.id)}"><div class="item-icon">${isNote?'▧':esc((d.title||'?').slice(0,1).toUpperCase())}</div><div class="item-main"><b>${esc(d.title)}</b><small>${esc(isNote?(d.body||'').slice(0,75):(d.username||d.url||'Private login'))}</small></div>${!isNote?`<span class="item-category">${esc(d.category||'Other')}</span><button class="icon-button toggle-favorite" title="Favorite">${d.favorite?'★':'☆'}</button><button class="icon-button copy-password" title="Copy password">⧉</button>`:''}<button class="icon-button edit-record" title="Edit">✎</button><button class="icon-button delete-record danger" title="Delete">×</button></article>`;}
  function applyFilter(){const q=($('#record-search').val()||'').toLowerCase(),cat=$('#category-filter').val();$('#record-list .item-card').each(function(){const row=state.items.find(x=>x.id===$(this).data('id'));const d=row?.data||{};$(this).toggle((!q||JSON.stringify(d).toLowerCase().includes(q))&&(!cat||d.category===cat));});}
  function openRecordForm(kind,row){const isNote=kind==='note';if(isNote){const f=$('#note-form')[0];f.reset();f.item_id.value=row?.id||'';f.title.value=row?.data.title||'';f.body.value=row?.data.body||'';$('#note-dialog-title').text(row?'Edit secure note':'New secure note');$('#note-dialog').prop('open',true);}else{const f=$('#item-form')[0];f.reset();f.item_id.value=row?.id||'';f.kind.value='login';for(const k of ['title','category','url','username','password','notes','recovery_url','recovery_email','recovery_phone','recovery_codes'])if(row?.data[k]!=null)f[k].value=row.data[k];$('#dialog-title').text(row?'Edit login':'Add login');$('#item-dialog').prop('open',true);}}
  $('#item-form').on('submit',async function(e){e.preventDefault();const f=this;const data={kind:'login',title:f.title.value.trim(),category:f.category.value,url:f.url.value.trim(),username:f.username.value.trim(),password:f.password.value,notes:f.notes.value.trim(),recovery_url:f.recovery_url.value.trim(),recovery_email:f.recovery_email.value.trim(),recovery_phone:f.recovery_phone.value.trim(),recovery_codes:f.recovery_codes.value.trim(),favorite:state.items.find(x=>x.id===f.item_id.value)?.data.favorite||false,updated:new Date().toISOString()};try{await saveItem({...data,id:f.item_id.value||undefined});$('#item-dialog').prop('open',false);toast('Item saved encrypted.');}catch(x){toast(errText(x));}});
  $('#note-form').on('submit',async function(e){e.preventDefault();const f=this;const data={kind:'note',title:f.title.value.trim(),body:f.body.value,updated:new Date().toISOString()};try{await saveItem({...data,id:f.item_id.value||undefined});$('#note-dialog').prop('open',false);toast('Note saved encrypted.');}catch(x){toast(errText(x));}});
  $('[data-close]').on('click',function(){$(`#${$(this).data('close')}`).prop('open',false);});
  $(document).on('click','.reveal-field',function(){const input=$(this).siblings('input');const show=input.attr('type')==='password';input.attr('type',show?'text':'password');$(this).text(show?'Hide':'Show');});

  function renderGenerator(){ $('#content').html(`${pageHead('Password generator','Create a unique password using your browser’s cryptographic random generator.')}<div class="generator-layout"><section class="panel"><h3>Your new password</h3><p class="muted">Generated locally. It is not sent to the server until you save it.</p><div class="generated-password"><input id="generated-value" readonly><button class="button secondary copy-button" id="generate-copy">Copy</button></div><div class="range-line"><span class="muted" style="margin:0">Length</span><input id="gen-length" type="range" min="8" max="64" value="20"><span class="range-value" id="gen-length-value">20</span></div><div class="check-grid"><label class="check-option"><input type="checkbox" id="gen-upper" checked> Uppercase (A–Z)</label><label class="check-option"><input type="checkbox" id="gen-lower" checked> Lowercase (a–z)</label><label class="check-option"><input type="checkbox" id="gen-number" checked> Numbers (0–9)</label><label class="check-option"><input type="checkbox" id="gen-symbol" checked> Symbols (!@#…)</label></div><div class="modal-actions"><button class="button secondary" id="generate-again">Generate again</button><button class="button primary" id="save-generated">Save to vault</button></div></section><aside class="panel"><h3>Good password habits</h3><p class="muted">Use a different password for every account. A longer password is harder to guess.</p><div class="warning-callout">KeyNest checks strength locally. It does not send passwords to a breach checking service.</div></aside></div>`); const gen=()=>{const sets=[];if($('#gen-upper').prop('checked'))sets.push('ABCDEFGHJKLMNPQRSTUVWXYZ');if($('#gen-lower').prop('checked'))sets.push('abcdefghijkmnopqrstuvwxyz');if($('#gen-number').prop('checked'))sets.push('23456789');if($('#gen-symbol').prop('checked'))sets.push('!@#$%^&*()-_=+[]{}:,.?');if(!sets.length){toast('Choose at least one character set.');return;}const len=+$('#gen-length').val(),all=sets.join(''),out=[];for(const s of sets)out.push(s[randomIndex(s.length)]);while(out.length<len)out.push(all[randomIndex(all.length)]);for(let i=out.length-1;i>0;i--){const j=randomIndex(i+1);[out[i],out[j]]=[out[j],out[i]];}$('#generated-value').val(out.join(''));};const randomIndex=max=>{const limit=Math.floor(0x100000000/max)*max,a=new Uint32Array(1);do{crypto.getRandomValues(a);}while(a[0]>=limit);return a[0]%max;};$('#generate-again,#gen-upper,#gen-lower,#gen-number,#gen-symbol').on('click change',gen);$('#gen-length').on('input',function(){$('#gen-length-value').text(this.value);gen();});$('#generate-copy').on('click',async()=>{try{const password=$('#generated-value').val();await navigator.clipboard.writeText(password);scheduleClipboardClear(password);toast('Copied. Clipboard clears in 30 seconds when supported.');}catch(e){toast('Clipboard access is unavailable.');}});$('#save-generated').on('click',()=>{const p=$('#generated-value').val();state.view='vault';$('.nav-item').removeClass('active').filter('[data-view="vault"]').addClass('active');render();openRecordForm('login');$('#item-form [name=password]').val(p);});gen(); }
  function renderHealth(){const logins=state.items.filter(x=>x.data.kind==='login'),passwords=logins.map(x=>x.data.password||'');const reused=new Set(passwords.filter((p,i)=>passwords.indexOf(p)!==i));const weak=logins.filter(x=>(x.data.password||'').length<12||!/[A-Z]/.test(x.data.password||'')||!/[a-z]/.test(x.data.password||'')||!/[0-9]/.test(x.data.password||''));const old=logins.filter(x=>x.data.updated&&Date.now()-new Date(x.data.updated).getTime()>180*864e5);const score=logins.length?Math.max(0,Math.round(100-(weak.length*18)-(reused.size*20)-(old.length*5))):0;$('#content').html(`${pageHead('Password health','A private check performed only in your unlocked browser.')}<div class="two-col"><section class="panel"><h3>Overall health</h3><p class="muted">Your saved passwords are analyzed locally and never uploaded for this check.</p><div class="health-score"><span class="result-score">${score}</span><span><b style="font-size:12px">out of 100</b><small style="display:block;margin-top:5px">${score>=80?'Looking good':score>=50?'Could be stronger':'Needs attention'}</small></span></div><div class="meter"><span style="width:${score}%"></span></div><div class="health-line"><span>Weak passwords</span><span>${weak.length}</span></div><div class="health-line"><span>Reused passwords</span><span>${reused.size}</span></div><div class="health-line"><span>Not reviewed in 6 months</span><span>${old.length}</span></div></section><aside class="panel"><h3>Recommendations</h3><p class="muted">${logins.length? (weak.length?'Replace short or predictable passwords with generated passwords. ': '')+(reused.size?'Give each account a unique password. ':'')+(old.length?'Review older credentials and update them on the original websites. ':'') : 'Add logins to see local password health recommendations.'}</p><div class="warning-callout">These checks are basic heuristics. KeyNest does not contact breach databases.</div></aside></div>`);}
  function renderRecovery(){const records=state.items.filter(x=>x.data.kind==='login');$('#content').html(`${pageHead('Recovery assistant','Keep recovery instructions and codes encrypted alongside each account.')}<div class="warning-callout" style="margin-bottom:18px">KeyNest can organize recovery details and link to official pages. It cannot recover an external account for you.</div><div class="item-list">${records.length?records.map(x=>`<article class="item-card"><div class="item-icon">⌁</div><div class="item-main"><b>${esc(x.data.title)}</b><small>${esc(x.data.recovery_url||'Add recovery information to this item.')}</small></div>${x.data.recovery_url?`<a class="button secondary" target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(x.data.recovery_url))}">Open recovery page ↗</a>`:''}<button class="icon-button edit-record" data-recovery-id="${esc(x.id)}" title="Edit recovery details">✎</button></article>`).join(''):'<div class="empty-state"><div class="empty-mark">⌁</div><h3>No accounts yet</h3><p>Add a login and include recovery details with it.</p><button class="button secondary" id="recovery-add">Add a login</button></div>'}</div><p class="form-hint">Recovery URLs, contacts, codes, and instructions are encrypted inside each vault item.</p>`);$('#recovery-add').on('click',()=>{$('[data-view="vault"]').trigger('click');setTimeout(()=>$('#add-record').trigger('click'),0);});$('.edit-record[data-recovery-id]').on('click',function(){const x=state.items.find(r=>r.id===$(this).data('recovery-id'));if(x){state.view='vault';$('.nav-item').removeClass('active').filter('[data-view="vault"]').addClass('active');render();openRecordForm('login',x);}});}
  function safeUrl(v){try{const u=new URL(v);return ['https:','http:'].includes(u.protocol)?u.href:'#';}catch(e){return '#';}}
  function renderBackup(){ $('#content').html(`${pageHead('Backup & restore','Export a portable encrypted backup, or restore it on this account.')}<div class="two-col"><section class="panel"><div class="stat-icon">▣</div><h3 style="margin-top:15px">Create encrypted backup</h3><p class="muted">KeyNest encrypts the full backup with your vault key in this browser. Store the downloaded file somewhere private.</p><button class="button primary" id="export-backup">Download encrypted backup</button></section><section class="panel"><div class="stat-icon">↥</div><h3 style="margin-top:15px">Restore a backup</h3><p class="muted">Choose a KeyNest encrypted backup file. Its integrity is checked before items are added.</p><input id="backup-file" type="file" accept="application/json,.keynest" style="font-size:11px"><button class="button secondary" id="import-backup" style="margin-top:14px">Validate and restore</button></section></div><p class="form-hint">Backups contain encrypted vault items and key wrapping metadata. They are tied to this account and vault.</p>`);$('#export-backup').on('click',async()=>{try{const payload={format:'KeyNestEncryptedBackupV1',user_id:state.user.id,vault:state.pending.vault,items:state.pending.items,recovery:state.pending.recovery,created_at:new Date().toISOString()};const encrypted=await C.encrypt(state.key,payload,`keynest-backup:v1:${state.user.id}`);downloadBlob(new Blob([JSON.stringify({format:'KeyNestBackupEnvelopeV1',...encrypted},null,2)],{type:'application/json'}),'keynest-backup.keynest');toast('Encrypted backup downloaded.');}catch(e){toast('Backup could not be created.');}});$('#import-backup').on('click',async()=>{const file=$('#backup-file')[0].files[0];if(!file){toast('Choose a backup file first.');return;}try{const envelope=JSON.parse(await file.text());if(envelope.format!=='KeyNestBackupEnvelopeV1')throw new Error();const b=await C.decrypt(state.key,envelope.ciphertext,envelope.nonce,`keynest-backup:v1:${state.user.id}`);if(b.format!=='KeyNestEncryptedBackupV1'||b.user_id!==state.user.id||b.vault.vault_id!==state.vault.vault_id||!Array.isArray(b.items))throw new Error();if(!confirm(`Restore ${b.items.length} encrypted records? Matching IDs will be replaced.`))return;for(const item of b.items)await api('item-save',{item_id:item.item_id,ciphertext:item.payload_ciphertext,nonce:item.nonce});state.pending.items=(await api('vault')).items;await decryptItems(state.pending.items);render();toast('Backup restored.');}catch(e){toast('This backup is invalid or belongs to a different vault.');}}); }
  async function renderActivity(){ $('#content').html(`${pageHead('Security activity','Review sign-ins and important account events.')}<section class="panel" id="event-list"><p class="muted">Loading events…</p></section>`);try{const r=await api('events');$('#event-list').html(`<h3>Recent events</h3>${r.events.length?r.events.map(e=>`<div class="event-row"><div class="event-symbol">◷</div><div><b>${esc(e.event_type.replaceAll('_',' '))}</b><small>${esc(e.device_summary||'This device')}</small></div><time>${esc(dateText(e.created_at))}</time></div>`).join(''):'<p class="muted">No security events yet.</p>'}`);}catch(x){toast(errText(x));}}
  async function renderProfile(){ $('#content').html(`${pageHead('Profile & sessions','Manage your account profile and active browser sessions.')}<div class="two-col"><section class="panel"><h3>Profile</h3><p class="muted">Account details. These do not affect your vault encryption.</p><form id="profile-form"><label>Full name<input name="full_name" value="${esc(state.user.name)}" minlength="2" maxlength="120" required></label><label>Email address<input value="${esc(state.user.email)}" disabled></label><button class="button primary">Save profile</button></form></section><section class="panel"><h3>Active sessions</h3><p class="muted">Sign out browsers you no longer use.</p><div id="session-list">Loading…</div></section></div>`);$('#profile-form').on('submit',async function(e){e.preventDefault();try{await api('profile',{full_name:this.full_name.value},'POST');state.user.name=this.full_name.value;toast('Profile updated.');}catch(x){toast(errText(x));}});try{const r=await api('sessions');$('#session-list').html(r.sessions.map(s=>`<div class="session-row"><div class="event-symbol">⌘</div><div><b>${esc(s.device_label||'Browser')}${s.current?' · This session':''}</b><small>Last active ${esc(dateText(s.last_active_at))}</small></div>${s.current?'<span class="secure-chip">Current</span>':`<button class="button secondary revoke-session" data-id="${s.session_row_id}">Revoke</button>`}</div>`).join('')||'<p class="muted">No active sessions.</p>');}catch(x){toast(errText(x));}}
  $('#content').on('click','.revoke-session',async function(){try{await api('session-revoke',{session_id:+$(this).data('id')});renderProfile();toast('Session revoked.');}catch(x){toast(errText(x));}});
  async function renderAdmin(){if(state.user.role!=='admin'){state.view='vault';return render();}$('#content').html(`${pageHead('Administration','Account support and operational events. Vault contents are never available here.')}<div class="two-col"><section class="panel"><h3>Registered users</h3><div id="admin-users">Loading…</div></section><section class="panel"><h3>Recent system events</h3><div id="admin-events">Loading…</div></section></div>`);try{const r=await api('admin-users');$('#admin-users').html(r.users.map(u=>`<div class="event-row"><div class="item-main"><b>${esc(u.full_name)}</b><small>${esc(u.email)} · ${esc(u.role)} · ${u.email_verified_at?'verified':'pending'}</small></div><select class="admin-status" data-id="${u.user_id}"><option value="active" ${u.account_status==='active'?'selected':''}>Active</option><option value="suspended" ${u.account_status==='suspended'?'selected':''}>Suspended</option></select></div>`).join('')||'<p class="muted">No users.</p>');const ev=await api('admin-events');$('#admin-events').html(ev.events.map(e=>`<div class="event-row"><div><b>${esc(e.event_type.replaceAll('_',' '))}</b><small>${esc(e.email||'Unknown account')} · ${esc(dateText(e.created_at))}</small></div></div>`).join(''));}catch(x){toast(errText(x));}}
  $('#content').on('change','.admin-status',async function(){try{await api('admin-status',{user_id:+this.dataset.id,status:this.value});toast('Account status updated.');}catch(x){toast(errText(x));}});

  document.querySelectorAll('dialog').forEach((d)=>d.addEventListener('click',(e)=>{if(e.target===d)d.close();}));
  document.querySelector('#recovery-key-dialog').addEventListener('cancel', (e) => e.preventDefault());
  async function init(){try{const csrf=await api('csrf');state.csrf=csrf.csrf;const r=await api('me');state.csrf=r.csrf||state.csrf;if(r.user){await enterApp(r.user);}else showAuth('login');}catch(e){showAuth('login');toast('Connect to the KeyNest PHP server to sign in.');}}
  init();
})(jQuery, window.KeyNestCrypto);

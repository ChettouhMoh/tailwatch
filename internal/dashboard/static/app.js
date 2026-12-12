function cookie(name){const m=document.cookie.match(new RegExp('(^|; )'+name+'=([^;]+)'));return m?decodeURIComponent(m[2]):null}
function csrf(){return cookie('tw_csrf')||''}

async function api(path,opts){
  opts=opts||{};
  opts.headers=Object.assign({'Content-Type':'application/json','X-CSRF-Token':csrf()},opts.headers||{});
  const res=await fetch(path,opts);
  const data=await res.json().catch(()=>({}));
  if(!res.ok){throw new Error(data.error||('HTTP '+res.status))}
  return data;
}

function esc(s){
  return String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function badge(v){
  return '<span class="badge '+esc(v)+'">'+esc(v)+'</span>';
}

function fmt(ts){
  if(!ts)return '—';
  const d=new Date(ts);
  return d.toLocaleString([], {year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});
}

function toast(message,kind){
  const region=document.getElementById('toast_region');
  if(!region)return;
  const item=document.createElement('div');
  item.className='toast toast--'+(kind||'success');
  item.textContent=message;
  region.appendChild(item);
  setTimeout(()=>item.remove(),4200);
}

async function loadEvents(){
  const body=document.getElementById('events_body');
  if(!body)return;
  body.innerHTML='<tr><td colspan="9"><div class="loading-state"><span class="spinner"></span>Loading events…</div></td></tr>';
  try{
    const q=new URLSearchParams();
    ['ssh_server','username','source_ip','classification','severity'].forEach(k=>{
      const el=document.getElementById('f_'+k);
      if(el&&el.value)q.set(k,el.value);
    });
    const data=await api('/api/events?'+q.toString());
    const rows=(data.events||[]).map(e=>
      '<tr data-id="'+esc(e.ID)+'">'+
      '<td class="mono">'+esc(fmt(e.TS))+'</td>'+
      '<td>'+esc(e.Server||'—')+'</td>'+
      '<td>'+esc(e.SSHServer||'—')+'</td>'+
      '<td>'+esc(e.SSHUsername||'—')+'</td>'+
      '<td class="mono">'+esc(e.SourceIP||'—')+'</td>'+
      '<td>'+esc(e.TailscaleLogin||e.PeerLogin||'—')+'</td>'+
      '<td>'+esc(e.DeviceHostname||'—')+'</td>'+
      '<td>'+badge(e.Classification||'UNKNOWN')+'</td>'+
      '<td>'+badge(e.Severity||'NORMAL')+'</td>'+
      '</tr>'
    ).join('');
    body.innerHTML=rows||'<tr><td colspan="9"><div class="loading-state muted">No matching SSH events</div></td></tr>';
  }catch(e){
    body.innerHTML='<tr><td colspan="9"><div class="loading-state bad">'+esc(e.message)+'</div></td></tr>';
  }
}

async function showEvent(id){
  const box=document.getElementById('event_detail');
  if(!box)return;
  box.hidden=false;
  box.innerHTML='<div class="loading-state"><span class="spinner"></span>Loading event…</div>';
  try{
    const e=await api('/api/events/'+encodeURIComponent(id));
    box.innerHTML=
      '<div class="detail-header"><div><p class="eyebrow">Event record</p><h2>'+esc(e.ID)+'</h2></div>'+
      '<button type="button" class="detail-close" aria-label="Close event detail">×</button></div>'+
      '<dl class="detail-grid">'+
      detailRow('Timestamp',fmt(e.TS),true)+
      detailRow('Server',e.Server||'—',true)+
      detailRow('Implementation',e.SSHServer||'—',false)+
      detailRow('Local account',e.SSHUsername||'—',false)+
      detailRow('Auth method',e.AuthMethod||'—',false)+
      detailRow('Source IP',e.SourceIP||'—',true)+
      detailRow('Tailscale identity',e.TailscaleLogin||'—',false)+
      detailRow('Device hostname',e.DeviceHostname||'—',false)+
      detailRow('Device ID',e.DeviceID||'—',true)+
      detailRow('Peer owner',e.PeerLogin||'—',false)+
      detailRow('Classification',badge(e.Classification||'UNKNOWN'),false)+
      detailRow('Severity',badge(e.Severity||'NORMAL'),false)+
      detailRow('Reason',e.Reason||'—',false)+
      '</dl>';
  }catch(e){
    box.innerHTML='<div class="detail-header"><h2>Event unavailable</h2><button type="button" class="detail-close" aria-label="Close event detail">×</button></div><p class="bad">'+esc(e.message)+'</p>';
  }
}

function detailRow(label,value,mono){
  return '<dt>'+esc(label)+'</dt><dd'+(mono?' class="mono"':'')+'>'+value+'</dd>';
}

function closeEvent(){
  const box=document.getElementById('event_detail');
  if(box)box.hidden=true;
}

async function loadOverview(){
  try{
    const h=await api('/api/health');
    const set=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v};
    set('stat_total',h.total_events ?? '0');
    set('stat_pending',h.pending ?? '0');
    set('stat_last',h.last_error?'Delivery error':'Healthy');
    set('stat_last_caption',h.last_error?'A delivery requires attention':'Remote delivery');
    const status=document.getElementById('collector_status');
    if(status){
      if(h.health){
        const selected=h.health.selected_collector;
        const startup=h.health.collector_startup||'unknown';
        const runtime=h.health.collector_runtime_state||'unknown';
        status.textContent=runtime==='running'?'Operational':(runtime==='error'?'Attention':(runtime==='stopped'?'Stopped':startup));
        status.className='status-pill '+(runtime==='running'?'status-pill--success':(runtime==='error'?'status-pill--error':'status-pill--warning'));
        if(!selected&&h.health.mode)status.textContent='Detection only';
      }else{
        status.textContent='No health data';
        status.className='status-pill status-pill--neutral';
      }
    }
    const box=document.getElementById('health_box');
    if(box){
      box.innerHTML=h.health?healthRows(h.health):'<div class="loading-state muted">No collector health stored yet.</div>';
    }
  }catch(e){
    const box=document.getElementById('health_box');
    if(box)box.innerHTML='<div class="loading-state bad">'+esc(e.message)+'</div>';
  }
}

function healthRows(h){
  const state=(ok,label)=>ok?'<span class="ok">'+esc(label||'available')+'</span>':'<span class="bad">'+esc(label||'unavailable')+'</span>';
  let s='<table class="health-table">'+
    healthRow('Journal readable',state(h.journal_readable))+
    healthRow('OpenSSH source',state(h.openssh_source))+
    healthRow('Tailscale installed',state(h.tailscale_installed))+
    healthRow('Tailscale SSH enabled',state(h.tailscale_ssh))+
    healthRow('Audit source',state(h.audit_available));
  s+=healthRow('Selected collector',esc(h.selected_collector||h.tailscale_source||'—'),true);
  s+=healthRow('Startup',esc(h.collector_startup||'unknown'));
  s+=healthRow('Runtime',esc(h.collector_runtime_state||'unknown'));
  if(h.last_collector_error)s+=healthRow('Last collector error',esc(h.last_collector_error));
  s+=healthRow('Mode',esc(h.mode)+' / '+esc(h.tailscale_source||'—'),true);
  if(h.audit_detail)s+=healthRow('Audit detail',esc(h.audit_detail));
  if(h.last_event_at)s+=healthRow('Last event',fmt(h.last_event_at),true);
  (h.notes||[]).forEach(n=>s+=healthRow('Note',esc(n)));
  return s+'</table>';
}

function healthRow(label,value,mono){
  return '<tr><th>'+esc(label)+'</th><td'+(mono?' class="mono"':'')+'>'+value+'</td></tr>';
}

async function loadTrust(){
  try{
    const t=await api('/api/trust');
    renderTrustList('users',t.trusted_users||[]);
    renderTrustList('devices',t.trusted_device_ids||[]);
    const labels=t.trusted_ip_labels||{};
    renderTrustList('ips',(t.trusted_ips||[]).map(ip=>({ip,label:labels[ip]||''})));
  }catch(e){toast(e.message,'error')}
}

function trustList(kind){
  return document.querySelector('[data-trust-list="'+kind+'"]');
}

function renderTrustList(kind,entries){
  const list=trustList(kind);
  if(!list)return;
  list.replaceChildren();
  if(entries.length===0){
    const empty=document.createElement('p');
    empty.className='trust-empty';
    empty.textContent=kind==='ips'?'No trusted IP addresses yet.':(kind==='users'?'No trusted users yet.':'No trusted device IDs yet.');
    list.appendChild(empty);
    return;
  }
  entries.forEach(entry=>addTrustEntry(kind,entry));
}

function addTrustEntry(kind,entry){
  const list=trustList(kind);
  if(!list)return;
  const empty=list.querySelector('.trust-empty');
  if(empty)empty.remove();
  const row=document.createElement('div');
  row.className='trust-entry'+(kind==='ips'?'':' trust-entry--single');
  if(kind==='ips'){
    const label=document.createElement('input');
    label.type='text';
    label.className='trust-entry__label';
    label.setAttribute('aria-label','Friendly name (optional)');
    label.placeholder='Friendly name (optional)';
    label.value=entry.label||'';
    const ip=document.createElement('input');
    ip.type='text';
    ip.className='trust-entry__ip';
    ip.setAttribute('aria-label','IP address');
    ip.placeholder='IPv4 or IPv6 address';
    ip.autocomplete='off';
    ip.spellcheck=false;
    ip.value=entry.ip||'';
    row.append(label,ip);
  }else{
    const input=document.createElement('input');
    input.type='text';
    input.className='trust-entry__value';
    input.setAttribute('aria-label',kind==='users'?'Tailscale user login or email':'Tailscale device ID');
    input.placeholder=kind==='users'?'user@example.com':'Device ID';
    input.value=entry||'';
    row.appendChild(input);
  }
  const remove=document.createElement('button');
  remove.type='button';
  remove.className='trust-remove';
  remove.dataset.trustRemove='';
  remove.setAttribute('aria-label','Remove entry');
  remove.textContent='Remove';
  row.appendChild(remove);
  list.appendChild(row);
}

function normalizeIP(value){
  const input=value.trim().toLowerCase();
  if(!input||input.includes('%'))return null;
  if(!input.includes(':')){
    const parts=input.split('.');
    if(parts.length!==4)return null;
    const numbers=[];
    for(const part of parts){
      if(!/^\d{1,3}$/.test(part))return null;
      const number=Number(part);
      if(number>255)return null;
      numbers.push(String(number));
    }
    return numbers.join('.');
  }
  let address=input;
  const ipv4Match=address.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if(ipv4Match){
    const ipv4=normalizeIP(ipv4Match[1]);
    if(!ipv4)return null;
    const octets=ipv4.split('.').map(Number);
    const replacement=[((octets[0]<<8)|octets[1]).toString(16),((octets[2]<<8)|octets[3]).toString(16)].join(':');
    address=address.slice(0,ipv4Match.index)+replacement;
  }
  if((address.match(/::/g)||[]).length>1)return null;
  const compressed=address.includes('::');
  const sections=address.split('::');
  const left=sections[0]?sections[0].split(':'):[];
  const right=compressed&&sections[1]?sections[1].split(':'):[];
  const groups=[...left,...right];
  if(groups.some(group=>! /^[0-9a-f]{1,4}$/.test(group)))return null;
  if(compressed?groups.length>=8:groups.length!==8)return null;
  const values=compressed?[...left,...Array(8-groups.length).fill('0'),...right]:left;
  let bestStart=-1,bestLength=1;
  for(let i=0;i<8;){
    if(values[i]!=='0'){i++;continue}
    let end=i;
    while(end<8&&values[end]==='0')end++;
    if(end-i>bestLength){bestStart=i;bestLength=end-i}
    i=end;
  }
  if(bestStart<0)return values.join(':');
  const before=values.slice(0,bestStart).join(':');
  const after=values.slice(bestStart+bestLength).join(':');
  return before+'::'+after;
}

function collectTrust(){
  const users=[];
  trustList('users').querySelectorAll('.trust-entry__value').forEach(input=>{
    const value=input.value.trim();
    if(value)users.push(value);
  });
  const devices=[];
  trustList('devices').querySelectorAll('.trust-entry__value').forEach(input=>{
    const value=input.value.trim();
    if(value)devices.push(value);
  });
  const ips=[];
  const labels={};
  const seen=new Set();
  for(const row of trustList('ips').querySelectorAll('.trust-entry')){
    const rawIP=row.querySelector('.trust-entry__ip').value.trim();
    const label=row.querySelector('.trust-entry__label').value.trim();
    if(!rawIP&&!label)continue;
    const ip=normalizeIP(rawIP);
    if(!ip)throw new Error('Enter a valid IPv4 or IPv6 address for each IP entry.');
    if(seen.has(ip))throw new Error('Duplicate trusted IP address: '+ip);
    seen.add(ip);
    if(Array.from(label).length>80)throw new Error('Friendly names must be 80 characters or fewer.');
    ips.push(ip);
    if(label)labels[ip]=label;
  }
  return {trusted_users:users,trusted_device_ids:devices,trusted_ips:ips,trusted_ip_labels:labels};
}

async function saveTrust(){
  try{
    const body=collectTrust();
    await api('/api/trust',{method:'POST',body:JSON.stringify(body)});
    toast('Trust configuration saved','success');
  }catch(e){toast(e.message,'error')}
}

async function loadNotifications(){
  try{
    const n=await api('/api/notifications');
    const status=document.getElementById('notif_status');
    if(status){
      status.textContent=n.configured?('Configured: '+n.config.provider):'Not configured';
      status.className='status-pill '+(n.configured?'status-pill--success':'status-pill--neutral');
    }
  }catch(e){
    const status=document.getElementById('notif_status');
    if(status){status.textContent='Unavailable';status.className='status-pill status-pill--error'}
    toast(e.message,'error');
  }
}

async function saveNotification(){
  const provider=document.getElementById('np_provider').value;
  const body={
    provider,
    webhook_url:document.getElementById('np_webhook').value,
    credential:document.getElementById('np_credential').value,
    telegram:{chat_id:document.getElementById('np_chatid').value},
    whatsapp:{
      phone_number_id:document.getElementById('np_wa_phone').value,
      recipient:document.getElementById('np_wa_to').value,
      template:document.getElementById('np_wa_tpl').value,
      language:document.getElementById('np_wa_lang').value,
      api_version:document.getElementById('np_wa_ver').value
    }
  };
  try{
    await api('/api/notifications',{method:'POST',body:JSON.stringify(body)});
    document.getElementById('np_credential').value='';
    toast('Notification configuration saved','success');
    loadNotifications();
  }catch(e){toast(e.message,'error')}
}

async function testNotification(){
  try{await api('/api/notifications/test',{method:'POST'});toast('Test notification sent','success')}catch(e){toast(e.message,'error')}
}

async function changePassword(){
  const body={
    current:document.getElementById('ac_current').value,
    new:document.getElementById('ac_new').value
  };
  try{
    await api('/api/account/password',{method:'POST',body:JSON.stringify(body)});
    document.getElementById('ac_current').value='';
    document.getElementById('ac_new').value='';
    toast('Password updated','success');
  }catch(e){toast(e.message,'error')}
}

document.addEventListener('DOMContentLoaded',()=>{
  const p=location.pathname;
  if(p==='/overview')loadOverview();
  if(p==='/events')loadEvents();
  if(p==='/trust')loadTrust();
  if(p==='/notifications')loadNotifications();
  if(p==='/monitoring')loadOverview();
  const applyFilters=document.getElementById('apply_event_filters');
  if(applyFilters)applyFilters.addEventListener('click',loadEvents);
  const eventsBody=document.getElementById('events_body');
  if(eventsBody)eventsBody.addEventListener('click',event=>{
    const row=event.target.closest('tr[data-id]');
    if(row)showEvent(row.dataset.id);
  });
  const eventDetail=document.getElementById('event_detail');
  if(eventDetail)eventDetail.addEventListener('click',event=>{
    if(event.target.closest('.detail-close'))closeEvent();
  });
  const trustRoot=document.getElementById('trust_panel_ips');
  if(trustRoot){
    const tabs=Array.from(document.querySelectorAll('[data-trust-tab]'));
    const selectTab=(tab,focus)=>{
      tabs.forEach(item=>{
        const selected=item===tab;
        item.classList.toggle('is-active',selected);
        item.setAttribute('aria-selected',String(selected));
        item.tabIndex=selected?0:-1;
        const panel=document.getElementById(item.getAttribute('aria-controls'));
        if(panel)panel.hidden=!selected;
      });
      if(focus)tab.focus();
    };
    tabs.forEach((tab,index)=>{
      tab.addEventListener('click',()=>selectTab(tab,false));
      tab.addEventListener('keydown',event=>{
        let next=index;
        if(event.key==='ArrowRight')next=(index+1)%tabs.length;
        else if(event.key==='ArrowLeft')next=(index+tabs.length-1)%tabs.length;
        else if(event.key==='Home')next=0;
        else if(event.key==='End')next=tabs.length-1;
        else return;
        event.preventDefault();
        selectTab(tabs[next],true);
      });
    });
    document.getElementById('add_trust_ip').addEventListener('click',()=>addTrustEntry('ips',{}));
    document.getElementById('add_trust_user').addEventListener('click',()=>addTrustEntry('users',''));
    document.getElementById('add_trust_device').addEventListener('click',()=>addTrustEntry('devices',''));
    document.getElementById('save_trust').addEventListener('click',saveTrust);
    document.querySelectorAll('[data-trust-list]').forEach(list=>list.addEventListener('click',event=>{
      const remove=event.target.closest('[data-trust-remove]');
      if(!remove)return;
      remove.closest('.trust-entry').remove();
      const kind=list.dataset.trustList;
      if(!list.querySelector('.trust-entry'))renderTrustList(kind,[]);
    }));
  }
  const saveNotifications=document.getElementById('save_notification');
  if(saveNotifications)saveNotifications.addEventListener('click',saveNotification);
  const testNotifications=document.getElementById('test_notification');
  if(testNotifications)testNotifications.addEventListener('click',testNotification);
  const changePasswordButton=document.getElementById('change_password');
  if(changePasswordButton)changePasswordButton.addEventListener('click',changePassword);
});

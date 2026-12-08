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
    body.querySelectorAll('tr[data-id]').forEach(tr=>tr.onclick=()=>showEvent(tr.dataset.id));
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
      '<button type="button" class="detail-close" aria-label="Close event detail" onclick="closeEvent()">×</button></div>'+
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
    box.innerHTML='<div class="detail-header"><h2>Event unavailable</h2><button type="button" class="detail-close" onclick="closeEvent()">×</button></div><p class="bad">'+esc(e.message)+'</p>';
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
    document.getElementById('trust_users').value=(t.trusted_users||[]).join('\n');
    document.getElementById('trust_devices').value=(t.trusted_device_ids||[]).join('\n');
    document.getElementById('trust_ips').value=(t.trusted_ips||[]).join('\n');
  }catch(e){toast(e.message,'error')}
}

async function saveTrust(){
  const split=v=>v.split('\n').map(s=>s.trim()).filter(Boolean);
  const body={
    trusted_users:split(document.getElementById('trust_users').value),
    trusted_device_ids:split(document.getElementById('trust_devices').value),
    trusted_ips:split(document.getElementById('trust_ips').value)
  };
  try{await api('/api/trust',{method:'POST',body:JSON.stringify(body)});toast('Trust configuration saved','success')}catch(e){toast(e.message,'error')}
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
});

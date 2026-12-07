function cookie(name){const m=document.cookie.match(new RegExp('(^|; )'+name+'=([^;]+)'));return m?m[2]:null}
function csrf(){return cookie('tw_csrf')||''}
async function api(path,opts){
  opts=opts||{};opts.headers=Object.assign({'Content-Type':'application/json','X-CSRF-Token':csrf()},opts.headers||{});
  const res=await fetch(path,opts);
  const data=await res.json().catch(()=>({}));
  if(!res.ok){throw new Error(data.error||('HTTP '+res.status))}
  return data;
}
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function badge(v){return '<span class="badge '+esc(v)+'">'+esc(v)+'</span>'}
function fmt(ts){if(!ts)return '';const d=new Date(ts);return d.toLocaleString()}
async function loadEvents(){
  const q=new URLSearchParams();
  ['ssh_server','username','source_ip','classification','severity'].forEach(k=>{const el=document.getElementById('f_'+k);if(el&&el.value)q.set(k,el.value)});
  const data=await api('/api/events?'+q.toString());
  const rows=data.events.map(e=>'<tr data-id="'+esc(e.ID)+'"><td>'+fmt(e.TS)+'</td><td>'+esc(e.Server)+'</td><td>'+esc(e.SSHServer)+'</td><td>'+esc(e.SSHUsername)+'</td><td>'+esc(e.SourceIP)+'</td><td>'+esc(e.TailscaleLogin||e.PeerLogin)+'</td><td>'+esc(e.DeviceHostname)+'</td><td>'+badge(e.Classification)+'</td><td>'+badge(e.Severity)+'</td></tr>').join('');
  document.getElementById('events_body').innerHTML=rows||'<tr><td colspan="9" class="muted">No events</td></tr>';
  document.querySelectorAll('#events_body tr[data-id]').forEach(tr=>tr.onclick=()=>showEvent(tr.dataset.id));
}
async function showEvent(id){
  const e=await api('/api/events/'+encodeURIComponent(id));
  const box=document.getElementById('event_detail');
  box.style.display='block';
  box.innerHTML='<div class="card"><h1>Event '+esc(e.ID)+'</h1><table>'+
    row('Timestamp',fmt(e.TS))+row('Server',e.Server)+row('SSH implementation',e.SSHServer)+
    row('Local account',e.SSHUsername)+row('Auth method',e.AuthMethod||'—')+
    row('Source IP',e.SourceIP||'—')+row('Tailscale identity',e.TailscaleLogin||'—')+
    row('Device hostname',e.DeviceHostname||'—')+row('Device ID',e.DeviceID||'—')+
    row('Peer owner',e.PeerLogin||'—')+row('Classification',badge(e.Classification))+
    row('Reason',e.Reason)+'</table></div>';
  box.scrollIntoView({behavior:'smooth'});
}
function row(k,v){return '<tr><th style="width:180px">'+esc(k)+'</th><td>'+v+'</td></tr>'}
async function loadOverview(){
  const h=await api('/api/health');
  const set=(id,v)=>{const el=document.getElementById(id);if(el)el.textContent=v};
  set('stat_total',h.total_events);set('stat_pending',h.pending);
  set('stat_last',h.last_error?('Error: '+h.last_error):'OK');
  const box=document.getElementById('health_box');
  if(h.health){box.innerHTML=healthRows(h.health)}else{box.innerHTML='<p class="muted">No collector health stored yet.</p>'}
}
function healthRows(h){
  const r=(k,ok,label)=>'<tr><th>'+esc(label||k)+'</th><td>'+(ok?'<span class="ok">available</span>':'<span class="bad">unavailable</span>')+'</td></tr>';
  let s='<table>'+r('journal',h.journal_readable,'Journal readable')+r('openssh',h.openssh_source,'OpenSSH source')+
    r('tailscale',h.tailscale_installed,'Tailscale installed')+r('ssh',h.tailscale_ssh,'Tailscale SSH enabled')+
    r('audit',h.audit_available,'Audit source');
  s+='<tr><th>Mode</th><td>'+esc(h.mode)+' / '+esc(h.tailscale_source)+'</td></tr>';
  if(h.audit_detail)s+='<tr><th>Audit detail</th><td>'+esc(h.audit_detail)+'</td></tr>';
  if(h.last_event_at)s+='<tr><th>Last event</th><td>'+fmt(h.last_event_at)+'</td></tr>';
  (h.notes||[]).forEach(n=>s+='<tr><th>Note</th><td class="muted">'+esc(n)+'</td></tr>');
  return s+'</table>';
}
async function loadTrust(){
  const t=await api('/api/trust');
  document.getElementById('trust_users').value=(t.trusted_users||[]).join('\n');
  document.getElementById('trust_devices').value=(t.trusted_device_ids||[]).join('\n');
  document.getElementById('trust_ips').value=(t.trusted_ips||[]).join('\n');
}
async function saveTrust(){
  const split=v=>v.split('\n').map(s=>s.trim()).filter(Boolean);
  const body={trusted_users:split(document.getElementById('trust_users').value),trusted_device_ids:split(document.getElementById('trust_devices').value),trusted_ips:split(document.getElementById('trust_ips').value)};
  try{await api('/api/trust',{method:'POST',body:JSON.stringify(body)});alert('Saved')}catch(e){alert('Error: '+e.message)}
}
async function loadNotifications(){
  const n=await api('/api/notifications');
  document.getElementById('notif_status').textContent=n.configured?('Configured: '+n.config.provider):'Not configured';
}
async function saveNotification(){
  const provider=document.getElementById('np_provider').value;
  const body={provider:provider,webhook_url:document.getElementById('np_webhook').value,credential:document.getElementById('np_credential').value,telegram:{chat_id:document.getElementById('np_chatid').value},whatsapp:{phone_number_id:document.getElementById('np_wa_phone').value,recipient:document.getElementById('np_wa_to').value,template:document.getElementById('np_wa_tpl').value,language:document.getElementById('np_wa_lang').value,api_version:document.getElementById('np_wa_ver').value}};
  try{await api('/api/notifications',{method:'POST',body:JSON.stringify(body)});document.getElementById('np_credential').value='';alert('Saved');loadNotifications()}catch(e){alert('Error: '+e.message)}
}
async function testNotification(){
  try{await api('/api/notifications/test',{method:'POST'});alert('Test sent')}catch(e){alert('Error: '+e.message)}
}
async function changePassword(){
  const body={current:document.getElementById('ac_current').value,new:document.getElementById('ac_new').value};
  try{await api('/api/account/password',{method:'POST',body:JSON.stringify(body)});document.getElementById('ac_current').value='';document.getElementById('ac_new').value='';alert('Password updated')}catch(e){alert('Error: '+e.message)}
}
document.addEventListener('DOMContentLoaded',()=>{
  const p=location.pathname;
  if(p==='/overview')loadOverview();
  if(p==='/events')loadEvents();
  if(p==='/trust')loadTrust();
  if(p==='/notifications')loadNotifications();
});
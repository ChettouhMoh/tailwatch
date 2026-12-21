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
  const raw=String(v||'UNKNOWN');
  const normalized=raw==='UNRECOGNIZED_TAILNET'?'UNTRUSTED_TAILNET':raw;
  const labels={
    TRUSTED:'Trusted',
    UNTRUSTED_TAILNET:'Recognized · Not trusted',
    EXTERNAL:'External',
    UNKNOWN:'Unknown'
  };
  return '<span class="badge '+esc(normalized)+'">'+esc(labels[normalized]||esc(normalized))+'</span>';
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
    const classification=e.Classification==='UNRECOGNIZED_TAILNET'?'UNTRUSTED_TAILNET':(e.Classification||'UNKNOWN');
    const accessMethod=e.SSHServer==='openssh'
      ?(e.DeviceID?'OpenSSH over Tailscale':'OpenSSH')
      :(e.SSHServer==='tailscale'?'Tailscale SSH':'—');
    const deviceID=e.DeviceID||'';
    const deviceIDValue=deviceID
      ?'<span class="mono">'+esc(deviceID)+'</span> <button type="button" class="button button--secondary copy-device-id" data-device-id="'+esc(deviceID)+'">Copy</button>'
      :'—';
    box.innerHTML=
      '<div class="detail-header"><div><p class="eyebrow">Event record</p><h2>'+esc(e.ID)+'</h2></div>'+
      '<button type="button" class="detail-close" aria-label="Close event detail">×</button></div>'+
      '<dl class="detail-grid">'+
      detailRow('Timestamp',fmt(e.TS),true)+
      detailRow('Server',e.Server||'—',true)+
      detailRow('Access method',accessMethod,false)+
      detailRow('Local account',e.SSHUsername||'—',false)+
      detailRow('Auth method',e.AuthMethod||'—',false)+
      detailRow('Source IP',e.SourceIP||'—',true)+
      (classification==='UNTRUSTED_TAILNET'?detailRow('Recognition status','Recognized by Tailscale',false)+
        detailRow('Trust status','Not trusted by Tailwatch',false):'')+
      detailRow('Tailscale identity',e.TailscaleLogin||'—',false)+
      detailRow('Device hostname',e.DeviceHostname||'—',false)+
      detailRow('Tailscale Device ID',deviceIDValue,true)+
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

let monitoringHasData=false;
let authAnalyticsRequest=0;
let authAttemptsRequest=0;
let authAttemptsState=null;
let authAttemptsLoadingOlder=false;

async function loadAuthAttempts(button){
  if(!button)return;
  const request=++authAttemptsRequest;
  const selection={
    from:button.dataset.from,
    to:button.dataset.to,
    category:button.dataset.category||'',
    outcome:button.dataset.outcome||''
  };
  authAttemptsState={selection,cursor:'',records:[],ids:new Set(),nextCursor:''};
  authAttemptsLoadingOlder=false;
  const root=document.getElementById('auth_attempt_results');
  const context=document.getElementById('auth_attempt_context');
  const params=new URLSearchParams({from:button.dataset.from,to:button.dataset.to,limit:'50'});
  if(button.dataset.category)params.set('category',button.dataset.category);
  if(button.dataset.outcome)params.set('outcome',button.dataset.outcome);
  if(context){
    context.hidden=false;
    context.innerHTML='<strong>Selected attempts</strong> <button type="button" id="clear_auth_attempts" class="button button--secondary">Clear</button>';
  }
  if(root)root.innerHTML='<div class="loading-state"><span class="spinner"></span>Loading authentication attempts…</div>';
  try{
    const data=await api('/api/monitoring/attempts?'+params.toString());
    if(request!==authAttemptsRequest)return;
    if(!root)return;
    if(!data.attempts||data.attempts.length===0){
      root.innerHTML='<p class="monitoring-empty muted">No authentication attempts match this selection.</p>';
      return;
    }
    authAttemptsState.records=data.attempts;
    data.attempts.forEach(a=>authAttemptsState.ids.add(a.id));
    authAttemptsState.nextCursor=data.next_cursor||'';
    renderAuthAttempts(root);
  }catch(e){
    if(request===authAttemptsRequest&&root)root.innerHTML='<p class="monitoring-empty bad">'+esc(e.message)+'</p>';
  }
}

function renderAuthAttempts(root){
  if(!authAttemptsState)return;
  const records=authAttemptsState.records;
  root.innerHTML='<p class="auth-attempt-count">'+records.length+' record'+(records.length===1?'':'s')+' displayed</p>'+
    '<div class="auth-attempt-list">'+records.map(a=>{
      const fields=[
        ['Time',fmt(a.ts)],['Outcome',a.outcome],['Username',a.username||'Unknown'],
        ['Source IP',a.source_ip||'Unknown'],['Implementation',a.ssh_server||'Unknown'],
        ['Transport',a.transport||'unknown'],['Method',a.auth_method||'Unavailable'],
        ['Collector',a.collector||'Unknown'],['Reason',a.reason||'No reason supplied']
      ];
      return '<article class="auth-attempt-row">'+fields.map(f=>'<div><span>'+esc(f[0])+'</span><strong>'+esc(f[1])+'</strong></div>').join('')+'</article>';
    }).join('')+'</div>'+
    (authAttemptsState.nextCursor?'<button type="button" class="button button--secondary" id="auth_load_older">Load older</button>':
      '<p class="auth-attempt-end muted">End of results</p>');
}

async function loadOlderAuthAttempts(){
  if(!authAttemptsState||authAttemptsLoadingOlder||!authAttemptsState.nextCursor)return;
  authAttemptsLoadingOlder=true;
  const request=authAttemptsRequest;
  const button=document.getElementById('auth_load_older');
  if(button){button.disabled=true;button.textContent='Loading…'}
  const s=authAttemptsState.selection;
  const params=new URLSearchParams({from:s.from,to:s.to,limit:'50',cursor:authAttemptsState.nextCursor});
  if(s.category)params.set('category',s.category);
  if(s.outcome)params.set('outcome',s.outcome);
  try{
    const data=await api('/api/monitoring/attempts?'+params.toString());
    if(request!==authAttemptsRequest||!authAttemptsState)return;
    (data.attempts||[]).forEach(a=>{
      if(!authAttemptsState.ids.has(a.id)){authAttemptsState.ids.add(a.id);authAttemptsState.records.push(a)}
    });
    authAttemptsState.nextCursor=data.next_cursor||'';
    const root=document.getElementById('auth_attempt_results');
    if(root)renderAuthAttempts(root);
  }catch(e){
    if(request===authAttemptsRequest){toast(e.message,'error')}
  }finally{
    authAttemptsLoadingOlder=false;
  }
}

async function loadAuthAnalytics(){
  const request=++authAnalyticsRequest;
  const range=document.getElementById('auth_analytics_range');
  const value=range?range.value:'24h';
  const error=document.getElementById('auth_analytics_error');
  try{
    const data=await api('/api/monitoring/analytics?range='+encodeURIComponent(value));
    if(request!==authAnalyticsRequest)return;
    setMonitoringText('auth_total',String(data.total_attempts||0));
    setMonitoringText('auth_success',String(data.successful_attempts||0));
    setMonitoringText('auth_unsuccessful',String((data.failed_attempts||0)+(data.denied_attempts||0)));
    setMonitoringText('auth_success_pct',(data.success_percentage||0).toFixed(1)+'%');
    renderAuthAnalyticsChart(data.time_series||[]);
    if(error){error.hidden=true;error.textContent=''}
  }catch(e){
    if(error){error.textContent='Authentication analytics unavailable: '+e.message;error.hidden=false}
  }
}

function renderAuthAnalyticsChart(buckets){
  const chart=document.getElementById('auth_analytics_chart');
  if(!chart)return;
  if(!buckets.length){
    chart.innerHTML='<p class="monitoring-empty muted">No authentication attempts have been collected for this range.</p>';
    return;
  }
  let max=1;
  buckets.forEach(b=>{
    const total=(b.successful||0)+(b.failed||0)+(b.denied||0);
    if(total>max)max=total;
  });
  chart.innerHTML='<div class="auth-chart-bars">'+buckets.map(b=>{
    const success=b.successful||0, failed=b.failed||0, denied=b.denied||0;
    const total=success+failed+denied;
    const categories=b.success_categories||{};
    const direct=Math.max(0,Number(categories.OPENSSH_DIRECT||0));
    const tailscaleOpen=Math.max(0,Number(categories.OPENSSH_TAILSCALE||0));
    const tailscale=Math.max(0,Number(categories.TAILSCALE_SSH||0));
    const unknown=Math.max(0,Number(categories.UNKNOWN||0));
    const unsuccessful=Math.max(0,(failed||0)+(denied||0));
    const height=Math.min(100,Math.round((total/max)*100));
    const segment=(count)=>total?Math.round((count/total)*height):0;
    const label=fmt(b.start);
    const tooltip=label+': '+direct+' direct OpenSSH, '+tailscaleOpen+' OpenSSH over Tailscale, '+tailscale+' Tailscale SSH, '+unknown+' unknown transport, '+unsuccessful+' failed or denied';
    const start=new Date(b.from||b.start);
    const end=new Date(b.to||b.from||b.start);
    const segmentButton=(count,cls,category,outcome)=>count?'<button type="button" class="auth-chart-segment '+cls+'" style="height:'+segment(count)+'px" data-from="'+esc(start.toISOString())+'" data-to="'+esc(end.toISOString())+'" data-category="'+esc(category||'')+'" data-outcome="'+esc(outcome||'')+'" aria-label="'+esc(label+': '+count+' '+(category||outcome||'authentication attempts'))+'"></button>':'';
    return '<div class="auth-chart-column" aria-label="'+esc(tooltip)+'" title="'+esc(tooltip)+'">'+
      '<div class="auth-chart-stack" style="height:'+height+'px">'+
      segmentButton(direct,'auth-chart-direct','OPENSSH_DIRECT','')+
      segmentButton(tailscaleOpen,'auth-chart-open-tailscale','OPENSSH_TAILSCALE','')+
      segmentButton(tailscale,'auth-chart-tailscale','TAILSCALE_SSH','')+
      segmentButton(unknown,'auth-chart-unknown','UNKNOWN','')+
      (denied?segmentButton(denied,'auth-chart-unsuccessful','','DENIED'):'')+
      (failed?segmentButton(failed,'auth-chart-unsuccessful','','FAILED'):'')+
      '</div><span class="auth-chart-label">'+esc(label.split(',')[0])+'</span></div>';
  }).join('')+'</div>';
}

async function loadMonitoring(){
  const button=document.getElementById('monitoring_refresh');
  const error=document.getElementById('monitoring_refresh_error');
  if(button)button.disabled=true;
  if(button)button.textContent='Refreshing…';
  try{
    const data=await api('/api/health');
    renderMonitoring(data);
    loadAuthAnalytics();
    monitoringHasData=true;
    if(error){error.hidden=true;error.textContent=''}
    const refreshed=document.getElementById('monitoring_refreshed');
    if(refreshed)refreshed.textContent='Dashboard refreshed '+fmt(new Date().toISOString());
  }catch(e){
    if(monitoringHasData){
      if(error){
        error.textContent='Refresh failed; showing the last successfully loaded data. '+e.message;
        error.hidden=false;
      }
    }else{
      setMonitoringStatus('Unavailable','status-pill--error');
      setMonitoringText('monitoring_selected_collector','Health data could not be loaded.');
      setMonitoringText('monitoring_mode','—');
      setMonitoringText('monitoring_sources','');
      setMonitoringText('monitoring_diagnostics','Health API unavailable: '+e.message);
      setMonitoringText('monitoring_delivery','Delivery status unavailable.');
      const sourceBox=document.getElementById('monitoring_sources');
      if(sourceBox)sourceBox.innerHTML='<div class="monitoring-empty bad">Health information is unavailable. Try refreshing.</div>';
      const diagnostics=document.getElementById('monitoring_diagnostics');
      if(diagnostics)diagnostics.innerHTML=monitoringNotice('error','Health API unavailable',e.message);
      const delivery=document.getElementById('monitoring_delivery');
      if(delivery)delivery.innerHTML='<p class="monitoring-empty muted">Delivery status is unavailable until the health API responds.</p>';
      if(error){error.hidden=true;error.textContent=''}
    }
  }finally{
    if(button){button.disabled=false;button.textContent='Refresh'}
  }
}

function renderMonitoring(data){
  const health=data&&data.health&&typeof data.health==='object'?data.health:null;
  const total=data&&data.total_events;
  const pending=data&&data.pending;
  setMonitoringText('monitoring_total',total==null?'—':String(total));
  setMonitoringText('monitoring_total_caption',Number(total)===0?'No recorded logins':'Recorded successful logins');
  setMonitoringText('monitoring_pending',pending==null?'—':String(pending));
  setMonitoringText('monitoring_pending_caption',Number(pending)===0?'No pending deliveries':'Awaiting notification delivery');
  setMonitoringText('monitoring_24h',health&&health.events_24h!=null?String(health.events_24h):'—');
  setMonitoringText('monitoring_last_event',health&&health.last_event_at?fmt(health.last_event_at):'—');
  setMonitoringText('monitoring_health_updated',health&&health.updated_at?fmt(health.updated_at):'—');
  renderMonitoringDelivery(data);
  if(!health){
    setMonitoringStatus('Unknown','status-pill--neutral');
    setMonitoringText('monitoring_selected_collector','No collector health record stored yet.');
    setMonitoringText('monitoring_mode','—');
    const sources=document.getElementById('monitoring_sources');
    if(sources)sources.innerHTML='<p class="monitoring-empty muted">No source information has been stored yet.</p>';
    const diagnostics=document.getElementById('monitoring_diagnostics');
    if(diagnostics)diagnostics.innerHTML=monitoringNotice('info','No health record','Collector health will appear after the service records its first status update.');
    return;
  }
  const status=monitoringCollectorStatus(health);
  setMonitoringStatus(status.label,status.className);
  setMonitoringText('monitoring_selected_collector',health.selected_collector||'Not reported');
  setMonitoringText('monitoring_mode',health.mode||'Not reported');
  const sources=document.getElementById('monitoring_sources');
  if(sources)sources.innerHTML=monitoringSourceRows(health);
  const diagnostics=document.getElementById('monitoring_diagnostics');
  if(diagnostics)diagnostics.innerHTML=monitoringDiagnostics(health);
  if(diagnostics&&health.collectors){
    const coverage=Object.keys(health.collectors).map(id=>{
      const c=health.collectors[id];
      return monitoringNotice(c.runtime==='running'?'info':(c.runtime==='error'||c.startup==='failed'?'error':'warning'),
        'Collector '+esc(id), 'Source: '+esc(c.source||'unknown')+' · Startup: '+esc(c.startup||'unknown')+' · Runtime: '+esc(c.runtime||'unknown')+(c.last_error?' · Error: '+esc(c.last_error):''));
    }).join('');
    diagnostics.innerHTML=coverage+diagnostics.innerHTML;
  }
}

function monitoringCollectorStatus(health){
  const startup=health.collector_startup;
  const runtime=health.collector_runtime_state;
  if(runtime==='error'||startup==='failed'||health.last_collector_error||health.format_drift){
    return {label:'Attention required',className:'status-pill--error'};
  }
  if(runtime==='stopped')return {label:'Stopped',className:'status-pill--warning'};
  if(runtime==='starting'||startup==='starting')return {label:'Starting',className:'status-pill--warning'};
  if(runtime==='running'&&startup==='success'&&health.selected_collector){
    return {label:'Operational',className:'status-pill--success'};
  }
  return {label:'Unknown',className:'status-pill--neutral'};
}

function monitoringSourceRows(h){
  const tailscaleMode=h.mode==='tailscale';
  const auditSource=h.audit_source||'';
  const journalNeeded=!tailscaleMode||auditSource==='journal'||auditSource==='legacy';
  const opensshNeeded=!tailscaleMode;
  const tailscaleNeeded=tailscaleMode;
  const auditLabel={journal:'Journald audit',file:'Audit file',legacy:'Legacy diagnostics'}[auditSource]||'Not reported';
  const subSource={audit:'Audit records',legacy:'Legacy diagnostics'}[h.tailscale_source]||h.tailscale_source||'Not reported';
  return [
    monitoringBooleanSource('System journal',h.journal_readable,journalNeeded,
      h.journal_error||(!journalNeeded?'Not required by the selected collector.':''),!journalNeeded),
    monitoringBooleanSource('OpenSSH source',h.openssh_source,opensshNeeded,
      opensshNeeded?'Required for OpenSSH monitoring.':'Not required in Tailscale SSH mode.',!opensshNeeded),
    monitoringBooleanSource('Tailscale installed',h.tailscale_installed,tailscaleNeeded,
      tailscaleNeeded?'Required for Tailscale SSH monitoring.':'Optional for OpenSSH monitoring.',!tailscaleNeeded),
    monitoringBooleanSource('Tailscale SSH enabled',h.tailscale_ssh,tailscaleNeeded,
      tailscaleNeeded?(h.tailscale_ssh_detail||'Tailscale SSH enabled state is determined from the local RunSSH preference, not capability advertisement.'):'Not required in OpenSSH mode.',!tailscaleNeeded),
    monitoringBooleanSource('Audit source available',h.audit_available,tailscaleNeeded,
      h.audit_detail||(!tailscaleNeeded?'Only used for Tailscale SSH monitoring.':''),!tailscaleNeeded),
    monitoringSourceCard('Selected audit source',tailscaleNeeded?auditLabel:'Not required',
      tailscaleNeeded?'Tailscale SSH audit collection source.':'The selected mode does not use a Tailscale audit source.',
      tailscaleNeeded&&auditSource==='legacy'?'status-pill--warning':'status-pill--neutral'),
    monitoringSourceCard('Tailscale sub-source',tailscaleNeeded?subSource:'Not required',
      tailscaleNeeded?'Audit records are preferred; legacy diagnostics are a fallback.':'Not used by the selected mode.',
      tailscaleNeeded&&h.tailscale_source==='legacy'?'status-pill--warning':'status-pill--neutral'),
    monitoringBooleanSource('Identity resolver',h.identity_resolver,false,
      'Optional for peer enrichment.',true)
  ].join('');
}

function monitoringBooleanSource(label,value,required,detail,optional){
  if(!required&&!optional)return monitoringSourceCard(label,'Not required',detail||'Not needed by the selected monitoring mode.','status-pill--neutral');
  if(typeof value!=='boolean')return monitoringSourceCard(label,'Not reported',detail||'This field is absent from the stored health record.','status-pill--neutral');
  const available=value;
  const className=available?'status-pill--success':(required?(label==='Tailscale installed'?'status-pill--error':'status-pill--warning'):'status-pill--neutral');
  return monitoringSourceCard(label,available?'Available':'Unavailable',detail||'',className);
}

function monitoringSourceCard(label,status,detail,className){
  return '<article class="monitoring-source">'+
    '<div class="monitoring-source__header"><h3>'+esc(label)+'</h3><span class="status-pill '+className+'">'+esc(status)+'</span></div>'+
    (detail?'<p>'+esc(detail)+'</p>':'')+
    '</article>';
}

function monitoringDiagnostics(h){
  const rows=[];
  if(h.collector_startup)rows.push(monitoringNotice('info','Startup state',h.collector_startup));
  if(h.collector_runtime_state)rows.push(monitoringNotice('info','Runtime state',h.collector_runtime_state));
  if(h.last_collector_error)rows.push(monitoringNotice('error','Last collector error',h.last_collector_error));
  if(h.journal_error)rows.push(monitoringNotice('warning','Journal access',h.journal_error));
  if(h.audit_detail)rows.push(monitoringNotice(h.audit_available?'info':'warning','Audit detail',h.audit_detail));
  if(h.format_drift)rows.push(monitoringNotice('warning','Possible format drift','The collector detected log-format changes that may affect event parsing.'));
  (Array.isArray(h.notes)?h.notes:[]).forEach(note=>rows.push(monitoringNotice('warning','Collector note',note)));
  return rows.length?rows.join(''):'<p class="monitoring-empty muted">No collector diagnostics are currently reported.</p>';
}

function renderMonitoringDelivery(data){
  const root=document.getElementById('monitoring_delivery');
  if(!root)return;
  const pending=data&&data.pending;
  const lastError=data&&data.last_error;
  const pendingCount=Number(pending);
  const deliveryText=pending==null?'Pending delivery count not reported.':
    (pendingCount===0?'No notification deliveries are pending.':
      String(pending)+' notification deliver'+(pendingCount===1?'y is':'ies are')+' pending.');
  let html='<p class="monitoring-empty">'+
    esc(deliveryText)+
    '</p>';
  if(lastError)html+=monitoringNotice('error','Last delivery error',lastError);
  root.innerHTML=html;
}

function monitoringNotice(kind,title,message){
  return '<article class="monitoring-notice monitoring-notice--'+esc(kind)+'">'+
    '<strong>'+esc(title)+'</strong><p>'+esc(message)+'</p></article>';
}

function setMonitoringStatus(label,className){
  const status=document.getElementById('monitoring_collector_status');
  if(status){status.textContent=label;status.className='status-pill '+className}
}

function setMonitoringText(id,value){
  const element=document.getElementById(id);
  if(element)element.textContent=value;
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

const notificationProviders={
  webhook:{name:'Webhook',icon:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.1 0l3-3A5 5 0 0 0 13 2.9l-1.7 1.7 1.4 1.4 1.7-1.7a3 3 0 0 1 4.3 4.3l-3 3a3 3 0 0 1-4.3 0L10 13Zm4-2a5 5 0 0 0-7.1 0l-3 3A5 5 0 0 0 11 21.1l1.7-1.7-1.4-1.4-1.7 1.7a3 3 0 0 1-4.3-4.3l3-3a3 3 0 0 1 4.3 0L14 11Z"/></svg>'},
  telegram:{name:'Telegram',icon:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m21.8 4.2-3.3 15.5c-.2 1.1-.9 1.4-1.8.9l-5-3.7-2.4 2.3c-.3.3-.5.5-1 .5l.4-5.1 9.3-8.4c.4-.4-.1-.6-.6-.3L6 13.2l-5-1.6c-1.1-.3-1.1-1.1.2-1.6L20.7 2.8c.9-.3 1.6.2 1.1 1.4Z"/></svg>'},
  whatsapp:{name:'WhatsApp',icon:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.5 3.5A11.8 11.8 0 0 0 2 17.7L.5 23.5l6-1.6A11.8 11.8 0 0 0 20.5 3.5ZM12 21a9.7 9.7 0 0 1-4.9-1.3l-.4-.2-3.6.9 1-3.5-.3-.5A9.8 9.8 0 1 1 12 21Zm5.4-7.3c-.3-.2-1.7-.8-2-.9-.3-.1-.5-.2-.7.2-.2.3-.7.9-.9 1.1-.2.2-.3.2-.6.1-.3-.2-1.2-.4-2.3-1.4-.9-.8-1.4-1.7-1.6-2-.2-.3 0-.4.1-.6l.5-.5c.2-.2.2-.3.3-.5.1-.2 0-.4 0-.5 0-.2-.7-1.6-.9-2.1-.2-.5-.5-.4-.7-.4H8c-.2 0-.5.1-.8.4-.3.3-1 1-1 2.4s1 2.8 1.2 3c.1.2 2 3.1 4.8 4.3.7.3 1.2.5 1.6.6.7.2 1.3.2 1.8.1.6-.1 1.7-.7 1.9-1.4.2-.7.2-1.3.1-1.4-.1-.1-.3-.2-.6-.4Z"/></svg>'}
};
let notificationDestinations=[];
let notificationBusy=false;
let editingNotificationProvider='';
let editingNotificationConfigured=false;

function notificationMetadata(destination){
  const metadata=destination.metadata||{};
  const fields={
    webhook:[['Host',metadata.host]],
    telegram:[['Chat ID',metadata.chat_id],['Topic ID',metadata.message_thread_id]],
    whatsapp:[['Phone number ID',metadata.phone_number_id],['Recipient',metadata.recipient],['Template',metadata.template],['Language',metadata.language],['Graph API',metadata.api_version],['Message format',metadata.message_format]]
  }[destination.provider]||[];
  return fields.filter(field=>field[1]).map(field=>
    '<div class="notification-meta__item"><dt>'+esc(field[0])+'</dt><dd>'+esc(field[1])+'</dd></div>'
  ).join('');
}

function renderNotificationCards(){
  const root=document.getElementById('notification_cards');
  if(!root)return;
  root.innerHTML=notificationDestinations.map(destination=>{
    const provider=notificationProviders[destination.provider];
    if(!provider)return '';
    const configured=destination.configured===true;
    const enabled=destination.enabled===true;
    const statusClass=destination.status==='Delivery error'?'status-pill--error':(enabled?'status-pill--success':'status-pill--neutral');
    const configuredPill='<span class="status-pill '+(configured?'status-pill--info':'status-pill--neutral')+'">'+(configured?'Configured':'Not configured')+'</span>';
    const error=destination.last_error?'<p class="notification-card__error">'+esc(destination.last_error)+'</p>':'';
    const metadata=notificationMetadata(destination);
    const actions=configured?
      '<label class="notification-switch"><input type="checkbox" role="switch" data-notification-toggle="'+esc(destination.id)+'" aria-label="Enable '+esc(provider.name)+'" '+(enabled?'checked':'')+' '+(notificationBusy?'disabled':'')+'><span>'+(enabled?'Enabled':'Disabled')+'</span></label>'+
      '<button type="button" class="button button--secondary" data-notification-action="edit" data-id="'+esc(destination.id)+'" '+(notificationBusy?'disabled':'')+'>Edit</button>'+
      '<button type="button" class="button button--secondary" data-notification-action="test" data-id="'+esc(destination.id)+'" '+(!enabled||notificationBusy?'disabled':'')+'>Test</button>'+
      '<button type="button" class="button button--danger" data-notification-action="remove" data-id="'+esc(destination.id)+'" '+(notificationBusy?'disabled':'')+'>Remove</button>':
      '<button type="button" class="button button--primary" data-notification-action="add" data-id="'+esc(destination.id)+'" '+(notificationBusy?'disabled':'')+'>Add destination</button>';
    return '<article class="notification-card">'+
      '<div class="notification-card__header"><span class="notification-card__icon">'+provider.icon+'</span><div><h3>'+esc(provider.name)+'</h3><p>'+esc(destination.name||provider.name)+'</p></div><div class="notification-card__statuses">'+configuredPill+'<span class="status-pill '+statusClass+'">'+esc(destination.status||'Not configured')+'</span></div></div>'+
      (configured?'<dl class="notification-meta">'+metadata+'</dl>':'<p class="notification-card__empty">Not configured. Add a destination to start sending alerts.</p>')+
      '<div class="notification-card__counts"><span>'+esc(destination.pending||0)+' pending</span><span>'+esc(destination.delivered||0)+' delivered</span></div>'+
      error+
      '<div class="notification-card__actions">'+actions+'</div>'+
      '</article>';
  }).join('');
  if(!notificationDestinations.length){
    root.innerHTML='<div class="loading-state muted">No notification providers are available.</div>';
  }
}

function setNotificationBusy(busy){
  notificationBusy=busy;
  renderNotificationCards();
  document.querySelectorAll('#notification_editor input, #notification_editor select').forEach(control=>{
    control.disabled=busy;
  });
  const save=document.getElementById('notification_editor_save');
  if(save)save.disabled=busy;
  const cancel=document.getElementById('notification_editor_cancel');
  if(cancel)cancel.disabled=busy;
  const close=document.getElementById('notification_editor_close');
  if(close)close.disabled=busy;
}

async function loadNotifications(silent){
  const status=document.getElementById('notif_status');
  const root=document.getElementById('notification_cards');
  try{
    const response=await api('/api/notifications');
    notificationDestinations=response.destinations||[];
    renderNotificationCards();
    if(status){
      const count=notificationDestinations.filter(destination=>destination.configured).length;
      status.textContent=count?count+' destination'+(count===1?'':'s')+' configured':'No destinations configured';
      status.className='status-pill '+(count?'status-pill--success':'status-pill--neutral');
    }
  }catch(error){
    if(status){status.textContent='Unavailable';status.className='status-pill status-pill--error'}
    if(root)root.innerHTML='<div class="loading-state bad">'+esc(error.message)+'</div>';
    if(!silent)toast(error.message,'error');
  }
}

function openNotificationEditor(providerID){
  const destination=notificationDestinations.find(item=>item.id===providerID);
  editingNotificationProvider=providerID;
  editingNotificationConfigured=Boolean(destination&&destination.configured);
  const provider=notificationProviders[providerID];
  if(!provider)return;
  document.getElementById('notification_editor_title').textContent=(editingNotificationConfigured?'Edit ':'Add ')+provider.name+' destination';
  document.getElementById('notif_name').value=editingNotificationConfigured?(destination.name||provider.name):provider.name;
  document.querySelectorAll('[data-provider-fields]').forEach(section=>{
    section.hidden=section.dataset.providerFields!==providerID;
  });
  document.getElementById('notif_webhook_url').value='';
  document.getElementById('notif_webhook_hint').textContent=editingNotificationConfigured&&destination.metadata&&destination.metadata.host?
    'Saved URL host: '+destination.metadata.host+'. Leave blank to keep the saved URL.':
    'The saved URL is never displayed. Enter an HTTPS URL.';
  document.getElementById('notif_telegram_chat_id').value=editingNotificationConfigured?(destination.metadata.chat_id||''):'';
  document.getElementById('notif_telegram_topic_id').value=editingNotificationConfigured?(destination.metadata.message_thread_id||''):'';
  document.getElementById('notif_telegram_credential').value='';
  document.getElementById('notif_telegram_credential_hint').textContent=editingNotificationConfigured&&destination.credential_set?
    'Credential saved. Leave blank to keep it.':'Enter the Telegram bot token.';
  document.getElementById('notif_whatsapp_phone').value=editingNotificationConfigured?(destination.metadata.phone_number_id||''):'';
  document.getElementById('notif_whatsapp_recipient').value=editingNotificationConfigured?(destination.metadata.recipient||''):'';
  document.getElementById('notif_whatsapp_template').value=editingNotificationConfigured?(destination.metadata.template||''):'';
  document.getElementById('notif_whatsapp_language').value=editingNotificationConfigured?(destination.metadata.language||'en_US'):'en_US';
  document.getElementById('notif_whatsapp_version').value=editingNotificationConfigured?(destination.metadata.api_version||'v27.0'):'v27.0';
  document.getElementById('notif_whatsapp_format').value=editingNotificationConfigured?(destination.metadata.message_format||'single_message'):'single_message';
  document.getElementById('notif_whatsapp_credential').value='';
  document.getElementById('notif_whatsapp_credential_hint').textContent=editingNotificationConfigured&&destination.credential_set?
    'Credential saved. Leave blank to keep it.':'Enter the WhatsApp access token.';
  document.getElementById('notification_editor').showModal();
}

async function saveNotification(){
  const provider=editingNotificationProvider;
  if(!provider)return;
  const body={provider,name:document.getElementById('notif_name').value};
  if(provider==='webhook'){
    body.webhook_url=document.getElementById('notif_webhook_url').value;
  }else if(provider==='telegram'){
    body.credential=document.getElementById('notif_telegram_credential').value;
    body.telegram={
      chat_id:document.getElementById('notif_telegram_chat_id').value,
      message_thread_id:document.getElementById('notif_telegram_topic_id').value
    };
  }else if(provider==='whatsapp'){
    body.credential=document.getElementById('notif_whatsapp_credential').value;
    body.whatsapp={
      phone_number_id:document.getElementById('notif_whatsapp_phone').value,
      recipient:document.getElementById('notif_whatsapp_recipient').value,
      template:document.getElementById('notif_whatsapp_template').value,
      language:document.getElementById('notif_whatsapp_language').value,
      api_version:document.getElementById('notif_whatsapp_version').value,
      message_format:document.getElementById('notif_whatsapp_format').value
    };
  }
  setNotificationBusy(true);
  try{
    const path=editingNotificationConfigured?'/api/notifications/'+encodeURIComponent(provider):'/api/notifications';
    await api(path,{method:editingNotificationConfigured?'PUT':'POST',body:JSON.stringify(body)});
    document.getElementById('notification_editor').close();
    toast('Notification destination saved','success');
    await loadNotifications(true);
  }catch(error){
    toast(error.message,'error');
  }finally{
    setNotificationBusy(false);
  }
}

async function updateNotificationEnabled(id,enabled){
  setNotificationBusy(true);
  try{
    await api('/api/notifications/'+encodeURIComponent(id)+'/enabled',{method:'PATCH',body:JSON.stringify({enabled})});
    toast(enabled?'Destination enabled':'Destination disabled','success');
    await loadNotifications(true);
  }catch(error){
    toast(error.message,'error');
    await loadNotifications(true);
  }finally{
    setNotificationBusy(false);
  }
}

async function testNotification(id){
  setNotificationBusy(true);
  try{
    await api('/api/notifications/'+encodeURIComponent(id)+'/test',{method:'POST'});
    toast('Test notification sent','success');
    await loadNotifications(true);
  }catch(error){
    toast(error.message,'error');
  }finally{
    setNotificationBusy(false);
  }
}

async function removeNotification(id){
  const destination=notificationDestinations.find(item=>item.id===id);
  if(!destination||!window.confirm('Remove the '+(destination.name||destination.provider)+' destination?'))return;
  setNotificationBusy(true);
  try{
    await api('/api/notifications/'+encodeURIComponent(id),{method:'DELETE'});
    toast('Notification destination removed','success');
    await loadNotifications(true);
  }catch(error){
    toast(error.message,'error');
  }finally{
    setNotificationBusy(false);
  }
}

function handleNotificationAction(event){
  const button=event.target.closest('[data-notification-action]');
  if(!button||notificationBusy)return;
  const id=button.dataset.id;
  switch(button.dataset.notificationAction){
  case 'add':
  case 'edit':
    openNotificationEditor(id);
    break;
  case 'test':
    testNotification(id);
    break;
  case 'remove':
    removeNotification(id);
    break;
  }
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
  if(p==='/monitoring'){
    loadMonitoring();
    const refresh=document.getElementById('monitoring_refresh');
    if(refresh)refresh.addEventListener('click',loadMonitoring);
    const range=document.getElementById('auth_analytics_range');
    if(range)range.addEventListener('change',()=>{
      authAttemptsRequest++;
      authAttemptsState=null;
      const context=document.getElementById('auth_attempt_context');
      const root=document.getElementById('auth_attempt_results');
      if(context)context.hidden=true;
      if(root)root.innerHTML='';
      loadAuthAnalytics();
    });
    const chart=document.getElementById('auth_analytics_chart');
    if(chart)chart.addEventListener('click',event=>{
      const segment=event.target.closest('.auth-chart-segment');
      if(segment)loadAuthAttempts(segment);
    });
    const results=document.getElementById('auth_attempt_results');
    if(results)results.addEventListener('click',event=>{
      if(event.target.closest('#auth_load_older'))loadOlderAuthAttempts();
    });
    const context=document.getElementById('auth_attempt_context');
    if(context)context.addEventListener('click',event=>{
      if(event.target.closest('#clear_auth_attempts')){
        authAttemptsRequest++;
        authAttemptsState=null;
        context.hidden=true;
        const root=document.getElementById('auth_attempt_results');
        if(root)root.innerHTML='';
      }
    });
  }
  if(p==='/trust')loadTrust();
  if(p==='/notifications'){
    loadNotifications();
    const cards=document.getElementById('notification_cards');
    if(cards){
      cards.addEventListener('click',handleNotificationAction);
      cards.addEventListener('change',event=>{
        const toggle=event.target.closest('[data-notification-toggle]');
        if(toggle)updateNotificationEnabled(toggle.dataset.notificationToggle,toggle.checked);
      });
    }
    document.getElementById('notification_editor_save').addEventListener('click',saveNotification);
    document.getElementById('notification_editor_cancel').addEventListener('click',()=>document.getElementById('notification_editor').close());
    document.getElementById('notification_editor_close').addEventListener('click',()=>document.getElementById('notification_editor').close());
  }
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
    const copyButton=event.target.closest('.copy-device-id');
    if(copyButton){
      const deviceID=copyButton.dataset.deviceId;
      if(navigator.clipboard&&window.isSecureContext){
        navigator.clipboard.writeText(deviceID).then(()=>toast('Tailscale Device ID copied'))
          .catch(()=>toast('Could not copy Device ID','error'));
      }else{
        try{
          const input=document.createElement('textarea');
          input.value=deviceID;
          input.setAttribute('readonly','');
          input.style.position='fixed';
          input.style.opacity='0';
          document.body.appendChild(input);
          input.select();
          const copied=document.execCommand('copy');
          input.remove();
          toast(copied?'Tailscale Device ID copied':'Could not copy Device ID',copied?'success':'error');
        }catch(e){
          toast('Could not copy Device ID','error');
        }
      }
    }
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
  const changePasswordButton=document.getElementById('change_password');
  if(changePasswordButton)changePasswordButton.addEventListener('click',changePassword);
});

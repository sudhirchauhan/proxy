'use strict'
const $ = id => document.getElementById(id)
const originURL = location.origin
const hosted=location.host!=='dns.home.test:19443'
let invite = location.hash.slice(1)
history.replaceState(null,'',location.pathname)
let manager='', credential='', current, selected, sharing, action, expires, timer
const dialog=$('dialog')
const kinds={android:'Android',browser:'Browser',apple:'Apple',openwrt:'OpenWrt',companion:'Android app'}
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms))
function show(id){
  for(const name of ['login','dashboard','join','setup']) $(name).hidden=id!==name
  $('lock').hidden=id!=='dashboard'
  $('error').hidden=true
}
function problem(message){
  const el=$(dialog.open?'problem':'error')
  el.textContent=message
  el.hidden=false
}
async function api(path,token,data,method,download=false){
  const res=await fetch('/api/'+path,{method:method||(data?'POST':'GET'),cache:'no-store',redirect:'error',
    headers:{'Authorization':'Bearer '+token,'Content-Type':'application/json'},
    body:data?JSON.stringify(data):undefined})
  if(!res.ok)throw new Error(({
    400:'Check the setup method and device details.',
    401:'Check the household key and try again.',
    403:'These settings are no longer active.',
    404:'This device is unavailable.',
    409:'Check the device name for duplicates or refresh the device list and retry.',
    410:path==='claim'?'The invitation expired or was already used. Request another link.':'The check expired or settings changed. Retry with a fresh check.',
    429:'Too many requests. Wait a moment and retry.',
    503:'Service unavailable. Ask the lab operator to check the configuration.'
  })[res.status]||'Request failed. Try again.')
  return download?res.blob():res.json()
}
function on(id,fn,type='click'){
  $(id).addEventListener(type,async event=>{
    event.preventDefault()
    const button=event.submitter||$(id)
    $('error').hidden=$('problem').hidden=true
    button.disabled=true
    try{await fn()}catch(e){problem(e.message)}finally{button.disabled=false}
  })
}
function modal(id,title){
  for(const name of ['create','invite','manage','confirm'])$(name).hidden=name!==id
  $('title').textContent=title
  $('problem').hidden=true
  if(!dialog.open)dialog.showModal()
}
dialog.onclose=()=>{
  clearInterval(timer);sharing=null;$('qr').removeAttribute('src')
  if(manager)refresh().catch(e=>problem(e.message))
}
on('close',()=>dialog.close())
on('lock',()=>location.replace('/household'))
window.addEventListener('pagehide',()=>{manager=invite=credential='';$('endpoint').value='';$('secret').value='';sharing=null;$('qr').removeAttribute('src')})
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
async function copy(value,id){
  try{
    await navigator.clipboard.writeText(value)
    const before=$(id).textContent
    $(id).textContent='Copied'
    setTimeout(()=>$(id).textContent=before,1500)
  }catch{window.prompt('Select and copy this private value.',value)}
}
function deviceRow(d){
  const entry=document.createElement('div')
  entry.className='entry'
  entry.innerHTML='<div class="device"><svg width="50" height="50" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.8" fill="none"><rect x="5" y="2" width="14" height="20" rx="3"/><path d="M10 18h4"/></svg><div><b></b><small></small></div></div><span class="badge"></span><button class="light">Manage</button>'
  entry.querySelector('b').textContent=d.Alias
  entry.querySelector('small').textContent=[kinds[d.Platform],d.Profile==='child'?'Child':'Parent'].filter(Boolean).join(' · ')
  const badge=entry.querySelector('span')
  badge.textContent=d.Status
  badge.classList.add(d.Status.split(' ')[0])
  entry.querySelector('button').onclick=()=>{
    selected=d
    $('desc').textContent=d.Status+' · '+(kinds[d.Platform]||'Device setup')
    $('assignment').value=d.Assignment
    $('remove').hidden=d.Status==='Revoked'
    $('replace').textContent=d.Status==='Verified'||d.Status==='Check needed'?'Replace settings':'New setup link'
    modal('manage',d.Alias)
  }
  return entry
}
async function refresh(){
  const data=await api('devices',manager)
  if(current&&data.Revision<current.Revision){
    if(hosted)location.replace('/household')
    return
  }
  if(current&&data.Revision===current.Revision&&JSON.stringify(current.Devices)===JSON.stringify(data.Devices))return
  current=data
  $('rows').replaceChildren(...data.Devices.map(deviceRow))
  const n=data.Devices.length
  $('summary').textContent=n+' device'+(n===1?'':'s')+' · '+data.Devices.filter(d=>d.Status==='Verified').length+' verified'
  if(!n)$('rows').innerHTML='<div class="empty"><h2>Add your first device</h2><p>Choose a profile and share a private setup link.</p></div>'
}
on('unlock',async()=>{
  manager=$('secret').value.trim();$('secret').value=''
  try{await refresh();show('dashboard')}catch(e){manager='';throw e}
},'submit')
setInterval(async()=>{
  if(!manager||!current||document.hidden||dialog.open&&!sharing)return
  try{
    await refresh()
    if(sharing){
      const d=current.Devices.find(d=>d.ID===sharing.ID)
      if(!d||d.Status!=='Pending'||d.Expires!==sharing.Expires)dialog.close()
    }
  }catch(e){problem(e.message)}
},4000)
on('add',()=>{$('create').reset();modal('create','Add a device');$('name').focus()})
function displayInvite(data,alias){
  sharing=data;expires=data.Expires*1000
  $('qr').src='data:image/png;base64,'+data.QR
  $('scan').textContent='Scan with '+alias+' or send the link privately. It works once.'
  modal('invite','Set up '+alias)
  clearInterval(timer)
  function tick(){
    const remaining=Math.max(0,Math.ceil((expires-Date.now())/1000))
    $('timer').textContent=remaining?'Expires in '+Math.floor(remaining/60)+':'+String(remaining%60).padStart(2,'0'):'Invitation expired'
    $('share').disabled=!remaining
    $('qr').hidden=!remaining
  }
  tick();timer=setInterval(tick,1000)
}
on('create',async()=>{
  const alias=$('name').value.trim()
  await refresh()
  const data=await api('devices',manager,{Alias:alias,Profile:$('policy').value,Revision:current.Revision})
  displayInvite(data,alias)
  await refresh()
},'submit')
on('share',()=>copy(sharing.Link,'share'))
on('again',async()=>{
  const d=current.Devices.find(d=>d.ID===sharing.ID)
  if(!d)throw new Error('Reopen device management and retry.')
  displayInvite(await api('devices/'+d.ID+'/enrollment',manager,{Revision:current.Revision}),d.Alias)
  await refresh()
})
on('assign',async()=>{
  await api('devices/'+selected.ID+'/assign',manager,{Profile:$('assignment').value,Revision:current.Revision})
  dialog.close()
})
function confirmChange(next){
  action=next
  $('warning').textContent='This disables all DNS settings and outstanding links for '+selected.Alias+'. Save the previous DNS settings before continuing.'
  $('proceed').textContent=next==='rotate'?'Disable and replace':'Revoke access'
  modal('confirm',selected.Alias)
}
on('remove',()=>confirmChange('revoke'))
on('replace',async()=>{
  if(['Verified','Check needed'].includes(selected.Status))return confirmChange('rotate')
  displayInvite(await api('devices/'+selected.ID+'/enrollment',manager,{Revision:current.Revision}),selected.Alias)
  await refresh()
})
on('proceed',async()=>{
  const path='devices/'+selected.ID
  if(action==='revoke'){
    await api(path,manager,{Revision:current.Revision},'DELETE')
    dialog.close()
  }else{
    displayInvite(await api(path+'/rotate',manager,{Revision:current.Revision}),selected.Alias)
    await refresh()
  }
})
const notes={
  android:'Use Android Private DNS with the prepared lab hostname. Requires a trusted endpoint on port 853.',
  companion:'Open the HomeShield lab app and paste this invitation there. Android will ask for VPN permission.',
  browser:'Use a custom secure DNS provider in this browser. Other apps keep their own settings.',
  apple:'Install a signed test configuration for .test and .fixture names on iOS, iPadOS or macOS.',
  openwrt:'Download a local DoH proxy configuration for an OpenWrt router with dnscrypt-proxy2.'
}
const steps={
  android:['Search Settings for Private DNS.','Choose Private DNS provider hostname. Paste the hostname and save.','Return here to check the browser DNS route. Check the system separately.'],
  browser:['Open the browser’s secure DNS settings.','Choose a custom provider. Paste the entire URL and enable encrypted-only mode.','Return to this tab to run the check.'],
  apple:['Download the profile on the target device. Only install profiles from a verified lab operator.','Open the downloaded profile in Settings and confirm installation. Check the signing identity first.','To undo, remove the HomeShield profile in device management.'],
  openwrt:['Install dnscrypt-proxy2 and configure private bootstrap DNS for dns.home.test.','Save the downloaded configuration privately on the router. Run the OpenWrt installer supplied with the lab.','Connect a client using router DNS and run the check from this page.']
}
let platform
function updateScope(){
  platform=$('platform').value
  $('scope').textContent=notes[platform]
  $('claim').querySelector('button').textContent=platform==='companion'?'Copy app invitation':'Get settings'
}
$('platform').onchange=updateScope
on('claim',async()=>{
  if(platform==='companion')return copy(originURL+'/enroll#'+invite,'claimButton')
  const chosen=platform
  const d=await api('claim',invite,{Platform:chosen})
  platform=chosen
  invite=''
  credential=chosen==='android'?d.Endpoint.split('.')[0]:new URL(d.Endpoint).pathname.split('/')[2]
  $('alias').textContent=d.Alias
  $('profile').textContent=kinds[platform]+' · '+d.Profile
  $('endpointLabel').textContent=platform==='android'?'Private DNS hostname':'Secure DNS URL'
  $('endpoint').value=d.Endpoint
  for(const instruction of steps[platform]){
    const li=document.createElement('li');li.textContent=instruction;$('steps').append(li)
  }
  if(platform==='apple'||platform==='openwrt'){
    $('router').hidden=platform!=='openwrt'
    $('download').hidden=false
    $('download').textContent=platform==='apple'?'Download signed profile':'Download router configuration'
  }
  $('preview').hidden=platform!=='browser'
  show('setup')
},'submit')
on('copy',()=>copy($('endpoint').value,'copy'))
function routerConfig(){
  const url=new URL($('endpoint').value)
  const address=$('address').value.trim()
  const octets=address.split('.')
  if(octets.length!==4||octets.some(x=>! /^(0|[1-9][0-9]{0,2})$/.test(x)||Number(x)>255)||
    !(octets[0]==='10'||octets[0]==='127'||address.startsWith('192.168.')||(octets[0]==='172'&&+octets[1]>=16&&+octets[1]<=31))){
    throw new Error('Enter the private IPv4 address of your lab gateway.')
  }
  const field=s=>String.fromCharCode(s.length)+s
  const bytes='\x02'+'\x00'.repeat(8)+field(address+':19443')+'\x00'+field(url.host)+field(url.pathname)
  const stamp=btoa(bytes).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
  return new Blob(["server_names = ['homeshield']\nlisten_addresses = ['127.0.0.1:5059']\nignore_system_dns = false\nbootstrap_resolvers = []\nnetprobe_timeout = 0\nblock_undelegated = false\ncache = false\n[static.'homeshield']\nstamp = 'sdns://"+stamp+"'\n"],{type:'text/plain'})
}
on('download',async()=>{
  const apple=platform==='apple'
  const blob=apple?await api('profile',credential,{},'POST',true):routerConfig()
  const a=document.createElement('a')
  a.href=URL.createObjectURL(blob);a.download=apple?'HomeShield.mobileconfig':'homeshield.toml'
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),30000)
})
let leftSetup=false
document.addEventListener('visibilitychange',()=>{
  if(!credential||$('setup').hidden)return
  if(document.hidden)leftSetup=true
  else if(leftSetup&&!$('verify').disabled){
    leftSetup=false
    $('verify').click()
  }
})
on('verify',async()=>{
  $('evidence').textContent='Checking the DNS route used by this browser…'
  try{
    const {Nonce}=await api('check',credential,{})
    // HTTP success or a network error alone cannot prove a DNS decision.
    for(const suffix of ['check.test','probe.phishing.test']){
      fetch('https://'+Nonce+'.'+suffix+'/',{mode:'cors',credentials:'omit',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(9000)}).catch(()=>{})
    }
    for(let i=0;i<12;i++){
      await sleep(900)
      const result=await api('result',credential,{Nonce})
      if(result.Passed){
        $('evidence').textContent='Verified. Both test lookups reached the expected DNS settings from this browser.'
        return
      }
    }
    $('evidence').textContent='Unable to verify both lookups. Check your DNS settings and retry.'
  }catch(e){$('evidence').textContent='Check incomplete.';throw e}
})
// Exercise the issued URL directly without pretending the OS has adopted it.
async function sample(endpoint,name){
  const wire=[0,0,1,0,0,1,0,0,0,0,0,0]
  for(const label of name.split('.'))wire.push(label.length,...new TextEncoder().encode(label))
  wire.push(0,0,1,0,1)
  const res=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/dns-message'},
    body:new Uint8Array(wire),cache:'no-store',credentials:'omit',redirect:'error',signal:AbortSignal.timeout(9000)})
  if(res.status===403)throw new Error('These DNS settings are no longer active.')
  if(!res.ok||res.headers.get('Content-Type')!=='application/dns-message')throw new Error('DNS endpoint unavailable. Retry later.')
  const msg=new Uint8Array(await res.arrayBuffer())
  if(msg.length>=12&&(msg[2]&128)){
    if((msg[3]&15)===3)return 'Blocked'
    if((msg[3]&15)===0&&(msg[6]||msg[7]))return 'Allowed'
  }
  throw new Error('Unexpected DNS response. Retry later.')
}
on('testEndpoint',async()=>{
  const output=$('samples')
  output.replaceChildren()
  for(const name of ['school.test','phishing.test','ads.test']){
    const row=document.createElement('li')
    row.textContent=name+' · '+await sample($('endpoint').value,name)
    output.append(row)
  }
})
if(hosted){
  document.querySelector('.lab').textContent='Hosted DNS trial'
  $('notice').hidden=false
  $('join').querySelector('p').textContent='Use this invitation once to get a private DNS-over-HTTPS URL.'
  for(const option of Array.from($('platform').options))if(option.value!=='browser')option.remove()
  notes.browser='Try sample lookups here without changing your DNS settings.'
  steps.browser=['Test the endpoint below. Child blocks ads.test. Parent allows it.',
    'Optional route check only on a dedicated test browser. Save the original DNS settings, then enter this URL as the custom secure DNS provider.',
    'Return to check the browser route, then restore your original settings. Ordinary websites may be unreachable during the check.']
  $('verify').textContent='Check browser DNS route'
}
if(location.pathname==='/enroll'){
  show('join')
  $('claim').querySelector('button').id='claimButton'
  $('platform').value=hosted?'browser':/Android/i.test(navigator.userAgent)?'android':/iPhone|iPad|Macintosh/i.test(navigator.userAgent)?'apple':'browser'
  updateScope()
  if(!/^[a-z2-7]{52}$/.test(invite)){$('claim').hidden=true;problem('Use the complete setup link or request a new one.')}
}else show('login')

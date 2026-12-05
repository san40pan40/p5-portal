// Shared page script. Served pre-gzipped: scripts/embed_assets.py packs it into assets_gz.h at build time.
// Show/hide button for password fields, placed inside the input (.pw in style.css)
document.querySelectorAll('input[type=password]').forEach(function(i){var w=document.createElement('span'),b=document.createElement('button');w.className='pw';b.type='button';b.innerHTML='&#128065;';b.title=b.ariaLabel=i.dataset.sh;b.onclick=function(){i.type=i.type=='password'?'text':'password'};i.before(w);w.append(i,b)});
// Password fields with data-x (Settings): in use only while their <details> is open and "Open network"
// (name=open in the same form) is not ticked. Else disabled and empty: the form does not send them and
// hidden validation cannot block Save. Also run at load: the browser may restore typed values on Back.
function pz(i){var c=i.form.open,o=i.closest('details').open&&!(c&&c.checked);i.disabled=!o;i.required=o;if(!o)i.value=''}
document.querySelectorAll('[data-x]').forEach(function(i){var c=i.form.open;pz(i);i.closest('details').addEventListener('toggle',function(){pz(i)});if(c)c.addEventListener('change',function(){pz(i)})});
// confirm() for forms with data-confirm
document.querySelectorAll('form[data-confirm]').forEach(function(f){f.onsubmit=function(){return confirm(f.dataset.confirm)}});
// On/off switches (.sw, toggleRow in web.cpp): the form is sent as soon as the switch moves
document.querySelectorAll('.sw input').forEach(function(i){i.onchange=function(){i.disabled=true;i.form.submit()}});
// Restart page (#rs): poll until the board answers, then open "/"
if(document.getElementById('rs'))setTimeout(function(){setInterval(function(){fetch('/',{cache:'no-store'}).then(function(){location='/'},function(){})},2000)},3000);
// J(url, fn, err): GET a JSON API, call fn(json). Without err, a failed request is ignored.
function J(u,f,e){fetch(u,{cache:'no-store'}).then(function(r){return r.json()}).then(f,e||function(){})}
// Live values: elements with data-k get their text from /api/status every 5 s (only while the tab is visible).
// A value [text, cls] also sets the colour class. After 2 failed requests in a row the header shows "offline" (data-off).
var K=document.querySelectorAll('[data-k]'),E=0,O=document.querySelector('[data-off]');
if(document.querySelector('main [data-k]'))setInterval(function(){if(!document.hidden)J('/api/status',function(j){if(E>1)O.classList.remove('bad');E=0;K.forEach(function(e){var v=j[e.dataset.k];if(v==null)return;if(v.pop){e.classList.remove('ok','warn','bad','mut');e.classList.add(v[1]);v=v[0]}e.textContent=v})},function(){if(++E==2&&O){O.textContent=O.dataset.off;O.classList.add('bad');document.querySelector('[data-k=hd]').className='dot bad'}})},5000);
// DNS query log and event log (#lg): filter + pages of 20 in the browser, so the search covers the whole log.
// lgf(0) = first page (new filter), lgf(-1)/lgf(1) = newer/older; texts come from #lgn data-*.
// Filters that a page has: #lb only blocked (DNS), #ll highest level and #lt module (event log).
var lgP=0;function lgf(d){var g=function(i){return document.getElementById(i)},q=g('lf').value.toLowerCase(),o=g('lb'),L=g('ll'),G=g('lt'),m=[],t=g('lgn');document.querySelectorAll('#lg tr[data-d],#lg tr[data-l]').forEach(function(r){var s=r.dataset;r.style.display='none';if((s.d||r.textContent.toLowerCase()).indexOf(q)>=0&&(!o||!o.checked||r.classList.contains('b'))&&(!L||!L.value||s.l==L.value)&&(!G||!G.value||s.t==G.value))m.push(r)});var a=document.querySelectorAll('#lg tr[data-d],#lg tr[data-l]'),z=g('lgz');if(!z){z=g('lg').insertRow();z.id='lgz';z=z.insertCell();z.colSpan=4;z.className='mut';z.textContent=t.dataset.f;z=z.parentNode}z.style.display=a.length&&!m.length?'':'none';var n=Math.max(1,Math.ceil(m.length/20));lgP=d?Math.min(n-1,Math.max(0,lgP+d)):0;m.slice(lgP*20,lgP*20+20).forEach(function(r){r.style.display=''});t.textContent=t.dataset.a+(lgP+1)+t.dataset.b+n+t.dataset.c+m.length;document.getElementById('lgp').style.display=n>1?'':'none'}
// Event log (/log, #lg[data-e]): newest line first. Every 5 s, while the tab is visible and the first page
// shows, add the lines after data-e (/log?from= gives only rows; X-End is the next data-e).
var LG=document.querySelector('#lg[data-e]');
function lgr(R){var h=LG.rows[0],e=document.getElementById('l0');[].slice.call(R).forEach(function(r){h.after(r);if(e)e.remove()})}
if(LG){lgr(LG.querySelectorAll('tr[data-l]'));setInterval(function(){if(!document.hidden&&!lgP)fetch('/log?from='+LG.dataset.e,{cache:'no-store'}).then(function(r){var e=r.headers.get('X-End');if(r.ok&&e)return r.text().then(function(h){var t=document.createElement('tbody');t.innerHTML=h;var n=t.rows.length;lgr(t.rows);LG.dataset.e=e;if(n)lgf(0)})},function(){})},5000)}
if(document.getElementById('lg'))lgf(0);
// History charts (section[data-hist], cards from histStart/chart in web.cpp): /api/hist on load, every 30 s
// and when the tab becomes visible. Fixed value scale (data-y) with a light grid; the x axis spans the real data.
// Line colour = band colour (data-b: ok/warn/bad), blue without bands. data-g: one bar per minute, the
// second series stacks in red. Hover or tap shows the value and the time: one handler on the section.
var H=document.querySelector('[data-hist]');
function hs(){if(!document.hidden)J('/api/hist?set='+H.dataset.hist,function(j){H.querySelectorAll('.ch').forEach(function(c){chr(c,j)})})}
function tt(){H.querySelectorAll('.tt').forEach(function(t){t.hidden=true})}
if(H){hs();setInterval(hs,30000);document.addEventListener('visibilitychange',hs);H.onpointerleave=tt;
H.onpointermove=H.onpointerdown=function(e){var v=e.target.closest('.cv');tt();if(!v)return;var r=v.getBoundingClientRect(),x=e.clientX-r.left,p=v._p,n=p.length,i=Math.max(0,v._b?Math.min(n-1,Math.floor(x/r.width*n)):Math.round(x/r.width*(n-1))),t=v.lastChild;t.textContent=p[i];t.hidden=false;t.style.left=Math.max(90,Math.min(r.width-90,x))+'px'}}
function chr(c,j){var d=H.dataset,s=c.dataset,u=s.u,A=s.s.split(',').map(function(k){return j[k]}),n=A[0].length,iv=j.iv,bar=s.g,
y=s.y.split(',').map(Number),lo=y[0],hi=y[1],b=s.b?s.b.split(',').map(Number):[],dir=b[1]<b[0]?-1:1,CL=['ok','warn','bad'],W=[d.o].concat(s.w.split('|')),X=d.v.split('|'),L=s.l.split('|'),P='',G='',p=[],i;
function ago(t){var m=sp>=120;t=Math.round(m?t/60:t);return t<1?d.n:'−'+t+' '+(m?d.m:d.e)}
function lv(x){return b.length&&(x-b[0])*dir>0?(b[1]!=null&&(x-b[1])*dir>0?2:1):0}
if(bar){var m=Math.ceil(n/6);A=A.map(function(x){var o=[];for(i=0;i<m;i++){var z=0;x.slice(Math.max(0,n-6*(m-i)),n-6*(m-i-1)).forEach(function(q){z+=q||0});o.push(z)}return o});n=m;iv=60}
var a=A[0],vs=a.filter(function(x){return x!=null}),cur=vs[vs.length-1],mn=Math.min.apply(0,vs),mx=Math.max.apply(0,vs),sp=(bar?n:n-1)*iv,l=cur==null?0:lv(cur),ch=cur-vs[0];
if(vs.length){if(mn<lo)lo=Math.floor(mn/10)*10;if(mx>hi){var r=(mx-lo)/2,f=Math.pow(10,Math.floor(Math.log10(r)));hi=lo+2*Math.ceil(r/f)*f}}
function Y(v){return(94-(v-lo)/(hi-lo)*88).toFixed(1)}
var ts=b.map(Y),cs=CL.slice(0,b.length+1),st='',pv=0,U=b.length?':url(#g'+s.s+')"':0;
if(dir>0){cs.reverse();ts.reverse()}
if(b.length)cs.forEach(function(k,q){var e=q<ts.length?ts[q]:100;st+='<stop offset='+pv/100+' style="stop-color:var(--'+k+')"/><stop offset='+e/100+' style="stop-color:var(--'+k+')"/>';if(k!='ok')P+='<path class="bd '+k+'" d="M0 '+pv+'H359V'+e+'H0Z"/>';pv=e});
[hi,(lo+hi)/2,lo].forEach(function(z,q){P+='<path class=gr d="M0 '+(6+44*q)+'H359"/>';G+='<i style=top:'+(6+44*q)+'%>'+Math.round(z)+'</i>'});
if(bar){var w=359/n,k=(w*.7).toFixed(1);a.forEach(function(x,q){var z=A[1]?A[1][q]:0,o=(q*w+w*.15).toFixed(1);function R(f,t,cl){if(t>f)P+='<path class='+cl+' d="M'+o+' '+Y(t)+'h'+k+'V'+Y(f)+'h-'+k+'Z"/>'}R(0,x-z,'br');R(x-z,x,'bb');p.push((A[1]?L[0]+' '+(x-z)+', '+L[1]+' '+z:x+u)+' · '+ago((n-1-q)*iv))})}
else{var ln='',sx,ex;function E(){if(ln)P+='<path class=a'+(U?' style="fill'+U:'')+' d="M'+sx+' 94'+ln+'L'+ex+' 94Z"/><path class=l'+(U?' style="stroke'+U:'')+' d="M'+ln.slice(1)+'"/>';ln=''}
a.forEach(function(x,q){p.push((x==null?'—':x+u)+' · '+ago((n-1-q)*iv));if(x==null)return E();ex=(q*359/(n-1)).toFixed(1);if(!ln)sx=ex;ln+='L'+ex+' '+Y(x)});E()}
c.innerHTML='<div class=chh><span>'+s.t+'</span>'+(s.l?'<span class=lg><i class=br></i>'+L[0]+'<i class=bb></i>'+L[1]+'</span>':b.length&&cur!=null?'<span class="tag '+CL[l]+'">'+W[l]+'</span>':'')+'</div><div class=chv><b>'+(cur==null?'—':cur+u)+'</b>'+(vs.length>1?'<span>'+(ch>0?'+'+ch:ch<0?'−'+-ch:'±0')+u+'</span>':'')+'</div>'+
(n<2?'<p class=hint>'+d.c+'</p>':'<div class=cv role=img aria-label="'+s.t+': '+X[0]+' '+(cur==null?'—':cur+u)+(b.length&&cur!=null?' ('+W[l]+')':'')+(vs.length?', '+X[1]+' '+mn+u+', '+X[2]+' '+mx+u:'')+', '+X[3]+' '+ago(sp).slice(1)+'"><svg viewBox="0 0 359 100" preserveAspectRatio=none>'+(b.length?'<defs><linearGradient id="g'+s.s+'" gradientUnits=userSpaceOnUse x2=0 y2=100>'+st+'</linearGradient></defs>':'')+P+'</svg>'+G+'<b class=tt hidden></b></div><div class="chh chf"><span>'+ago(sp)+'</span><span>'+ago(sp/2)+'</span><span>'+d.n+'</span></div>');
var v=c.querySelector('.cv');if(v){v._p=p;v._b=bar}}
// Online firmware update (#fw, Settings): while a job runs ([data-r]) poll /api/update, reload when it ends.
// Preset lists (#bl, DNS): while a list waits or downloads, poll and reload when the state code (j.bl) changes.
// Poll every 1 s while a firmware job or a download ([data-p]) runs, every 15 s while the list waits.
// #fwr = firmware installed: restart through the restart page.
var F=document.querySelector('#fw[data-r],#bl[data-r]');
if(F)setInterval(function(){J('/api/update',function(j){if(F.id=='bl'?j.bl!=F.dataset.r:j.state!='run')location.reload();else{var p=F.querySelector('[data-p]');if(p)p.textContent=(F.id=='bl'?j.blp:j.progress)+'%'}})},F.id=='fw'||F.querySelector('[data-p]')?1000:15000);
if(document.getElementById('fwr'))document.getElementById('fwr').submit();

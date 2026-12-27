'use strict';
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
// Alles, was von außen kommt (Dateinamen, Programmnamen), läuft durch esc().
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---------- Verbindung zum Kern ---------- */
const pend={};let seq=0;
window.__reply=(id,r)=>{const p=pend[id];delete pend[id];if(p)r.e?p[1](new Error(r.e)):p[0](r.v)};
const native=()=>typeof window.dwCall==='function';
function api(m,p={}){
  if(native())return new Promise((a,b)=>{const id=++seq;pend[id]=[a,b];window.dwCall(id,m,JSON.stringify(p))});
  return fetch('/call?m='+m,{method:'POST',body:JSON.stringify(p)}).then(r=>r.json()).then(r=>{if(r.e)throw new Error(r.e);return r.v});
}
async function run(m,p,ok){try{const v=await api(m,p);if(ok)toast(ok);return v===undefined||v===null?true:v}catch(e){toast(e.message,'err');return null}}

/* ---------- Formate ---------- */
const nf=(n,d=0)=>n.toLocaleString('en-GB',{maximumFractionDigits:d,minimumFractionDigits:d});
function bytes(n){if(!n)return '0 B';const u=['B','KB','MB','GB','TB'];let i=0;while(n>=999.5&&i<4){n/=1000;i++}return nf(n,i&&n<100?1:0)+' '+u[i]}
const axis=n=>bytes(n).replace('.0 ',' ');
const rate=n=>bytes(n)+'/s';
function ago(t){const s=Math.max(0,S.t-t);if(s<60)return s+' s';if(s<3600)return Math.floor(s/60)+' min';if(s<86400)return Math.floor(s/3600)+' h';return Math.floor(s/86400)+' days'}
const clock=t=>new Date(t*1000).toLocaleString('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const clockS=t=>new Date(t*1000).toLocaleString('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});
const plural=(n,a,b)=>nf(n)+' '+(n===1?a:b);
const base=p=>p.split(/[\\/]/).pop()||p,dir=p=>{const i=p.lastIndexOf('\\');return i<0?'':p.slice(0,i)};
const ZONES=[['personal','Personal files','net'],['ext','Network and external drives','ext'],['apps','Programs and their data','lan'],['system','Windows','sys']];
const ZN=Object.fromEntries(ZONES.map(z=>[z[0],z[1]]));
const pct=n=>n>0&&n<.05?'< 0.1 %':nf(n,n<10?1:0)+' %';
const dur=s=>s<60?nf(s,s<10?1:0)+' s':s<3600?nf(s/60,s<600?1:0)+' min':Math.floor(s/3600)+' h '+Math.round(s%3600/60)+' min';
const ms=u=>u<1000?'< 1 ms':u<1e6?nf(u/1000)+' ms':nf(u/1e6,1)+' s';
const verb=(n,a,b)=>n===1?a:b;

/* ---------- Zustand ---------- */
const S={t:0,view:'live',links:[],apps:{},tick:{},info:{},set:{},series:[],alerts:[],icons:{},paused:false,status:null,
  ev:{text:'',cat:'',minor:false,days:30,limit:300},evd:null,files:{text:'',group:'',sort:'last',app:'',place:''},fdata:null,stab:'now',grp:null,rep:null,usage:24,um:'cpu',sev:-1,drawer:null};
const appOf=k=>S.apps[k]||{key:k,name:k==='#scan'?'Scan':k==='#defender'?'Defender on its own':k.startsWith('#')?k.slice(1):base(k)||'Unknown',exe:base(k),path:k.startsWith('#')?'':k,spark:[],signed:0,files:0,bytes:0,gone:true};
function icon(a){const i=S.icons[a.key];return i?`<img class="ic" src="${esc(i)}" alt="">`:`<span class="ic x" aria-hidden="true">${esc((a.name||'?')[0].toUpperCase())}</span>`}
const asked={};
async function loadIcons(){const k=Object.values(S.apps).filter(a=>a.icon&&!asked[a.key]).map(a=>a.key);if(!k.length)return;k.forEach(x=>asked[x]=1);const r=await run('icons',{keys:k});if(r)Object.assign(S.icons,r)}

/* Zeilen nur dort austauschen, wo sich etwas geändert hat: Klicks und Fokus bleiben erhalten */
function sync(box,items,tag='div'){
  const old=new Map([...box.children].map(e=>[e.dataset.k,e]));let at=box.firstElementChild;
  for(const it of items){let e=old.get(it.k);
    if(!e){e=document.createElement(tag);e.dataset.k=it.k}else old.delete(it.k);
    if(e._h!==it.h){e.innerHTML=it.h;e._h=it.h}
    if(e.className!==(it.c||''))e.className=it.c||'';
    if(it.a&&e._a!==JSON.stringify(it.a)){e._a=JSON.stringify(it.a);for(const k in it.a)e.setAttribute(k,it.a[k])}
    if(e!==at)box.insertBefore(e,at);else at=at.nextElementSibling}
  old.forEach(e=>e.remove());
}
const put=(e,h)=>{if(e&&e._h!==h){e.innerHTML=h;e._h=h}};

/* ---------- Navigation ---------- */
const NAV=[['live','Live'],['protect','Protection'],['events','Timeline'],['files','Checked files'],['slow','Slowdowns'],['alerts','Alerts'],['usage','History'],['settings','Settings']];
const DOT=['','warn','off','na'];
function nav(){
  const t=S.tick;
  put($('#navlist'),NAV.map(([k,n],i)=>`<button class="nav" data-go="${k}" data-tip="Key ${i+1}" ${S.view===k?'aria-current="page"':''}>${n}${k==='alerts'&&t.unread?`<b class="w${t.worst}">${t.unread}</b>`:''}</button>`).join(''));
  put($('#fwstate'),`<i class="dot ${t.known?DOT[t.state]:'na'}"></i>${t.known?esc(t.stateText):'Reading status'}`);
}
function go(v){if(!NAV.some(n=>n[0]===v))return;S.view=v;$$('.view').forEach(e=>e.hidden=e.id!=='v-'+v);nav();$('#main').scrollTop=0;open[v]&&open[v]();draw()}
window.__goto=go;

/* ---------- Banner ---------- */
function banner(){
  const b=[],i=S.info,t=S.tick;
  if(t.known&&t.state===2)b.push(`<div class="crit"><span>${esc(t.stateText)}. New files and programs are not checked.</span><button class="btn" data-do="security">Open Windows Security</button></div>`);
  if(i.demo)b.push('<div class="info"><span>Demo mode: all data is made up, and nothing on your PC is read.</span></div>');
  if(!S.hideWarn)(i.warnings||[]).forEach(w=>b.push(`<div><span>${esc(w)}</span><button class="btn sm" data-do="hidewarn">Dismiss</button></div>`));
  if(t.measuring&&!(S.view==='slow'&&S.stab==='exact'))b.push('<div class="info"><span>A precise measurement is running. Use your PC as usual.</span></div>');
  if(S.lostAt&&S.t-S.lostAt<30)b.push('<div><span>Too much is happening at once. Windows had to skip some events, so the list of checked files has gaps.</span></div>');
  if(S.paused)b.push('<div class="info"><span>Display paused. Recording continues in the background.</span><button class="btn sm" data-do="pause">Resume</button></div>');
  put($('#banner'),b.join(''));
}

/* ---------- Live ---------- */
const open={},views={};
open.live=()=>{
  if($('#flow'))return;
  $('#v-live').innerHTML=`<div class="livehead"><div><h1 id="say"></h1><p class="soft" id="say2"></p></div>
  <div class="rate" data-tip="Share of the whole PC, all cores together"><div class="big num" id="rup"></div><span class="key"><i class="u"></i><span id="rcore">Processor</span></span></div><div class="rate" data-tip="What Defender reads, including its own databases"><div class="big num" id="rdn"></div><span class="key"><i></i>Reading</span></div><div class="rate"><div class="big num" id="rmem"></div><span class="key">Memory</span></div></div>
  <div id="flow"><div class="zone pc"><span>Caused by</span></div>${ZONES.map(z=>`<div class="zone ${z[2]}" id="z-${z[0]}" hidden><span>${z[1]}</span></div>`).join('')}<canvas></canvas><button id="wall" data-go="protect"><span></span></button><div id="nl"></div><div id="nr"></div><div class="empty" id="flowempty" hidden><h2>All quiet</h2><span id="flowwhy"></span></div></div>
  <div class="livefoot"><div><h2>Last ten minutes <span class="key"><i class="u"></i>Processor</span><span class="key"><i></i>Reading</span></h2><canvas id="chart"></canvas></div><div><h2>Latest events</h2><div id="lastev"></div></div></div>`;
  F.init();chartInit();loadLast();
};
function sentence(){
  const t=S.tick,ap=new Set(),pl=new Set();let n=0,by={};
  for(const l of S.links){if(l.a[0]!=='#')ap.add(l.a);pl.add(l.p);n+=l.n;by[l.a]=(by[l.a]||0)+l.n}
  const top=Object.entries(by).filter(x=>x[0][0]!=='#').sort((a,b)=>b[1]-a[1])[0];
  let h;
  if(t.known&&t.state===2)h=t.stateText+'.';
  else if(t.scan)h=`${t.scan.kind} running for ${dur(Math.max(1,S.t-t.scan.start))}.`;
  else if(t.unread&&t.worst>=2)h=t.unread===1?'One alert is waiting for you.':'You have unread alerts.';
  else if(!t.loadOK&&t.known)h='Defender is not running on this PC.';
  else if(t.cores>=1)h='Defender is busy right now.';
  else if(n)h='Defender is checking files as you work.';
  else h='Defender has little to do right now.';
  let p=n?`${plural(n,'file','files')} checked in ${plural(pl.size,'folder','folders')} in the last 45 seconds.`:'No files checked in the last 45 seconds.';
  if(top)p+=` Most of them because of ${appOf(top[0]).name}.`;
  return[h,p];
}
views.live=()=>{
  const t=S.tick,[a,b]=sentence();put($('#say'),esc(a));put($('#say2'),esc(b));
  put($('#rup'),t.loadOK?pct(t.cpu):'–');put($('#rcore'),t.loadOK&&t.cores>=.05?nf(t.cores,1)+' cores':'Processor');put($('#rdn'),t.loadOK?rate(t.rd||0):'–');put($('#rmem'),t.loadOK?bytes(t.mem):'–');
  put($('#flowwhy'),S.info.trace===false?'Windows does not show which files Defender checks. Start Defender Watch as administrator to see them here.':'As soon as Defender checks a file, a line appears here between the program that caused it and the folder.');
  F.data();chart();
};
async function loadLast(){const r=await run('events',{days:30,limit:4});if(r&&r!==true)put($('#lastev'),r.rows.map(x=>`<button class="mini" data-ev="${x.rec}">${catI(x)}<span class="el">${esc(x.title)}</span><time>${ago(x.t)}</time></button>`).join('')||'<p class="soft">The Defender log is empty.</p>')}

/* Adernpaare: links das Programm, das die Prüfung auslöst, rechts der Ordner. Je dicker, desto länger prüft Defender */
const F={colAt:null,nodes:{l:[],r:[]},links:[],sm:{},ph:0,hover:null,
  init(){this.box=$('#flow');this.cv=$('canvas',this.box);this.cx=this.cv.getContext('2d');new ResizeObserver(()=>this.size()).observe(this.box);this.size();
    this.box.addEventListener('mouseover',e=>{const n=e.target.closest('.node');this.hover=n?n.dataset.k:null;this.dim()});
    this.box.addEventListener('mouseleave',()=>{this.hover=null;this.dim()});
    this.calm=matchMedia('(prefers-reduced-motion:reduce)').matches;let last=0;
    const loop=t=>{requestAnimationFrame(loop);if(S.view!=='live'||document.hidden||t-last<30)return;const dt=Math.min(100,t-last);last=t;this.frame(dt)};requestAnimationFrame(loop)},
  size(){const r=this.box.getBoundingClientRect(),d=devicePixelRatio||1;this.w=r.width;this.h=r.height;this.cv.width=r.width*d;this.cv.height=r.height*d;this.cx.setTransform(d,0,0,d,0,0);this.pick=0;this.data()},
  data(){
    if(!this.h)return;
    const ls={},A={},T={};
    for(const c of S.links){const k=c.a+'\n'+c.p;ls[k]={k,a:c.a,t:c.p,rd:c.rd,ru:0,n:c.n};
      const t=T[c.p]||(T[c.p]={k:c.p,name:c.p,z:c.z,v:0,n:0,c:0,f:c.f,bad:false});t.v+=c.rd;t.n+=c.n;if(c.rd)t.f=c.f;
      const a=A[c.a]||(A[c.a]={k:c.a,v:0,n:0});a.v+=c.rd;a.n+=c.n}
    for(const k in A)A[k].s=this.sm['a'+k]=(this.sm['a'+k]||0)*.85+(A[k].v+A[k].n*3000)*.15;
    for(const k in T)T[k].s=this.sm['t'+k]=(this.sm['t'+k]||0)*.85+(T[k].v+T[k].n*3000)*.15;
    for(const k in this.sm)if(!(k[0]==='a'?A:T)[k.slice(1)])delete this.sm[k];
    const re=!this.pick||S.t-this.pick>=6,choose=(all,cur,n)=>{all=all.sort((a,b)=>b.s-a.s);
      // Reihenfolge nur alle paar Sekunden neu bestimmen, sonst springt das Bild
      if(re)return all.slice(0,n);const h=new Map(all.map(x=>[x.k,x])),keep=cur.map(x=>h.get(x.k)).filter(Boolean),ks=new Set(keep);return keep.concat(all.filter(x=>!ks.has(x))).slice(0,n)};
    const cap=Math.max(4,Math.min(11,Math.floor((this.h-26)/40)));
    const l=choose(Object.values(A),this.nodes.l,Math.min(Math.floor((this.h-26)/42),9));
    // Jede Zone bekommt mindestens einen Platz, persönliche Dateien zuerst
    const zs=ZONES.map(z=>({z:z[0],all:Object.values(T).filter(t=>t.z===z[0])})).filter(z=>z.all.length);let left=cap-zs.length;zs.forEach(z=>z.n=1);
    for(let on=true;left>0&&on;){on=false;for(const z of zs)if(left>0&&z.n<z.all.length){z.n++;left--;on=true}}
    const r=[],H=this.h;
    for(const z of zs){z.pick=choose(z.all,this.nodes.r.filter(t=>t.z===z.z),z.n);
      if(z.all.length>z.n){z.pick.pop();const keep=new Set(z.pick.map(t=>t.k)),rest=z.all.filter(t=>!keep.has(t.k)),m={k:'\n'+z.z,more:true,name:plural(rest.length,'more folder','more folders'),z:z.z,v:0,n:0,c:0};
        const gone=new Set(rest.map(t=>t.k));rest.forEach(t=>{m.v+=t.v;m.n+=t.n;m.c+=t.c;m.bad=m.bad||t.bad});z.pick.push(m);
        for(const k in ls){const x=ls[k];if(!gone.has(x.t))continue;delete ls[k];const nk=x.a+'\n\n'+z.z,o=ls[nk]||(ls[nk]={k:nk,a:x.a,t:m.k,rd:0,ru:0,n:0,bad:false});o.rd+=x.rd;o.ru+=x.ru;o.n+=x.n;o.bad=o.bad||x.bad}}
      r.push(...z.pick)}
    if(re)this.pick=S.t||1;
    const top=24,y=(arr,a,b)=>arr.forEach((n,i)=>n.y=a+(i+.5)*(b-a)/arr.length),slot=(H-top*zs.length)/Math.max(1,r.length);
    y(l,top,H);let at=0;ZONES.forEach(z=>$('#z-'+z[0]).hidden=true);
    zs.forEach((z,i)=>{const h=i===zs.length-1?H-at:Math.round(top+slot*z.pick.length),e=$('#z-'+z.z);y(z.pick,at+top-3,at+h);e.hidden=false;e.style.top=at+'px';e.style.height=h+'px';at+=h});
    this.nodes={l,r};const L=new Map(l.map(n=>[n.k,n])),R=new Map(r.map(n=>[n.k,n])),old=new Map(this.links.map(x=>[x.k,x]));
    this.links=Object.values(ls).filter(x=>L.has(x.a)&&R.has(x.t)).map(x=>{const o=old.get(x.k),y1=L.get(x.a).y,y2=R.get(x.t).y;return{...x,ty1:y1,ty2:y2,y1:o?o.y1:y1,y2:o?o.y2:y2,wd:o?o.wd:0,wu:o?o.wu:0,ph:o?o.ph:Math.random()*6,run:o?o.run:Math.random()}});
    this.stops=l.filter(n=>n.stop);
    sync($('#nl'),l.map(n=>{const a=appOf(n.k);return{k:n.k,c:'node l',a:{style:`top:${n.y-17}px`,'data-app':n.k},h:`${icon(a)}<span class="t"><b>${esc(a.name)}</b><small class="num">${n.v>500?ms(n.v)+', ':''}${plural(n.n,'file','files')}</small></span>`}}),'button');
    sync($('#nr'),r.map(n=>({k:n.k,c:'node r',a:{style:`top:${n.y-17}px`,'data-place':n.more?'\n'+n.z:n.name},h:`<span class="t"><b>${esc(n.name)}</b><small class="num">${n.v>500&&n.f?ms(n.v)+', '+esc(n.f):plural(n.n,'file','files')}</small></span>`})),'button');
    $('#flowempty').hidden=l.length>0;
    const w=$('#wall'),m=S.tick.rtp;w.className=m||!S.tick.known?'':'off';put($('span',w),!S.tick.known?'Defender':m?'Real-time protection on':'Real-time protection off');
    this.dim();if(this.calm)this.frame(16)},
  dim(){const h=this.hover,on=new Set([h]);if(h)for(const l of this.links)if(l.a===h||l.t===h){on.add(l.a);on.add(l.t)}$$('.node',this.box).forEach(n=>n.classList.toggle('dim',!!h&&!on.has(n.dataset.k)))},
  frame(dt){
    const x=this.cx,W=this.w,css=getComputedStyle(document.documentElement),col=n=>css.getPropertyValue(n).trim();
    if(this.colAt!==document.documentElement.dataset.dark){this.colAt=document.documentElement.dataset.dark;this.c={dn:col('--dn'),up:col('--up'),line:col('--idle'),crit:col('--crit')}}
    const C=this.c;x.clearRect(0,0,W,this.h);
    const nw=W<830?180:212,x1=nw+8,x2=W-nw-8,mid=W/2,ease=1-Math.pow(.002,dt/1000);
    const wid=v=>v<1?0:Math.min(6,.9+Math.log10(1+v/3000)*1.05);
    const curve=(l,u)=>{ // zwei Bögen, die sich in der Mitte treffen
      const ym=(l.y1+l.y2)/2;const left=u<.5,s=left?u*2:(u-.5)*2,e=s*s*(3-2*s);
      return left?[x1+(mid-x1)*s,l.y1+(ym-l.y1)*e]:[mid+(x2-mid)*s,ym+(l.y2-ym)*e]};
    const order=[...this.links].sort((a,b)=>(a.rd+a.ru)-(b.rd+b.ru));
    for(const l of order){
      l.y1+=(l.ty1-l.y1)*ease;l.y2+=(l.ty2-l.y2)*ease;l.wd+=(wid(l.rd)-l.wd)*ease;l.wu+=(wid(l.ru)-l.wu)*ease;
      const act=l.wd+l.wu>.3;if(!this.calm)l.run=(l.run+dt/1000*(.12+.06*Math.max(l.wd,l.wu)))%1;
      const dim=this.hover&&l.a!==this.hover&&l.t!==this.hover;x.globalAlpha=dim?.12:act?1:.75;
      const stop=false,N=170,end=stop?.485:1,amp=act?2.6+Math.max(l.wd,l.wu)*.75:2.2,turns=(x2-x1)/46;
      const strand=(sg,width,color)=>{x.beginPath();for(let i=0;i<=N;i++){const u=i/N*end,[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12),o=Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k;i?x.lineTo(px,py+o):x.moveTo(px,py+o)}x.lineWidth=width;x.strokeStyle=color;x.stroke()};
      x.lineCap='round';x.lineJoin='round';
      strand(1,Math.max(1,l.wd),l.bad||stop?C.crit:l.wd>.3?C.dn:C.line);strand(-1,Math.max(1,l.wu),l.bad||stop?C.crit:l.wu>.3?C.up:C.line);
      if(act&&!stop&&!this.calm){ // Impulse zeigen die Richtung
        const pulse=(sg,wd,color,dir)=>{for(let q=0;q<3;q++){let u=(l.run+q/3)%1;if(dir<0)u=1-u;const[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12);x.beginPath();x.arc(px,py+Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k,wd/2+1.6,0,7);x.fillStyle=color;x.fill()}};
        if(l.wd>.3)pulse(1,l.wd,C.dn,-1);if(l.wu>.3)pulse(-1,l.wu,C.up,1)}
      x.globalAlpha=1}
    for(const n of this.stops||[]){x.strokeStyle=C.crit;x.lineWidth=2;x.beginPath();x.moveTo(x1,n.y);x.lineTo(mid-24,n.y);x.stroke();x.beginPath();x.moveTo(mid-24,n.y-9);x.lineTo(mid-24,n.y+9);x.lineWidth=5;x.stroke()}
  }};

const CH={l:58,x:null};
function fit(c){const r=c.getBoundingClientRect(),d=devicePixelRatio||1;if(c.width!==Math.round(r.width*d)||c.height!==Math.round(r.height*d)){c.width=Math.round(r.width*d);c.height=Math.round(r.height*d)}const x=c.getContext('2d');x.setTransform(d,0,0,d,0,0);x.clearRect(0,0,r.width,r.height);return[x,r.width,r.height]}
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function nice(m){const p=Math.pow(10,Math.floor(Math.log10(m)));return[1,2,5,10].map(k=>k*p).find(v=>v>=m)}
/* Last: Prozessor nach oben, Lesen nach unten, jede Hälfte mit eigener Skala */
function chartInit(){const c=$('#chart');c.addEventListener('mousemove',e=>{const r=c.getBoundingClientRect(),i=Math.round((e.clientX-r.left-CH.l)/(r.width-CH.l)*599)-(600-S.series.length),v=S.series[i];CH.x=e.clientX-r.left;chart();
  if(v)tip(`${ago(S.t-(S.series.length-1-i))} ago<br>Processor ${pct(v[0])}<br>Reading ${rate(v[1])}`,e.clientX,e.clientY);else tip()});c.addEventListener('mouseleave',()=>{CH.x=null;tip();chart()})}
function chart(){
  const c=$('#chart');if(!c||!c.offsetWidth)return;const[x,W,H]=fit(c),s=S.series;let u=0,d=0;for(const v of s){u=Math.max(u,v[0]);d=Math.max(d,v[1])}
  const top=Math.min(100,nice(Math.max(u,5))),bot=nice(Math.max(d,1e6)),L=CH.l,h1=(H-26)*.6,h2=(H-26)*.4,b1=8+h1,X=i=>L+(W-L)*(i+600-s.length)/599;
  x.font='12px "Segoe UI",sans-serif';x.textAlign='right';x.textBaseline='middle';x.lineWidth=1;
  for(const[t,y]of[[top+' %',b1-h1],[nf(top/2,top<10?1:0)+' %',b1-h1/2],['0',b1],[axis(bot)+'/s',b1+h2]]){x.strokeStyle=css(t==='0'?'--line':'--hair');x.beginPath();x.moveTo(L,Math.round(y)+.5);x.lineTo(W,Math.round(y)+.5);x.stroke();x.fillStyle=css('--soft');x.fillText(t,L-8,y)}
  for(const[j,sg,cl,k]of[[0,-1,css('--up'),h1/top],[1,1,css('--dn'),h2/bot]]){if(s.length<2)continue;x.beginPath();s.forEach((v,i)=>{const y=b1+sg*v[j]*k;i?x.lineTo(X(i),y):x.moveTo(X(i),y)});x.strokeStyle=cl;x.lineWidth=2;x.lineJoin='round';x.stroke();x.lineTo(X(s.length-1),b1);x.lineTo(X(0),b1);x.globalAlpha=.16;x.fillStyle=cl;x.fill();x.globalAlpha=1}
  x.fillStyle=css('--soft');x.textAlign='left';x.fillText('10 min ago',L,H-5);x.textAlign='right';x.fillText('now',W,H-5);
  if(CH.x>L){x.strokeStyle=css('--ink');x.lineWidth=1;x.beginPath();x.moveTo(CH.x,4);x.lineTo(CH.x,H-16);x.stroke()}
}

/* ---------- Schutz ---------- */
async function loadStatus(force){const r=await run('status',{on:!!force});if(r&&r!==true){S.status=r;if(S.view==='protect')views.protect()}}
open.protect=()=>{if(!$('#pbody'))$('#v-protect').innerHTML='<h1>Protection</h1><div id="pbody"></div>';loadStatus()};
const days=t=>Math.floor((S.t-t)/86400),since=t=>!t?'never':days(t)<1?ago(t)+' ago':days(t)===1?'1 day ago':ago(t)+' ago';
views.protect=()=>{
  const s=S.status,b=$('#pbody'),t=S.tick;if(!s||!b)return;
  if(!s.at)return put(b,'<p class="soft" style="margin-top:18px">Asking Windows Defender. This takes a few seconds.</p>');
  if(!s.ok)return put(b,`<div class="empty"><h2>Not available</h2>${esc(s.why)} <p style="margin-top:12px"><button class="btn" data-do="reload">Try again</button></p></div>`);
  const off=/passive|edr|not running/i.test(s.mode),c=(st,n,v,d)=>`<div class="chk"><i class="dot ${st}"></i><b>${n}</b><span class="v">${v}</span><span class="soft">${d}</span></div>`;
  const on=(v,n,d,bad='off')=>c(v?'':off?'na':bad,n,v?'On':'Off',d),opt=(m,n,d,on='On')=>c(m===1?'':'na',n,m===1?on:m===2?'Only reports':m===6?'Warns':'Off',d);
  const sa=days(s.sigTime),asr=s.asr.filter(a=>a.mode===1||a.mode===6),aud=s.asr.filter(a=>a.mode===2);
  put(b,`<div class="verdict s${t.state}"><div><h2>${esc(t.stateText)}</h2><p>${off?'The other program checks your files. Defender stays in the background, so most entries here are switched off on purpose.':t.state===0?'All important parts are running.':t.state===2?'Turn it back on in Windows Security unless you switched it off on purpose.':'The entries marked in color need your attention.'}</p></div><button class="btn" data-do="reload">Refresh</button><button class="btn pri" style="margin-left:0" data-do="security">Open Windows Security</button></div>
  <h2 class="sec">Core protection</h2><div class="checks">
  ${on(s.rtp,'Real-time protection','Checks every file and program when it is used.')}
  ${on(s.behavior,'Behavior monitoring','Watches what running programs do.','warn')}
  ${on(s.ioav,'Download check','Checks downloads and e-mail attachments.','warn')}
  ${on(s.nis,'Network inspection','Looks for known attacks in network traffic.','warn')}
  ${on(s.tamper,'Tamper protection','Prevents programs from switching Defender off.','warn')}
  ${on(s.maps>0,'Cloud protection','Asks Microsoft about files that are still unknown.','warn')}</div>
  <h2 class="sec">Definitions and scans</h2><div class="checks">
  ${c(!s.sigTime?'na':sa>=7?'off':sa>=(S.set.sigDays||3)?'warn':'','Virus definitions',since(s.sigTime),`Version ${esc(s.sig)}`)}
  ${c(s.quick&&days(s.quick)<=14||off?'':'warn','Last quick scan',since(s.quick),'Checks the places where malware usually hides. Windows does this by itself.')}
  ${c(s.full?'':'na','Last full scan',since(s.full),'Checks every file. Optional, real-time protection normally suffices.')}
  ${c('na','Processor limit for scans',s.cpuLimit?s.cpuLimit+' %':'None','Applies to scheduled scans, not to real-time protection.')}</div>
  <h2 class="sec">Additional protection</h2><p class="soft">Off by default in Windows. Useful, but can get in the way of some programs.</p><div class="checks">
  ${opt(s.pua,'Unwanted apps','Adware and bundled extras in installers.','Blocks')}
  ${opt(s.cfa,'Folder protection','Only trusted programs may change your documents. File Watch can set this up.')}
  ${opt(s.netprot,'Network protection','Blocks dangerous addresses for all programs, not just the browser.','Blocks')}
  ${c(asr.length?'':'na','Attack surface rules',asr.length?plural(asr.length,'rule','rules'):'None',`${s.asr.length?esc(s.asr.filter(a=>a.mode).map(a=>a.name+(a.mode===2?' (only reports)':'')).join(', ')):'Block typical tricks of malware, for example Office starting other programs.'}`)}</div>
  <h2 class="sec">Exclusions</h2><p class="soft">Defender does not check any of this. Every entry should be one that you know.</p>
  <div style="max-width:900px">${s.exclHidden?'<p class="hint">Windows only shows exclusions to administrators. Close Defender Watch, right-click it and choose Run as administrator.</p>':s.excl.length?s.excl.map(x=>`<div class="row" style="--c:112px 1fr auto"><span class="tag" style="justify-self:start">${{path:'Folder or file',process:'Program',extension:'File type',ip:'Address'}[x.kind]}</span><div><span class="el sel">${esc(x.value)}</span>${x.risk?`<span class="sub">${esc(x.risk)}</span>`:''}</div>${x.risk?'<span class="tag crit">Risky</span>':'<span></span>'}</div>`).join(''):'<p style="margin-top:8px">None. That is the safest state.</p>'}</div>
  <p class="soft" style="margin-top:22px">Defender ${esc(s.platform)}, engine ${esc(s.engine)}. Status read ${clock(s.at)}. Defender Watch only displays and never changes these settings.</p>`);
};

/* ---------- Zeitleiste ---------- */
const CATS=[['threat','Threats','--crit'],['block','Blocked','--up'],['setting','Settings','--warn'],['scan','Scans','--dn'],['update','Updates','--good'],['health','Condition','--soft']],CN=Object.fromEntries(CATS.map(c=>[c[0],c]));
const catI=x=>`<span class="cat" style="--cc:var(${CN[x.cat][2]})"><i></i><span>${CN[x.cat][1]}</span></span>`;
open.events=()=>{const f=S.ev;if(!$('#eq')){$('#v-events').innerHTML=`<h1>Timeline</h1><p class="soft" id="esub"></p><canvas id="lanes"></canvas><div class="bar"><input id="eq" class="field grow" type="search" placeholder="Search threat, file or program"><span class="seg" id="ecat"></span><select id="edays" class="field" aria-label="Period"><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option></select><button class="btn" data-do="minor" id="eminor"></button><button class="btn" data-do="export-events">Save as CSV</button></div><div id="erows"></div>`;
  $('#eq').oninput=e=>{f.text=e.target.value;loadEvents()};$('#edays').onchange=e=>{f.days=+e.target.value;loadEvents()};
  const c=$('#lanes'),hit=e=>{const r=c.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;let b=null,bd=12;for(const h of LN)if(Math.abs(h.y-y)<13){const d=x<h.x?h.x-x:x>h.x2?x-h.x2:0;if(d<bd){bd=d;b=h}}return b};
  c.onmousemove=e=>{const h=hit(e);c.style.cursor=h?'pointer':'';if(h)tip(`${clock(h.d.t)}<br>${esc(h.d.title)}`,e.clientX,e.clientY);else tip()};c.onmouseleave=()=>tip();c.onclick=e=>{const h=hit(e);if(h)openDrawer({ev:h.d.rec})}}
  $('#eq').value=f.text;$('#edays').value=f.days;loadEvents()};
let ldE=0;
async function loadEvents(){const n=++ldE,r=await run('events',S.ev);if(n===ldE&&r&&r!==true){S.evd=r;if(S.view==='events')drawEvents()}}
views.events=()=>lanes();
const dayName=t=>{const d=new Date(t*1000),n=new Date(S.t*1000),y=new Date(n);y.setDate(n.getDate()-1);return d.toDateString()===n.toDateString()?'Today':d.toDateString()===y.toDateString()?'Yesterday':d.toLocaleDateString('en-GB',{weekday:'long',day:'numeric',month:'long'})};
function drawEvents(){const f=S.ev,d=S.evd;if(!d)return;
  const n=k=>d.dots.filter(x=>x.cat===k).length,span={1:'the last 24 hours',7:'the last 7 days',30:'the last 30 days'}[f.days];
  put($('#esub'),`${plural(n('threat'),'threat entry','threat entries')}, ${nf(n('block'))} blocked, ${plural(n('scan'),'scan','scans')} and ${plural(n('update'),'update','updates')} in ${span}.${d.first&&S.t-d.first<f.days*86400-3*86400?` The Windows log only goes back to ${clock(d.first)}.`:''}`);
  put($('#ecat'),[['','All'],...CATS].map(([k,n])=>`<button data-cat="${k}" aria-pressed="${f.cat===k}">${n}</button>`).join(''));
  put($('#eminor'),f.minor?'Hide routine':`Show routine${d.minor?` (${nf(d.minor)})`:''}`);
  let day='';const items=[];
  for(const x of d.rows){const k=dayName(x.t);if(k!==day){day=k;items.push({k:'d'+k,c:'group',h:esc(k)})}
    items.push({k:'e'+x.rec,c:'row ev'+(x.sev>2?' bad':''),a:{role:'button',tabindex:0,'data-ev':x.rec},h:`<span class="num soft">${new Date(x.t*1000).toLocaleTimeString('en-GB',{hour:'2-digit',minute:'2-digit'})}</span>${catI(x)}<div><span class="el">${esc(x.title)}</span><span class="txt">${esc(x.text)}</span></div>${x.sev>1?`<span class="tag ${SEV[x.sev][1]}">${SEV[x.sev][0]}</span>`:'<span></span>'}`})}
  if(!items.length)items.push({k:'none',c:'empty',h:f.text||f.cat?'<h2>No matches</h2>Change the search or the filter.':'<h2>Nothing in this period</h2>Choose a longer period.'});
  else if(d.total>d.rows.length)items.push({k:'more',c:'empty',h:`${nf(d.total-d.rows.length)} more. <button class="btn sm" data-do="moreev">Show more</button>`});
  sync($('#erows'),items);lanes()}
let LN=[];
function lanes(){const c=$('#lanes'),d=S.evd;if(!c||!c.offsetWidth||!d)return;const[x,W,H]=fit(c),L=88,days=S.ev.days,t1=S.t,t0=t1-days*86400,rows=CATS,rh=(H-26)/rows.length,X=t=>L+(W-L-10)*(t-t0)/(t1-t0);LN=[];
  x.font='13px "Segoe UI",sans-serif';x.textBaseline='middle';
  rows.forEach((r,i)=>{const y=rh*i+rh/2;x.strokeStyle=css('--hair');x.lineWidth=1;x.beginPath();x.moveTo(L,Math.round(y)+.5);x.lineTo(W,Math.round(y)+.5);x.stroke();x.fillStyle=css(!S.ev.cat||S.ev.cat===r[0]?'--ink':'--soft');x.textAlign='left';x.fillText(r[1],0,y)});
  x.fillStyle=css('--soft');x.font='12px "Segoe UI",sans-serif';x.textAlign='center';
  const step=days===1?4*3600:days===7?86400:5*86400,m=new Date(t1*1000);if(days===1)m.setMinutes(0,0,0);else m.setHours(0,0,0,0);
  for(let t=m.getTime()/1000;t>t0;t-=step){const px=X(t);if(px>W-24||px<L+14)continue;x.strokeStyle=css('--hair');x.beginPath();x.moveTo(px,0);x.lineTo(px,H-22);x.stroke();const q=new Date(t*1000);x.fillText(days===1?q.getHours()+':00':q.toLocaleDateString('en-GB',{day:'numeric',month:'short'}),px,H-9)}
  for(const e of[...d.dots].sort((a,b)=>a.sev-b.sev)){const i=rows.findIndex(r=>r[0]===e.cat),y=rh*i+rh/2,p=X(e.t),r=e.sev>1?7:5,w=e.dur?Math.max(0,X(e.t)-X(e.t-e.dur)):0;x.globalAlpha=S.ev.cat&&S.ev.cat!==e.cat?.2:.85;
    x.fillStyle=css(rows[i][2]);x.strokeStyle=css('--panel');x.lineWidth=1.5;x.beginPath();x.roundRect(p-w-r,y-r,w+2*r,2*r,r);x.fill();x.stroke();LN.push({x:p-w-r,x2:p+r,y,d:e})}
  x.globalAlpha=1}

/* ---------- Geprüfte Dateien ---------- */
open.files=()=>{const f=S.files;if(!$('#cq'))$('#v-files').innerHTML=`<h1>Checked files</h1><p class="soft">What Defender checked in the last ${S.set.listMin} minutes, for which program, and how long it took.</p><div class="bar">
  <input id="cq" class="field grow" type="search" placeholder="Search file, folder, program or type"><select id="cgroup" class="field" aria-label="Group"><option value="">No grouping</option><option value="app">By program</option><option value="place">By folder</option><option value="kind">By file type</option></select>
  <button class="btn" data-do="pause" id="cpause"></button><button class="btn" data-do="export-files">Save as CSV</button></div><div id="cfilter"></div>
  <div class="grid" style="--c:minmax(230px,3fr) minmax(150px,1.3fr) minmax(90px,.8fr) 66px 86px 60px"><div class="ghead" id="chead"></div><div id="crows"></div></div>`;
  $('#cq').value=f.text;$('#cq').oninput=e=>{f.text=e.target.value;loadFiles()};$('#cgroup').value=f.group;$('#cgroup').onchange=e=>{f.group=e.target.value;loadFiles()};S.fdata=null;loadFiles()};
let ldF=0;
async function loadFiles(){const n=++ldF,r=await run('files',S.files);if(n===ldF&&r&&r!==true){S.fdata=r;if(S.view==='files')drawFiles()}}
views.files=()=>{if(!S.paused)loadFiles();else drawFiles()};
const fileCell=r=>`<div><span class="el">${esc(base(r.path)||r.path)}</span><span class="sub el path"><bdi>${esc(dir(r.path)||ZN[r.z])}</bdi></span></div>`;
function drawFiles(){
  const f=S.files,d=S.fdata;put($('#cpause'),S.paused?'Resume':'Pause');
  put($('#cfilter'),f.place||f.app?`<p style="margin-bottom:10px">Only ${esc(f.place||appOf(f.app).name)} <button class="btn sm" data-do="nofilter">Show everything</button></p>`:'');
  put($('#chead'),[['file','File'],['by','Because of'],['kind','Type'],['checks','Checks','r'],['dur','Time','r'],['last','Last','r']].map(([k,n,c])=>`<button class="${c||''}" data-sort="${k}" ${f.sort===k?'aria-sort="descending"':''}>${n}</button>`).join(''));
  if(!d)return;
  const row=r=>{const a=appOf(r.by);return{k:r.path,c:'row',a:{role:'button',tabindex:0,'data-file':r.path},h:`${fileCell(r)}<div class="two">${icon(a)}<div><span class="el">${esc(a.name)}</span>${r.est&&a.path?'<span class="sub">estimated</span>':''}</div></div><span class="el soft">${esc(r.k)}</span><span class="r num">${nf(r.checks)}</span><span class="r num">${r.dur?ms(r.dur):''}</span><span class="r num soft">${ago(r.l)}</span>`}};
  let items;
  if(f.group){const by={};for(const r of d.rows){const k=f.group==='app'?r.by:f.group==='place'?r.p:r.k;(by[k]=by[k]||[]).push(r)}const nm=g=>f.group==='app'?appOf(g.k).name:g.k;
    items=[...d.groups].sort((a,b)=>b.n-a.n||a.k.localeCompare(b.k)).flatMap(g=>{const l=by[g.k]||[];return[{k:'g'+g.k,c:'group',h:`${esc(nm(g))} <span class="soft">${plural(g.n,'file','files')}</span>`},...l.map(row),...(g.n>l.length?[{k:'m'+g.k,c:'',h:`<p style="padding:7px 8px"><button class="btn sm" data-more="${esc(g.k)}">Show all ${nf(g.n)}</button></p>`}]:[])]})}
  else items=d.rows.map(row);
  if(!d.total)items=[{k:'none',c:'empty',h:f.text||f.place||f.app?'<h2>No matches</h2>Change the search or the filter.':S.info.trace===false?'<h2>Not visible</h2>Windows only shows this to administrators.':'<h2>Nothing checked</h2>Open a program or a file, and it will appear here.'}];
  else if(!f.group&&d.total>d.rows.length)items.push({k:'more',c:'empty',h:`${nf(d.total-d.rows.length)} more. Narrow the list with the search.`});
  sync($('#crows'),items)}
function showFiles(o){S.files={text:'',group:'',sort:'last',app:'',place:'',...o};closeDrawer();$('#v-files').innerHTML='';go('files')}

/* ---------- Bremsen ---------- */
open.slow=()=>{if(!$('#sbody'))$('#v-slow').innerHTML='<h1>What slows your PC down?</h1><div class="tabs" role="tablist" id="stabs"></div><div id="sbody"></div>';S.sshown='';views.slow()};
const bar=(l,val,txt,attr)=>{const m=Math.max(1,...l.map(val));return l.map(x=>`<div class="urow" ${attr?attr(x):''}><span class="el" data-tip="${esc(x.name)}">${esc(x.show||x.name)}</span><span class="num soft">${txt(x)}</span><div class="meter"><i style="width:${(val(x)/m*98).toFixed(1)}%"></i></div></div>`).join('')||'<p class="soft" style="margin-top:8px">Nothing yet.</p>'};
views.slow=()=>{put($('#stabs'),[['now','Right now'],['exact','Precise measurement']].map(([k,n])=>`<button role="tab" data-stab="${k}" aria-selected="${S.stab===k}">${n}</button>`).join(''));
  if(S.sshown!==S.stab){S.sshown=S.stab;$('#sbody')._h=null;$('#sbody').innerHTML='';if(S.stab==='exact')loadReport()}
  if(S.stab==='now'){if(!S.paused)loadGroups()}else drawReport()};
const cost=x=>`${x.dur?ms(x.dur)+' for ':''}${plural(x.checks,'check','checks')}`;
async function loadGroups(){const r=await run('groups');if(r&&r!==true&&S.view==='slow'&&S.stab==='now'){
  put($('#sbody'),`<p class="soft" style="margin-top:14px">${plural(r.total,'file','files')} checked in the last ${r.min} minutes, sorted by checking time. Several checks can run at the same time.</p>
  <div class="cols"><div><h2>Programs</h2>${bar(r.apps.slice(0,14),x=>x.dur,cost,x=>`role="button" tabindex="0" data-app="${esc(x.key)}"`)}</div>
  <div><h2>Folders</h2>${bar(r.places.slice(0,14),x=>x.dur,cost,x=>`role="button" tabindex="0" data-place="${esc(x.key)}"`)}</div>
  <div><h2>File types</h2>${bar(r.kinds.slice(0,14),x=>x.dur,cost)}</div></div>`)}}
async function loadReport(){const r=await run('report');if(r&&r!==true){S.rep=r;if(S.view==='slow'&&S.stab==='exact')drawReport()}}
function drawReport(){const r=S.rep,b=$('#sbody'),t=S.tick;if(!r||!b)return;const m=r.report,left=t.measEnd-S.t,on=t.measuring;
  let h=`<p class="soft" style="margin-top:14px;max-width:860px">Uses the measuring tool that Microsoft ships with Defender. Use it to double-check what you see under Right now. Start it, then do exactly what feels slow.</p>`;
  if(on){const total=S.measSecs||60;h+=`<div class="prog"><i style="width:${Math.min(100,Math.max(2,100-left/total*100)).toFixed(0)}%"></i></div><p>${left>0?`Recording, ${dur(left)} left. Use your PC as usual.`:'Evaluating the recording. This can take a few minutes.'}</p>`}
  else h+=`<div class="bar"><button class="btn pri" data-meas="60">Measure for 1 minute</button><button class="btn" data-meas="300">5 minutes</button><button class="btn" data-meas="600">10 minutes</button>${m?'<span class="grow"></span><button class="btn" data-do="export-report">Save as CSV</button>':''}</div>`;
  if(r.err&&!on)h+=`<div class="preview err">${esc(r.err)}</div>`;
  if(m&&!on){const sum=m.procs.reduce((s,x)=>s+x.total,0),tx=x=>`${ms(x.total)} <span class="soft">for ${nf(x.count)}</span>`,sh=l=>l.map(x=>({...x,show:base(x.name)||x.name}));
    h+=`<h2 style="margin-top:20px">Result of ${clock(m.time)}</h2><p>${m.procs.length?`Checks took ${dur(sum/1e6)} in total during ${dur(m.secs)}. Most of it for ${esc(base(m.procs[0].name))}.`:'Defender did not check anything during the measurement.'}</p>
    <div class="cols"><div><h2>Programs</h2>${bar(sh(m.procs.slice(0,15)),x=>x.total,tx)}</div><div><h2>Files</h2>${bar(sh(m.files.slice(0,15)),x=>x.total,tx,x=>/^[A-Z]:/i.test(x.name)?`role="button" tabindex="0" data-open="${esc(x.name)}"`:'')}</div><div><h2>File types</h2>${bar(m.exts.slice(0,15),x=>x.total,tx)}</div></div>
    <div class="note">An exclusion makes these files faster, but Defender then ignores them completely. If at all, exclude a single project folder, never Downloads, Temp or a whole drive.</div>`}
  put(b,h)}

/* ---------- Warnungen ---------- */
const SEV=[['Info',''],['Notice',''],['Warning','warn'],['Critical','crit']];
async function loadAlerts(){const r=await run('alerts');if(r&&r!==true){S.alerts=r;if(S.view==='alerts')views.alerts()}}
open.alerts=()=>{if(!$('#alist'))$('#v-alerts').innerHTML='<h1>Alerts</h1><div class="bar"><span class="seg" id="asev"></span><span class="grow"></span><button class="btn" data-do="readall">Mark all as read</button><button class="btn" data-do="clearalerts">Clear list</button></div><div id="alist"></div>'};
views.alerts=()=>{
  put($('#asev'),[[-1,'All'],[2,'Warning and up']].map(([k,n])=>`<button data-sev="${k}" aria-pressed="${S.sev===k}">${n}</button>`).join(''));
  const l=S.alerts.filter(a=>a.sev>=S.sev);
  sync($('#alist'),l.length?l.map(a=>({k:a.id,c:'alert s'+a.sev,h:`<header><span class="tag ${SEV[a.sev][1]}">${SEV[a.sev][0]}</span><h2 class="${a.read?'read':''}">${esc(a.title)}</h2><time>${clock(a.last)}${a.count>1?`, ${nf(a.count)} times`:''}</time></header><p>${esc(a.text)}</p><p class="soft">${esc(a.advice)}</p><div class="acts">
   ${a.kind==='load'?'<button class="btn sm" data-go="slow">Open Slowdowns</button>':'<button class="btn sm" data-do="security">Open Windows Security</button>'}${a.kind==='excl'?'<button class="btn sm" data-go="protect">Show all exclusions</button>':''}${a.rec?`<button class="btn sm" data-ev="${a.rec}">Show details</button>`:''}${a.file?`<button class="btn sm" data-open="${esc(a.file)}">Show in Explorer</button>`:''}${a.read?'':`<button class="btn sm" data-read="${a.id}">Mark as read</button>`}</div>`})):[{k:'none',c:'empty',h:'<h2>Nothing unusual</h2>Defender Watch reports threats, new exclusions, protection that was switched off, outdated definitions and unusually high load here.'}])};

/* ---------- Verlauf ---------- */
open.usage=()=>{if(!$('#bars')){$('#v-usage').innerHTML='<h1>History</h1><div class="bar"><span class="seg" id="umeas"></span><span class="seg" id="urange"></span><span class="grow"></span><button class="btn" data-do="export-usage">Save as CSV</button></div><p class="soft" id="usub"></p><canvas id="bars"></canvas><div class="usage"><div><h2>Programs</h2><div id="uapps"></div></div><div><h2>Folders</h2><div id="uhosts"></div></div></div>';
  const c=$('#bars');c.onmousemove=e=>{const u=S.udata;if(!u)return;const r=c.getBoundingClientRect(),i=Math.floor((e.clientX-r.left-66)/(r.width-66)*u.buckets.length),b=u.buckets[i];if(b&&i>=0)tip(`${bucket(b.t,u.daily,1)}<br>Processor time ${dur(b.cpu)}<br>${plural(b.files,'check','checks')}<br>Checking time ${dur(b.dur/1e6)}`,e.clientX,e.clientY);else tip()};c.onmouseleave=()=>tip()}loadUsage()};
async function loadUsage(){
  put($('#umeas'),[['cpu','Processor time'],['files','Checks']].map(([k,n])=>`<button data-um="${k}" aria-pressed="${S.um===k}">${n}</button>`).join(''));
  put($('#urange'),[[24,'24 hours'],[168,'7 days'],[720,'30 days']].map(([k,n])=>`<button data-range="${k}" aria-pressed="${S.usage===k}">${n}</button>`).join(''));
  const u=await run('usage',{hours:S.usage});if(!u||u===true||!$('#bars'))return;S.udata=u;S.uat=S.t;const cpu=u.buckets.reduce((s,b)=>s+b.cpu,0),n=u.buckets.reduce((s,b)=>s+b.files,0);
  put($('#usub'),`${dur(cpu)} of processor time and ${plural(n,'check','checks')} in this period. Only counted while Defender Watch is running.`);
  const list=l=>bar(l.slice(0,16),x=>x.dur||x.checks,cost);put($('#uapps'),list(u.apps.map(x=>({...x,name:S.apps[x.key]?.name||(x.name.includes('\\')?base(x.name):x.name)}))));put($('#uhosts'),list(u.places));bars()}
const bucket=(t,d,l)=>{const x=new Date(t*1000);return d?x.toLocaleDateString('en-GB',l?{weekday:'long',day:'numeric',month:'long'}:{day:'numeric',month:'numeric'}):x.getHours()+':00'+(l?' to '+(x.getHours()+1)%24+':00':'')};
function bars(){const u=S.udata,c=$('#bars');if(!u||!c.offsetWidth)return;const v=b=>S.um==='cpu'?b.cpu:b.files,[x,W,H]=fit(c),n=u.buckets.length,L=66,mx=Math.max(...u.buckets.map(v)),un=S.um==='cpu'?mx>=3600?3600:mx>=60?60:1:1,top=nice(Math.max(S.um==='cpu'?1:10,mx/un))*un,k=(H-36)/top,bw=(W-L)/n,b0=H-24,w=Math.min(34,bw-3);
  x.font='12px "Segoe UI",sans-serif';x.textBaseline='middle';const lab=y=>S.um==='cpu'?nf(y/un,y/un%1?1:0)+(un===3600?' h':un===60?' min':' s'):nf(y);
  for(const y of[0,top/2,top]){const Y=Math.round(b0-y*k)+.5;x.strokeStyle=css(y?'--hair':'--line');x.beginPath();x.moveTo(L,Y);x.lineTo(W,Y);x.stroke();x.fillStyle=css('--soft');x.textAlign='right';x.fillText(y?lab(y):'0',L-8,Y)}
  u.buckets.forEach((b,i)=>{const X=L+i*bw+(bw-w)/2,h=v(b)*k;x.fillStyle=css(S.um==='cpu'?'--up':'--dn');if(h>.3)x.fillRect(X,b0-Math.max(1,h),w,Math.max(1,h));
    const st=Math.ceil(52/bw);if((n-1-i)%st===0){x.fillStyle=css('--soft');x.textAlign='center';x.fillText(i===n-1?(u.daily?'today':'now'):bucket(b.t,u.daily),Math.min(W-16,X+w/2),H-8)}})}
views.usage=()=>{if(S.t-(S.uat||0)>=20)loadUsage();else bars()};

/* ---------- Einstellungen ---------- */
open.settings=async()=>{
  const s=S.set,i=S.info,st=await run('about')||{};
  const sw=(k,t,d,on=s[k],dis)=>`<label class="set"><b>${t}</b><input type="checkbox" class="switch" data-set="${k}" ${on?'checked':''} ${dis?'disabled':''}><span class="soft">${d}</span></label>`;
  const se=(k,t,d,o)=>`<label class="set"><b>${t}</b><select class="field" data-set="${k}">${o.map(([v,n])=>`<option value="${esc(v)}" ${String(s[k])===String(v)?'selected':''}>${esc(n)}</option>`).join('')}</select><span class="soft">${d}</span></label>`;
  $('#v-settings').innerHTML=`<h1>Settings</h1><h2>General</h2>
  ${se('theme','Appearance','Automatic follows the Windows setting.',[['auto','Automatic'],['hell','Light'],['dunkel','Dark']])}
  ${sw('autostart','Start with Windows','Starts in the notification area at sign-in, without a User Account Control prompt.',st.autostart,!i.admin)}
  ${sw('tray','Keep watching when closed','The window disappears, and Defender Watch stays active next to the clock.')}
  ${se('listMin','Keep checked files for','How long a file stays in the list after the last check.',[[5,'5 minutes'],[10,'10 minutes'],[30,'30 minutes'],[60,'One hour']])}
  <h2>Alerts</h2>
  ${se('notify','Windows notifications','The list always shows every alert.',[['wichtig','Warnings and critical only'],['alles','Everything'],['aus','None']])}
  ${sw('exclWarn','Report new exclusions','Malware likes to exclude itself from checks. Changes made while Defender Watch was closed are reported at the next start.')}
  ${se('sigDays','Report old definitions after','Windows normally updates them several times a day.',[[1,'One day'],[3,'3 days'],[7,'7 days']])}
  ${se('loadCores','Report high load from',`Average over five minutes. This PC has ${nf(i.cpus||0)} cores. Scans do not count.`,[[.5,'Half a core'],[1,'1 core'],[2,'2 cores'],[4,'4 cores'],[0,'Never']])}
  <h2>Data</h2>
  ${se('keepDays','Keep history for','Only amounts per program and folder. Defender Watch sends no data anywhere.',[[7,'7 days'],[31,'31 days'],[90,'90 days'],[365,'One year']])}
  <div class="set"><b>Data folder</b><button class="btn" data-open="">Open</button><span class="soft sel">${esc(i.dataDir)}</span></div>
  <div class="set"><b>Delete history</b><button class="btn red" data-do="wipe">Delete</button><span class="soft">Removes the measured load and the last measurement. The Timeline comes from the Windows log and stays.</span></div>
  <p class="soft" style="margin-top:20px">Defender Watch ${esc(i.version)}. ${nf(st.events||0)} events since the start, ${nf(st.lost||0)} skipped. Keys: 1 to 8 switch sections, Space pauses the display, Ctrl+F searches.</p>`;
};
function theme(){const t=S.set.theme,d=t==='dunkel'||t!=='hell'&&matchMedia('(prefers-color-scheme:dark)').matches;if(d)document.documentElement.dataset.dark='1';else delete document.documentElement.dataset.dark;if(native())window.dwCall(0,'ui.dark',String(d))}
matchMedia('(prefers-color-scheme:dark)').addEventListener('change',()=>{theme();draw()});

/* ---------- Einzelheiten ---------- */
function closeDrawer(){S.drawer=null;$('#drawer').hidden=true}
async function openDrawer(d){S.drawer=d;$('#drawer')._h=null;
  if(d.ev){const r=await run('event',{id:+d.ev});if(S.drawer!==d)return;if(!r)return closeDrawer();d.e=r}
  await feed();$('#drawer').scrollTop=0}
async function feed(){const d=S.drawer;if(!d)return;if(d.ev)return drawer();
  const r=await run('files',d.file?{text:d.file,limit:20}:{app:d.app,limit:60});if(S.drawer!==d||!r||r===true)return;d.rows=d.file?r.rows.filter(x=>x.path===d.file):r.rows;d.total=r.total;drawer()}
function drawer(){
  const d=S.drawer,b=$('#drawer');if(!d||!d.rows&&!d.e)return;b.hidden=false;let h='';const close='<button class="btn sm" data-do="close">Close</button>';
  if(d.e){const e=d.e;h=`<header><h2>${esc(e.title)}</h2>${close}</header>${catI(e)} ${e.sev>1?`<span class="tag ${SEV[e.sev][1]}">${SEV[e.sev][0]}</span>`:''}<p style="margin-top:10px" class="sel">${esc(e.text)}</p>
    <dl><dt>Time</dt><dd>${clockS(e.t)}</dd>${e.app?`<dt>Program</dt><dd>${esc(e.app)}</dd>`:''}${e.file?`<dt>File</dt><dd>${esc(e.file)}</dd>`:''}${e.dur?`<dt>Duration</dt><dd>${dur(e.dur)}</dd>`:''}<dt>Event number</dt><dd>${e.code}</dd></dl>
    <div class="acts">${e.cat==='threat'||e.cat==='block'||e.cat==='setting'?'<button class="btn" data-do="security">Open Windows Security</button>':''}${e.file?`<button class="btn" data-open="${esc(e.file)}">Show file in Explorer</button>`:''}${e.threat?`<button class="btn" data-copy="${esc(e.threat)}">Copy threat name</button>`:''}</div>
    ${e.data&&e.data.length?`<h3>Original data from the Windows log</h3><dl>${e.data.map(x=>`<dt>${esc(x.k)}</dt><dd>${esc(x.v)}</dd>`).join('')}</dl>`:''}`}
  else if(d.file){const r=d.rows[0],p=d.file;h=`<header><h2>${esc(base(p)||p)}</h2>${close}</header><dl><dt>Folder</dt><dd>${esc(dir(p)||p)}</dd>${r?`<dt>Type</dt><dd>${esc(r.k)}</dd><dt>Belongs to</dt><dd>${esc(ZN[r.z])}</dd><dt>Checks</dt><dd>${nf(r.checks)}, last ${ago(r.l)} ago</dd><dt>Checking time</dt><dd>${ms(r.dur)}</dd><dt>${r.est?'Probably because of':'Because of'}</dt><dd>${esc(appOf(r.by).name)}</dd>`:'<dt>Checks</dt><dd>none recently</dd>'}</dl>
    <div class="acts">${/^[A-Z]:\\/i.test(p)?`<button class="btn" data-open="${esc(p)}">Show file in Explorer</button>`:''}${r?`<button class="btn" data-place="${esc(r.p)}">All checked files in ${esc(r.p)}</button><button class="btn" data-more="${esc(r.by)}">All checks because of ${esc(appOf(r.by).name)}</button>`:''}<button class="btn" data-copy="${esc(p)}">Copy path</button></div>`}
  else{const a=appOf(d.app);h=`<header>${icon(a)}<h2>${esc(a.name)}</h2>${close}</header>${a.path?sig(a):''}<dl>${a.path?`<dt>Publisher</dt><dd>${esc(a.company||'not stated')}</dd><dt>File</dt><dd>${esc(a.path)}</dd>`:''}<dt>Checks caused</dt><dd class="num">${nf(a.files||0)} since the start</dd><dt>Checking time</dt><dd class="num">${ms(a.dur||0)}</dd></dl>
    <p class="soft">Checks per second, last minute</p>${spark(a.spark,364,44)}<p class="soft" style="margin-top:8px">${a.path?'Defender checked these files because this program used them.':d.app==='#scan'?'Files that Defender opened during a scan without another program having used them.':'Files that Defender opened without another program having used them right before, for example during maintenance.'}</p>
    <div class="acts">${a.path?`<button class="btn" data-open="${esc(a.path)}">Show program in Explorer</button>`:''}${d.total?`<button class="btn" data-more="${esc(d.app)}">Show all checked files</button>`:''}</div>
    <h3>${plural(d.total,'file','files')} recently</h3>${d.rows.slice(0,40).map(r=>`<div class="row" role="button" tabindex="0" data-file="${esc(r.path)}" style="--c:1fr auto">${fileCell(r)}<span class="num soft">${ago(r.l)}</span></div>`).join('')}`}
  if(b._h!==h){const y=b.scrollTop;b.innerHTML=h;b._h=h;b.scrollTop=y}
}

const SIG=[['Signature unchecked',''],['Valid signature','good'],['Unsigned','warn'],['Invalid signature','crit']];
const sig=a=>`<span class="tag ${SIG[a.signed][1]}">${a.path?SIG[a.signed][0]:'Windows'}</span>`;
function spark(v,w=110,h=26){const m=Math.max(...v,1),n=v.length;if(n<2||m<2)return`<svg width="${w}" height="${h}" aria-hidden="true"><path d="M0 ${h-1}H${w}" stroke="var(--hair)" stroke-width="2"/></svg>`;
  return`<svg width="${w}" height="${h}" aria-hidden="true"><polyline fill="none" stroke="var(--soft)" stroke-width="1.5" points="${v.map((y,i)=>((i+60-n)*w/59).toFixed(1)+','+(h-2-y/m*(h-4)).toFixed(1)).join(' ')}"/></svg>`}

/* ---------- Hinweise ---------- */
function toast(t,c='',act){const e=document.createElement('div');e.className='toast '+c;e.innerHTML=`<span>${esc(t)}</span>${act?`<button>${esc(act[0])}</button>`:''}`;if(act)$('button',e).onclick=()=>{e.remove();act[1]()};$('#toasts').append(e);setTimeout(()=>e.remove(),c==='err'?9000:6500)}
function tip(h,x,y){const t=$('#tip');if(!h){t.hidden=true;return}t.innerHTML=h;t.hidden=false;const r=t.getBoundingClientRect();t.style.left=Math.min(innerWidth-r.width-8,x+14)+'px';t.style.top=Math.min(innerHeight-r.height-8,y+16)+'px'}
function ask(title,text,ok,cls='pri'){return new Promise(res=>{const d=$('#dialog');d.innerHTML=`<h2>${esc(title)}</h2><p>${esc(text)}</p><div class="acts"><button class="btn" value="">Cancel</button><button class="btn ${cls}" value="1">${esc(ok)}</button></div>`;d.onclose=()=>res(d.returnValue==='1');d.returnValue='';$$('button',d).forEach(b=>b.onclick=()=>d.close(b.value));d.showModal()})}

/* ---------- Aktionen ---------- */
const saved=f=>f&&toast('Saved: '+f,'',['Show',()=>run('open',{path:f})]);
const DO={pause(){S.paused=!S.paused;banner();draw()},hidewarn(){S.hideWarn=true;banner()},close:closeDrawer,security(){run('security')},
  async reload(){toast('Asking Windows Defender.');await loadStatus(true)},minor(){S.ev.minor=!S.ev.minor;loadEvents()},moreev(){S.ev.limit+=700;loadEvents()},nofilter(){S.files.place=S.files.app='';loadFiles()},
  async 'export-files'(){saved(await run('export',{...S.files,kind:'files'}))},async 'export-usage'(){saved(await run('export',{kind:'usage',hours:S.usage}))},async 'export-events'(){saved(await run('export',{...S.ev,kind:'events'}))},async 'export-report'(){saved(await run('export',{kind:'report'}))},
  readall(){run('alerts.read',{})},async clearalerts(){if(await ask('Clear the list?','All alerts will be deleted. The Timeline stays.','Clear','red'))run('alerts.clear')},
  async wipe(){if(await ask('Delete history?','The measured load and the last measurement will be deleted. This cannot be undone.','Delete','red'))await run('wipe',{},'History deleted.')}};
document.addEventListener('click',async e=>{
  const t=e.target.closest('button,[role=button]');if(!t||t.closest('dialog')||t.closest('.toast'))return;const d=t.dataset;
  if(d.do)return DO[d.do]&&DO[d.do]();
  if(d.go)return go(d.go);
  if(d.ev)return openDrawer({ev:d.ev});
  if(d.meas){S.measSecs=+d.meas;if(await run('measure',{secs:+d.meas})!==null){S.tick.measuring=true;S.tick.measEnd=S.t+ +d.meas;drawReport()}return}
  if(d.copy){navigator.clipboard?navigator.clipboard.writeText(d.copy).then(()=>toast('Copied.'),()=>copyOld(d.copy)):copyOld(d.copy);return}
  if('open'in d)return run('open',{path:d.open});
  if(d.stab){S.stab=d.stab;return views.slow()}
  if('cat'in d){S.ev.cat=d.cat;return loadEvents()}
  if(d.read)return run('alerts.read',{id:+d.read});
  if(d.sev){S.sev=+d.sev;return views.alerts()}
  if(d.range){S.usage=+d.range;return loadUsage()}
  if(d.um){S.um=d.um;return loadUsage()}
  if(d.sort){S.files.sort=S.files.sort===d.sort?'last':d.sort;return loadFiles()}
  if(d.more){const g=S.drawer?'app':S.files.group;return g==='kind'?showFiles({text:d.more}):showFiles({[g]:d.more})}
  if(d.place)return d.place[0]==='\n'?showFiles({group:'place'}):showFiles({place:d.place});
  if(d.app)return openDrawer({app:d.app});
  if(d.file)return openDrawer({file:d.file});
});
function copyOld(t){const a=document.createElement('textarea');a.value=t;document.body.append(a);a.select();const ok=document.execCommand('copy');a.remove();toast(ok?'Copied.':'Copying is not possible.',ok?'':'err')}
document.addEventListener('change',async e=>{const t=e.target,k=t.dataset.set;if(!k)return;const v=t.type==='checkbox'?t.checked:['theme','notify'].includes(k)?t.value:+t.value;
  if(k==='autostart'){if(await run('autostart',{on:v},v?'Defender Watch will start with Windows.':'Autostart removed.')===null)t.checked=!v;return}
  const r=await run('settings',{settings:{[k]:v}});if(r&&r!==true){S.set=r;theme();if(k==='listMin')$('#v-files').innerHTML=''}else if(t.type==='checkbox')t.checked=!v});
document.addEventListener('keydown',e=>{const f=/INPUT|SELECT|TEXTAREA/.test(e.target.tagName);
  if(e.key==='Escape')return closeDrawer();
  if((e.ctrlKey||e.metaKey)&&e.key==='f'){e.preventDefault();const q=$('#v-'+S.view+' input[type=search]');if(q)q.focus();else{go('files');$('#cq').focus()}return}
  if((e.key==='Enter'||e.key===' ')&&e.target.getAttribute('role')==='button'){e.preventDefault();return e.target.click()}
  if(f||e.ctrlKey||e.altKey||$('#dialog').open)return;
  if(e.key>='1'&&e.key<='8')return go(NAV[e.key-1][0]);
  if(e.key===' '&&e.target.tagName!=='BUTTON'){e.preventDefault();DO.pause()}});
document.addEventListener('mouseover',e=>{const t=e.target.closest('[data-tip]');if(t&&t.dataset.tip)tip(esc(t.dataset.tip),e.clientX,e.clientY);else if(!e.target.closest('canvas'))tip()});

/* ---------- Takt ---------- */
function draw(){if(views[S.view])views[S.view]();if(S.drawer)feed()}
let aRev=-1,eRev=-1,sRev=-1,wasM=false;
window.__tick=t=>{
  S.series.push([t.cpu,t.rd]);if(S.series.length>600)S.series.shift();
  const al=t.alertRev!==aRev,ev=t.evRev!==eRev,st=t.statRev!==sRev,md=wasM&&!t.measuring;aRev=t.alertRev;eRev=t.evRev;sRev=t.statRev;wasM=t.measuring;S.t=t.t;
  const l=t.links,a=t.apps;delete t.links;delete t.apps;S.tick=t;if(t.lost)S.lostAt=t.t;
  if(!S.paused||!Object.keys(S.apps).length){S.links=l;S.apps=Object.fromEntries(a.map(x=>[x.key,x]))}
  nav();banner();loadIcons();
  if(al)loadAlerts();if(ev){if(S.view==='events')loadEvents();loadLast()}if(st)loadStatus();
  if(md){loadReport();toast('The measurement is finished.','',['Show',()=>{S.stab='exact';go('slow')}])}
  if(t.t%30===0&&S.view==='live')loadLast();
  if(!S.paused)draw();
};
window.addEventListener('resize',()=>{if(S.view==='live')chart();if(S.view==='usage')bars();if(S.view==='events')lanes()});
(async()=>{
  const i=await run('init')||{};S.info=i===true?{}:i;S.set=S.info.settings||{};S.series=S.info.series||[];S.t=Math.floor(Date.now()/1000);theme();go('live');
  if(!native()){const p=async()=>{try{const r=await fetch('/tick');const t=await r.json();if(t.t!==S.t)window.__tick(t)}catch{}};setInterval(p,1000);p()}
})();

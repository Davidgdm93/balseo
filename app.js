'use strict';
/* ---------- Constantes ---------- */
const VERSION='2.8.0';
const AIRPORTS={MAD:'Madrid',VLC:'Valencia',SDR:'Santander',BIO:'Bilbao',BCN:'Barcelona',ALC:'Alicante',AGP:'Málaga',SVQ:'Sevilla',OVD:'Asturias',LCG:'A Coruña',VGO:'Vigo',SCQ:'Santiago',GRX:'Granada',ZAZ:'Zaragoza',LEI:'Almería',XRY:'Jerez',PMI:'Palma',IBZ:'Ibiza',MAH:'Menorca',LPA:'Gran Canaria',TFN:'Tenerife Norte',TFS:'Tenerife Sur',ACE:'Lanzarote',FUE:'Fuerteventura'};
const HS=['MAD','VLC','BCN','ALC','SVQ','AGP','ZAZ'];
const AIRLINES={UX:'Air Europa',IB:'Iberia',YW:'Air Nostrum',I2:'Iberia Express',VY:'Vueling',V7:'Volotea',FR:'Ryanair',NT:'Binter',W4:'Wizz Air'};
const ACLS={UX:'a-ux',IB:'a-ib',YW:'a-ib',I2:'a-ib',V7:'a-v7',VY:'a-vy'};
const PAIRS=[['MAD','VLC'],['MAD','SDR'],['VLC','SDR'],['VLC','BIO'],['MAD','BIO']],MAIN=2;
const WD=['Domingo','Lunes','Martes','Miércoles','Jueves','Viernes','Sábado'];
const MONTHS=['Enero','Febrero','Marzo','Abril','Mayo','Junio','Julio','Agosto','Septiembre','Octubre','Noviembre','Diciembre'];
const TYPES={vuelo:'Vuelo',libre:'Libre',sa:'Sin actividad',imaginaria:'Imaginaria',curso:'Curso',otro:'Otro'};
const KIND={vuelo:'fly',libre:'off',sa:'sa'};
const PREFS={airlines:Object.keys(AIRLINES),bufferUX:60,bufferOther:90,calzos:30,firma:70,home:'VLC',base:'MAD'};

/* ---------- Utilidades ---------- */
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pad=n=>String(n).padStart(2,'0');
const iso=d=>`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}`;
const toMin=t=>{const m=/^(\d{1,2}):(\d{2})/.exec(t||'');return m?+m[1]*60+ +m[2]:null};
const hm=m=>{m=((m%1440)+1440)%1440;return pad(Math.floor(m/60))+':'+pad(m%60)};
const dur=m=>m<60?`${m} min`:`${Math.floor(m/60)} h ${pad(m%60)}`;
const isLeg=d=>d&&d.type==='vuelo'&&d.from&&d.to&&toMin(d.dep)!=null&&toMin(d.arr)!=null;
const legMin=l=>{const a=toMin(l.arr),d=toMin(l.dep);return a<d?a+1440-d:a-d};
const when=s=>{const d=new Date(s||'');return isNaN(d)?'':`${d.getDate()} ${MONTHS[d.getMonth()].slice(0,3).toLowerCase()}, ${pad(d.getHours())}:${pad(d.getMinutes())}`};
const store={get(k,f){try{const v=localStorage.getItem('balseo.'+k);return v==null?f:JSON.parse(v)}catch(e){return f}},set(k,v){try{localStorage.setItem('balseo.'+k,JSON.stringify(v));return true}catch(e){return false}},del(k){try{localStorage.removeItem('balseo.'+k)}catch(e){}}};
const standalone=navigator.standalone===true||matchMedia('(display-mode: standalone)').matches;

/* ---------- Clave y cifrado (ECDH P-256 + AES-GCM) ----------
   La clave privada se crea en el móvil y nunca se publica. */
const b64=u=>btoa(String.fromCharCode(...u)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const PUB='BALSEO-PUBLICO-',SEC='BALSEO-CLAVE-';
const EC={name:'ECDH',namedCurve:'P-256'};
async function newKey(){
  const k=await crypto.subtle.generateKey(EC,true,['deriveBits']),j=await crypto.subtle.exportKey('jwk',k.privateKey);
  return {d:j.d,x:j.x,y:j.y};
}
const pubCode=k=>PUB+k.x+'.'+k.y,secCode=k=>SEC+k.d+'.'+k.x+'.'+k.y;
async function readSecret(t){
  t=String(t||'').replace(/\s+/g,'');const i=t.indexOf(SEC);
  if(i<0)throw 0;
  const [d,x,y]=t.slice(i+SEC.length).split('.');const k={d,x,y};
  await importKey(k);return k;
}
const importKey=k=>crypto.subtle.importKey('jwk',{kty:'EC',crv:'P-256',ext:true,key_ops:['deriveBits'],...k},EC,false,['deriveBits']);
async function decrypt(box,k){
  const priv=await importKey(k),epk=await crypto.subtle.importKey('raw',unb64(box.epk),EC,false,[]);
  const bits=await crypto.subtle.deriveBits({name:'ECDH',public:epk},priv,256);
  const hk=await crypto.subtle.importKey('raw',bits,'HKDF',false,['deriveKey']);
  const aes=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:unb64(box.epk),info:new TextEncoder().encode('balseo-v1')},hk,{name:'AES-GCM',length:256},false,['decrypt']);
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(box.iv)},aes,unb64(box.ct))));
}

/* ---------- Estado ---------- */
let today=new Date();
let key=store.get('key',null);
let flightsDoc=store.get('flights',null),box=store.get('box',null),pub=null;
let state={},local={};
const ui={profile:store.get('profile','p1')==='p2'?'p2':'p1',view:'home',month:new Date(today.getFullYear(),today.getMonth(),1),sel:iso(today),route:null,pairDir:{},flip:null,copied:'',codeEdit:null,loading:false,netErr:false,lastTry:0,keyMsg:'',locked:'',paste:false,anyway:false};

/* Lo publicado manda; encima van los cambios hechos en este móvil. */
function compose(){
  const p=(pub&&pub.profiles&&pub.profiles[ui.profile])||{};
  local=store.get('local.'+ui.profile,{});local.prefs=local.prefs||{};delete local.hidden;local.codes=local.codes||{};
  const prefs={...PREFS,...(p.prefs||{}),...local.prefs},known=Object.keys(AIRLINES),a=(prefs.airlines||[]).filter(x=>known.includes(x));
  prefs.airlines=[...a,...known.filter(x=>!a.includes(x))];
  state={name:nameOf(ui.profile),duties:p.duties||{},extras:p.extras||{},trips:p.viajes||{},prefs};
}
const nameOf=pid=>store.get('local.'+pid,{}).name||(pub&&pub.profiles&&pub.profiles[pid]&&pub.profiles[pid].name)||(pid==='p2'?'Azafata':'Piloto');
const nice=s=>s===s.toUpperCase()?s.toLowerCase().replace(/(^|\s)\S/g,c=>c.toUpperCase()):s;
const saveLocal=()=>store.set('local.'+ui.profile,local);
function setPref(k,v){local.prefs[k]=v;state.prefs[k]=v;saveLocal()}
const legKey=(date,l)=>[date,l.from,l.to,l.dep].join('|');
const codeOf=(date,l)=>local.codes[legKey(date,l)]||l.code||'';

/* ---------- Roster ---------- */
const dayDuties=date=>[...(state.duties[date]||[])].sort((a,b)=>(toMin(a.dep)??-1)-(toMin(b.dep)??-1));
function dayInfo(date){const ds=dayDuties(date),legs=ds.filter(isLeg);return {ds,legs,last:legs[legs.length-1]||null}}
function pickRoute(){
  const {last}=dayInfo(ui.sel),p=state.prefs;
  if(last)ui.route=last.to!==p.home?{from:last.to,to:p.home}:{from:p.home,to:p.base};
  else if(!ui.route||!PAIRS.some(x=>x.includes(ui.route.from)&&x.includes(ui.route.to)))ui.route={from:p.base,to:p.home};
}
/* Viajes personales: {"AAAA-MM-DD":"SDR"}. Se suman a lo que ponga el roster ese día */
const tripOf=date=>state.trips[date]||'';
/* Clases u otros extras: el nombre y el horario vienen en los datos cifrados */
const extraOf=date=>{const x=state.extras[date];return x&&pub&&pub.labels?pub.labels[x]||null:null};
function dayMeta(date){
  const {ds,legs}=dayInfo(date),ex=extraOf(date),base=state.prefs.base;
  if(ex&&!legs.length&&(!ds.length||ds[0].type==='libre'))return {k:'pm',l:'LI',sub:ex.name,ex};
  if(!ds.length)return null;
  if(legs.length){const st=[];
    legs.forEach(x=>[x.from,x.to].forEach(a=>{if(a!==base&&!st.includes(a))st.push(a)}));
    const vis=legs.filter(x=>x.to!==base).length;
    return {k:'fly',l:legs.length>=3&&st.length>1?st.slice(0,2).join(' '):(st.length===1&&vis>=2?st[0]+' '+st[0]:(st[0]||legs[0].to))}}
  const d=ds[0],c=String(d.code||'');
  if(d.type==='otro'&&/^\s*(layover|llegada)\b|\ben\s+[A-Z]{3}\b/i.test(c))return {k:'fly',l:(c.match(/\b[A-Z]{3}\b/g)||[]).find(x=>x!==base)||'✈'};
  if(d.type==='otro')return {k:'oth',l:(c.trim().split(/\s+/)[0]||'···').slice(0,3).toUpperCase()};
  if(d.type==='sa'&&/^\s*RV\b/i.test(c))return {k:'rv',l:'RV'};
  return {k:KIND[d.type]||'oth',l:{libre:'LI',sa:'SA',imaginaria:'IMG',curso:'CUR',vuelo:'✈'}[d.type]||'···'};
}
/* Bruto de cada día del piloto. Los importes se pegan en Ajustes y se guardan solo en este móvil: nunca van en los datos publicados, que se abren con la clave compartida */
const PAYC='BALSEO-IMPORTES-',PAYK=['hv','nf','dieta','curso','vac','imag'];
function readPay(t){
  t=String(t||'').replace(/\s+/g,'');const i=t.indexOf(PAYC);if(i<0)return null;
  const v=t.slice(i+PAYC.length).split('/').map(x=>x===''?NaN:+x);
  return v.length===PAYK.length&&v.every(x=>isFinite(x)&&x>=0)?Object.fromEntries(PAYK.map((k,n)=>[k,v[n]])):null;
}
function dayPay(date){
  const {ds,legs}=dayInfo(date),R=ui.profile==='p1'?store.get('importes',null):null;if(!R||!ds.length)return null;
  if(!legs.length){const d=ds[0],v=d.type==='curso'?R.curso:d.type==='imaginaria'?R.imag:d.type==='otro'&&/^\s*VA\b/i.test(d.code||'')?R.vac:0;return v||null}
  let b=0,n=0;legTimes(legs).forEach(([a,z],i)=>{if(legs[i].dh)return;b+=z-a;for(const [x,y] of [[0,360],[1320,1800],[2760,3240]])n+=Math.max(0,Math.min(z,y)-Math.max(a,x))}); /* nocturno: de 22:00 a 6:00 */
  return (b+n*(R.nf-1))/60*R.hv+R.dieta;
}
function renderCal(){
  const y=ui.month.getFullYear(),mo=ui.month.getMonth(),pre=`${y}-${pad(mo+1)}-`,t=iso(today);
  $('#mTitle').innerHTML=`${MONTHS[mo]} <span>${y}</span>`;
  const first=(new Date(y,mo,1).getDay()+6)%7,n=new Date(y,mo+1,0).getDate();
  let h=['L','M','X','J','V','S','D'].map(d=>`<div class="dow">${d}</div>`).join('')+'<div class="day blank"></div>'.repeat(first);
  /* los días seguidos del mismo tipo forman un solo bloque dentro de la semana */
  const M=[];for(let d=1;d<=n;d++)M[d]=dayMeta(pre+pad(d));
  const grp=x=>x?x.k:'',seen=new Set();
  for(let d=1;d<=n;d++){
    const k=pre+pad(d),mt=M[d],tr=tripOf(k),col=(first+d-1)%7,g=grp(mt);if(mt)seen.add(mt.k);
    const a=!g||!col||grp(M[d-1])!==g,z=!g||col===6||grp(M[d+1])!==g;
    h+=`<button type="button" class="day${mt?' k-'+mt.k:''}${a?' a':''}${z?' z':''}${k===t?' today':''}${k===ui.sel?' sel':''}${tr?' trip':''}" data-day="${k}" aria-pressed="${k===ui.sel}" aria-label="${d} de ${MONTHS[mo]}${mt?', '+esc(mt.l):''}${mt&&mt.sub?', '+esc(mt.sub):''}${tr?', viaje a '+esc(AIRPORTS[tr]||tr):''}"><span class="n">${d}</span>${tr?`<span class="tr">${esc(tr)}</span>`:''}${mt?`<span class="l${mt.l.includes(' ')?' two':''}">${esc(mt.l).replace(' ','<br>')}</span>`:''}${mt&&mt.sub?`<span class="sub">${esc(mt.sub)}</span>`:''}</button>`;
  }
  $('#cal').className='cal';$('#cal').innerHTML=h;
  let tm=0,dm=0;
  Object.keys(state.duties).forEach(k=>{if(k.startsWith(pre))state.duties[k].forEach(l=>{if(isLeg(l)&&!l.dh){tm+=legMin(l);if(k===ui.sel)dm+=legMin(l)}})});
  const f=m=>`${Math.floor(m/60)}:${pad(m%60)}`,pay=dayPay(ui.sel);
  $('#tBlock').innerHTML=(ui.sel.startsWith(pre)?`<span>Block día ${+ui.sel.slice(8)}: <b>${dm?f(dm):'–'}</b>${pay!=null?` <span class="pay">(${Math.round(pay)} €)</span>`:''}</span>`:'<span></span>')+(tm?`<span>Total del mes: <b>${f(tm)}</b></span>`:'');
  const L=[['fly','Vuelo'],['off','Libre']];
  if(pub&&pub.labels)Object.values(pub.labels).forEach(x=>{if(ui.profile==='p1')L.push(['pm',x.name])});
  L.push(['sa','SA'],['rv','Reserva'],['oth','Otros']);
  const T=[...new Set(Object.keys(state.trips).filter(k=>k.startsWith(pre)).map(tripOf))].filter(Boolean);
  $('#legend').innerHTML=L.filter(([k])=>seen.has(k)).map(([k,t])=>`<span><i class="sw k-${k}"></i>${esc(t)}</span>`).join('')+T.map(c=>`<span><b class="trk">${esc(c)}</b></span>`).join('');
}
function legCode(date,l){
  const id=legKey(date,l),c=codeOf(date,l);
  if(ui.codeEdit===id)return `<span class="lc"><input id="legCode" maxlength="8" placeholder="Nº" autocapitalize="characters" autocomplete="off" aria-label="Número de vuelo"><button class="mini" type="button" data-savecode="${esc(id)}">OK</button></span>`;
  if(!c)return `<span class="lc"><button class="mini" type="button" data-addcode="${esc(id)}">+ Nº</button></span>`;
  const ok=ui.copied===id;
  return `<span class="lc"><button class="lcode${ok?' done':''}" type="button" data-copyleg="${esc(id)}" data-code="${esc(c)}" aria-label="Copiar ${esc(c)}">${ok?'Copiado':esc(c)}</button></span>`;
}
/* Los rosters guardan todas las horas en hora de Madrid, también las de fuera. LT es siempre la de Madrid; si el aeropuerto tiene otra, va debajo en verde y entre paréntesis. +1 y -1: día siguiente o anterior al del roster */
const ZONES={'Europe/Lisbon':'LIS OPO FAO','Atlantic/Madeira':'FNC','Europe/London':'LHR LGW STN LTN MAN EDI BHX BRS','Europe/Dublin':'DUB','Atlantic/Canary':'LPA TFN TFS ACE FUE SPC GMZ VDE','Africa/Casablanca':'RAK CMN TNG FEZ AGA','Europe/Athens':'ATH SKG','Europe/Istanbul':'IST SAW','Europe/Bucharest':'OTP','Asia/Jerusalem':'TLV','Africa/Algiers':'ALG','Africa/Tunis':'TUN','Africa/Dakar':'DSS','Africa/Malabo':'SSG','Africa/Johannesburg':'JNB',
  'America/Havana':'HAV','America/Cancun':'CUN','America/Santo_Domingo':'PUJ SDQ','America/Puerto_Rico':'SJU','America/New_York':'MIA JFK EWR','America/Panama':'PTY','America/Bogota':'BOG MDE CTG CLO','America/Lima':'LIM','America/Guayaquil':'UIO GYE','America/Caracas':'CCS','America/La_Paz':'VVI','America/Tegucigalpa':'SAP XPL','America/Guatemala':'GUA','America/El_Salvador':'SAL','America/Costa_Rica':'SJO','America/Bahia':'SSA','America/Sao_Paulo':'GRU GIG','America/Argentina/Buenos_Aires':'EZE','America/Argentina/Cordoba':'COR','America/Asuncion':'ASU','America/Montevideo':'MVD','America/Santiago':'SCL'};
const TZ={};Object.keys(ZONES).forEach(z=>ZONES[z].split(' ').forEach(a=>{TZ[a]=z}));
const zoned=(ms,z)=>{const p={};new Intl.DateTimeFormat('en-GB',{timeZone:z,hourCycle:'h23',year:'numeric',month:'numeric',day:'numeric',hour:'numeric',minute:'numeric'}).formatToParts(new Date(ms)).forEach(x=>{p[x.type]=+x.value});return p};
/* hora de Madrid (fecha, minutos desde las 0:00) convertida a la de otro aeropuerto */
function localAt(date,min,ap){const [y,m,d]=date.split('-').map(Number),w=Date.UTC(y,m-1,d,0,min);let t=w;
  for(let i=0;i<2;i++){const q=zoned(t,'Europe/Madrid');t+=w-Date.UTC(q.year,q.month-1,q.day,q.hour,q.minute)}
  const q=zoned(t,TZ[ap]);return pad(q.hour)+':'+pad(q.minute)+mark(Math.round((Date.UTC(q.year,q.month-1,q.day)-Date.UTC(y,m-1,d))/864e5))}
const mark=n=>n?`<sup>${n>0?'+':'−'}${Math.abs(n)}</sup>`:'';
const mad=min=>hm(min)+mark(Math.floor(min/1440));
const there=(date,min,ap)=>TZ[ap]?`<i class="loc">(${localAt(date,min,ap)})</i>`:'';
/* minutos de salida y llegada de cada salto, contando los que pasan de medianoche */
function legTimes(legs){let p=0;return legs.map(l=>{let a=toMin(l.dep),b=toMin(l.arr);while(a<p)a+=1440;while(b<a)b+=1440;p=b;return [a,b]})}
function renderDay(){
  const date=ui.sel,d=new Date(date+'T12:00'),{ds,legs}=dayInfo(date),mt=dayMeta(date),P=state.prefs,tt=legTimes(legs),LT='<i class="lt">LT</i>',first=legs[0],end=legs[legs.length-1],pm=legs.length?tt[0][0]-P.firma:0,cm=legs.length?tt[tt.length-1][1]+ +P.calzos:0;
  let b='';
  if(legs.length)b=`<ol class="legs">${legs.map((l,i)=>`<li><span class="r">${esc(l.from)} → ${esc(l.to)}${legCode(date,l)}</span><span class="h"><span>${mad(tt[i][0])}${there(date,tt[i][0],l.from)}</span><span>–</span><span>${mad(tt[i][1])}${there(date,tt[i][1],l.to)}</span>${LT}</span><span class="d">${(m=>m<60?m+'m':Math.floor(m/60)+'h'+pad(m%60))(legMin(l))}</span></li>`).join('')}</ol>`;
  else if(mt&&mt.k==='pm')b=`<div class="others"><span>Libre</span><span class="pmn">${esc(mt.ex.name)}${mt.ex.hours?' de '+esc(mt.ex.hours)+LT:''}</span></div>`;
  else if(ds.length)b=`<div class="others">${ds.map(x=>`<span>${esc(x.type==='otro'?(x.code||'Otro'):x.type==='sa'&&/^\s*RV\b/i.test(x.code||'')?'Reserva (RV)':(TYPES[x.type]||'Otro')+(x.type==='curso'&&x.code?' '+x.code:''))}${x.dep?` · ${esc(x.dep)}${x.arr?'–'+esc(x.arr)+mark(toMin(x.arr)<toMin(x.dep)?1:0):''}${LT}`:''}</span>`).join('')}</div>`;
  else b=`<p class="muted">${pub?'Nada apuntado este día.':'Los rosters aparecerán aquí cuando actives tu clave.'}</p>`;
  const tr=tripOf(date);if(tr)b=(ds.length||mt?b:'')+`<p class="trn">En ${esc(AIRPORTS[tr]||tr)}</p>`;
  $('#dayCard').innerHTML=`<div class="dh">${legs.length?`<h2>${WD[d.getDay()].slice(0,3)} ${d.getDate()} ${MONTHS[d.getMonth()].slice(0,3).toLowerCase()}</h2>`:`<h2>${d.getDate()} de ${MONTHS[d.getMonth()].toLowerCase()}</h2><span>${WD[d.getDay()]}</span>`}${legs.length?`<span class="xc"><span class="tx pres">Pres. ${mad(pm)}${LT}${there(date,pm,first.from)}</span><span class="tx calz">Calzos ${mad(cm)}${LT}${there(date,cm,end.to)}</span></span>`:''}</div>${b}`;
}

/* ---------- Balseo ---------- */
const landing=()=>{const {last}=dayInfo(ui.sel);return last&&last.to===ui.route.from?last:null};
/* si aterriza pasada la medianoche, los vuelos que valen son los del día siguiente */
const landsNext=()=>{const {legs}=dayInfo(ui.sel);return landing()&&legTimes(legs)[legs.length-1][1]>=1440?1:0};
const tripDay=()=>{const d=new Date(ui.sel+'T12:00');d.setDate(d.getDate()+landsNext());return iso(d)};
const PLANE='<svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true"><path fill="currentColor" d="M21.5 12c0-.9-.8-1.6-1.7-1.6h-4.6L10.6 3h-2l2.3 7.4H6.3L4.5 8H3l1.2 4L3 16h1.5l1.8-2.4h4.6L8.6 21h2l4.6-7.4h4.6c.9 0 1.7-.7 1.7-1.6z"/></svg>';
const SWAP='<svg viewBox="0 0 30 14" width="22" height="10" aria-hidden="true"><path d="M3 4h23M22 1l4 3-4 3M27 10H4M8 7l-4 3 4 3" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
function renderTrip(){
  const {from,to}=ui.route,d=new Date(tripDay()+'T12:00'),P=state.prefs,l=landing();
  $('#tripDate').textContent=`${WD[d.getDay()]} ${d.getDate()} ${MONTHS[d.getMonth()].slice(0,3).toLowerCase()}`;
  const is=(p)=>(from===p[0]&&to===p[1])||(from===p[1]&&to===p[0]);
  const btn=(p,i)=>{const on=is(p),[x,y]=on?[from,to]:(ui.pairDir[i]||p);
    return `<button type="button" class="pair${ui.flip===i?' flip':''}" data-pair="${i}" aria-pressed="${on}" aria-label="${esc(AIRPORTS[x])} a ${esc(AIRPORTS[y])}${on?'. Toca para invertir':''}"><span class="pr"><b>${x}</b><span class="arw">${PLANE}${SWAP}</span><b>${y}</b></span></button>`};
  const all=PAIRS.map(btn);ui.flip=null;
  $('#favs').innerHTML=`<div class="pairs">${all.slice(0,MAIN).join('')}</div><div class="pairs pairs3">${all.slice(MAIN).join('')}</div>`;
  $('#ctx').innerHTML=l?`Aterrizas en <b>${esc(from)}</b> a las <b>${esc(l.arr)}${mark(landsNext())}</b> LT. Prioridad desde ahí: ${+P.bufferUX||0} min con Air Europa y ${+P.bufferOther||0} con el resto.`:`Todas las salidas <b>${esc(from)} → ${esc(to)}</b> de este día.`;
}
function priceUrl(f){
  const mk=String(f.code).slice(0,2),date=tripDay(),[y,m,d]=date.split('-');
  if(['IB','I2','YW'].includes(mk)||(!/^[A-Z0-9]{2}$/.test(mk)&&['YW','IB'].includes(f.airline))){
    const q=new URLSearchParams({market:'ES',country:'es',language:'es',FARE_TYPE:'R',flexible:'true',BV_UseBVCookie:'no',appliesOMB:'true',initializedOMB:'true',splitEndCity:'false',originCountry:'ES',metasearch:'true',BEGIN_CITY_01:f.from,END_CITY_01:f.to,TRIP_TYPE:'1',fechaSalida:`${d}/${m}/${y}`,BEGIN_DAY_01:String(+d),BEGIN_MONTH_01:y+m,BEGIN_YEAR_01:y,fechaRegreso:'',END_DAY_01:'',END_MONTH_01:'',END_YEAR_01:'',ADT:'1',CHD:'0',INF:'0',boton:'Buscar'});
    return 'https://www.iberia.com/flights/?'+q+'#!/availability';
  }
  return 'https://www.google.com/travel/flights?hl=es&curr=EUR&q='+encodeURIComponent(`Flights to ${f.to} from ${f.from} on ${date} oneway on ${AIRLINES[mk]||AIRLINES[f.airline]||f.airline}`);
}
const link=(u,t)=>`<a class="act" href="${esc(u)}" target="_blank" rel="noopener">${esc(t)}</a>`;
function flightCard(f,best,ok,line){
  const dep=toMin(f.dep),arr=toMin(f.arr),fd=arr!=null?(arr<dep?arr+1440-dep:arr-dep):null,code=String(f.code);
  return `<article class="fl ${ACLS[f.airline]||''}${best?' best':''}${ok?'':' tight'}">
<div class="fl-t"><span class="fl-w"><span class="abadge">${esc(f.airline)}</span><span class="fl-air">${esc(AIRLINES[f.airline]||f.airline)}</span><span class="fl-code">${esc(code)}</span></span><b>${esc(f.dep)} – ${esc(f.arr||'')}<i class="lt">LT</i></b><span class="fl-d">${fd!=null?dur(fd):''}</span></div>
<div class="fl-sub">${best?'<span class="tag">Mejor</span>':''}${line?`<span>${line}</span>`:''}</div>
<div class="acts">${link('https://www.flightradar24.com/data/flights/'+encodeURIComponent(code.toLowerCase()),'En vivo')}${link(priceUrl(f),'Precio')}${link('https://www.google.com/search?hl=es&q='+encodeURIComponent(code.replace(/\s+/g,'').toUpperCase()),'Puerta')}</div></article>`;
}
function renderFlights(){
  const {from,to}=ui.route,date=tripDay(),dow=new Date(date+'T12:00').getDay(),P=state.prefs,pr=P.airlines,l=landing(),land=l?toMin(l.arr):null;
  const all=((flightsDoc&&flightsDoc.flights)||[]).filter(f=>f.from===from&&f.to===to&&toMin(f.dep)!=null&&(!f.date||f.date===date)&&(!Array.isArray(f.skip)||!f.skip.includes(date))&&(!Array.isArray(f.days)||!f.days.length||f.days.includes(dow))&&(!f.validFrom||date>=f.validFrom)&&(!f.validTo||date<=f.validTo));
  const list=all.map(f=>{
    const dep=toMin(f.dep);if(!l)return {f,dep,ok:true,show:true,line:''};
    const i=pr.indexOf(f.airline),m=f.airline==='UX'?(+P.bufferUX||0):(+P.bufferOther||0),since=dep-land,ok=since>=m,free=since-(+P.calzos||0); /* la prioridad cuenta desde el aterrizaje; el margen que se ve, desde calzos */
    return {f,dep,ok,show:since>=0,score:(i<0?pr.length:i)*90+since-m,line:`${ok?'Calzos':'Justo: calzos'} ${free<0?'−':'+'}${dur(Math.abs(free))}`};
  }).filter(x=>x.show).sort((a,b)=>a.dep-b.dep);
  const ok=list.filter(x=>x.ok),best=l?ok.reduce((m,x)=>!m||x.score<m.score?x:m,null):null;
  let h='';
  if(!flightsDoc)h=`<div class="empty"><b>${ui.loading?'Cargando horarios…':'Aún no hay horarios en este móvil.'}</b><span>${ui.loading?'':'Abre la app una vez con conexión para descargarlos.'}</span></div>`;
  else if(!all.length)h=`<div class="empty"><b>No hay vuelos guardados para ${esc(from)} → ${esc(to)} este día.</b><span>Si el mes aún no está cargado, pídeselo a Claude en el chat.</span></div>`;
  else if(!list.length)h=`<div class="empty"><b>Ya no quedan vuelos ${esc(from)} → ${esc(to)} después de aterrizar.</b><span>Mira el tren y el bus más abajo.</span></div>`;
  else{
    h=`<div class="flg">${list.map(x=>flightCard(x.f,x===best,x.ok,x.line)).join('')}</div>`;
    if(!ok.length)h+=`<div class="empty"><b>Ningún vuelo con tu margen ese día.</b><span>Mira el tren y el bus más abajo.</span></div>`;
  }
  $('#results').innerHTML=h;
}
function renderFoot(){
  const {from,to}=ui.route,A=AIRPORTS[from]||from,B=AIRPORTS[to]||to;
  const T=[['Renfe','https://www.renfe.com/es/es']];if(HS.includes(from)&&HS.includes(to))T.push(['Iryo','https://iryo.eu/es/home'],['Ouigo','https://www.ouigo.com/es/']);
  const U=[['ALSA','https://www.alsa.es/']];if(from==='VLC'||to==='VLC')U.push(['Avanza','https://www.avanzabus.com/']);
  const maps=`https://www.google.com/maps/dir/?api=1&origin=${encodeURIComponent(A)}&destination=${encodeURIComponent(B)}&travelmode=transit`;
  $('#foot').innerHTML=`<details id="ground"${ui.ground?' open':''}><summary><h2>Por tierra</h2></summary><div class="gbox"><div class="grow"><span class="gl">Tren</span><div class="ground">${T.map(([t,u])=>link(u,t)).join('')}</div></div><div class="grow"><span class="gl">Autobús</span><div class="ground">${U.map(([t,u])=>link(u,t)).join('')}</div></div><div class="grow"><span class="gl">Ruta</span><div class="ground">${link(maps,'Ver en Maps')}</div></div></div></details>
<p class="fine">Horarios programados. Los retrasos no salen aquí: míralos en «En vivo» antes de ir al aeropuerto.</p>`;
}

/* ---------- Clave: bienvenida y ajustes ---------- */
const pubBox=()=>`<div class="code">${esc(pubCode(key))}</div><button class="primary" type="button" id="copyPub">${ui.copied==='pub'?'Copiado':'Copiar código público'}</button>`;
function renderWelcome(){
  const el=$('#welcome');let h='';
  if(!pub){
    if(!key&&!standalone&&!ui.anyway)h=`<h2>Instala Balseo</h2><ol class="steps"><li>Abre esta página en Safari y pulsa el botón de compartir.</li><li>Elige «Añadir a pantalla de inicio».</li><li>Abre Balseo desde su icono y activa allí tu clave.</li></ol><button class="linkbtn" type="button" id="anyway">Seguir en el navegador</button>`;
    else if(!key)h=ui.paste?`<h2>Pega la clave</h2><p class="small muted">La que se copia en Ajustes desde el otro móvil.</p><textarea id="secIn" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Clave"></textarea>${ui.keyMsg?`<p class="err">${esc(ui.keyMsg)}</p>`:''}<div class="row"><button class="primary" type="button" id="useSec">Activar</button><button type="button" id="noPaste">Volver</button></div>`
      :`<h2>Activa los rosters</h2><p class="small muted">Los rosters están cifrados. Solo se abren con vuestra clave, que se guarda en este móvil.</p>${ui.keyMsg?`<p class="err">${esc(ui.keyMsg)}</p>`:''}<button class="primary" type="button" id="mkKey">Crear clave nueva</button><button type="button" id="doPaste">Ya tengo una clave</button>`;
    else if(ui.locked==='none'||!box||!box.ct)h=`<h2>Un último paso</h2><p class="small">Pásale este código a Claude en el chat para que cifre y publique los rosters. No es secreto: sirve para cerrar los datos, no para abrirlos.</p>${pubBox()}<button type="button" id="refresh">${ui.loading?'Buscando…':'Ya está, buscar los rosters'}</button>`;
    else if(ui.locked==='bad')h=`<h2>Esta clave no abre los rosters</h2><p class="small">Se publicaron con otra clave. Pega la buena o pásale este código a Claude para volver a publicarlos.</p>${pubBox()}<button type="button" id="resetKey">Usar otra clave</button>`;
  }
  el.innerHTML=h;el.hidden=!h;
}
function renderData(){
  $('#dataCard').innerHTML=`<h2>Datos</h2><div class="kv"><span class="muted">Rosters</span><b>${pub?when(pub.updated):'Sin activar'}</b></div><div class="kv"><span class="muted">Horarios de vuelos</span><b>${flightsDoc?when(flightsDoc.updated):'Sin descargar'}</b></div>
<button type="button" id="refresh"${ui.loading?' disabled':''}>${ui.loading?'Buscando…':'Buscar novedades'}</button>${ui.netErr?'<p class="small muted">Sin conexión con el servidor: ves lo último descargado.</p>':''}
<p class="small muted">Para cambiar rosters o vuelos, pásaselos a Claude en el chat. Lo que toques aquí se queda solo en este móvil.</p>`;
  $('#keyCard').innerHTML=key?`<h2>Clave</h2><p class="small muted">Para activar otro móvil, copia la clave y pégala allí en «Ya tengo una clave». Quien la tenga puede ver los rosters: no la pegues en el chat con Claude.</p><button type="button" id="copySec">${ui.copied==='sec'?'Copiada':'Copiar clave para el otro móvil'}</button><details><summary>Código público</summary>${pubBox()}</details>`:'';
  $('#keyCard').hidden=!key;
  $('#ver').textContent='Balseo '+VERSION;
}
function renderPay(){
  const c=$('#payCard'),on=!!store.get('importes',null);c.hidden=ui.profile!=='p1';
  c.innerHTML=`<details${ui.payOpen?' open':''}><summary>Importes</summary>${on?'<p class="small muted">Activados solo en este móvil.</p><button type="button" id="payOff">Quitar de este móvil</button>':`<textarea id="payIn" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="Código de importes" placeholder="Pega aquí tu código"></textarea>${ui.payMsg?`<p class="err">${esc(ui.payMsg)}</p>`:''}<button class="primary" type="button" id="payOn">Activar en este móvil</button>`}</details>`;
}
function renderSettings(){
  const p=state.prefs,o=s=>Object.entries(AIRPORTS).map(([k,v])=>`<option value="${k}"${k===s?' selected':''}>${k} · ${esc(v)}</option>`).join('');
  $('#pName').value=state.name;$('#pHome').innerHTML=o(p.home);$('#pBase').innerHTML=o(p.base);
  $('#pBufUX').value=p.bufferUX;$('#pBufOther').value=p.bufferOther;
  $('#prio').innerHTML=p.airlines.map((a,i,L)=>`<li class="${ACLS[a]||''}"><span class="pn">${i+1}</span><span class="nm"><span class="abadge">${a}</span>${esc(AIRLINES[a])}</span><button class="mini" type="button" data-mv="${i},-1" aria-label="Subir ${esc(AIRLINES[a])}"${i?'':' disabled'}>↑</button><button class="mini" type="button" data-mv="${i},1" aria-label="Bajar ${esc(AIRLINES[a])}"${i<L.length-1?'':' disabled'}>↓</button></li>`).join('');
  renderData();if(!($('#payIn')&&$('#payIn').value&&ui.profile==='p1'))renderPay();
}
const ICO={p1:'<span class="ico stripes" aria-hidden="true"><i></i><i></i><i></i></span>',p2:'<svg class="ico" viewBox="0 0 32 12" width="30" height="11" aria-hidden="true"><path fill="currentColor" d="M16 2a4 4 0 1 1 0 8 4 4 0 0 1 0-8zM0 2h10l1 4-1 3H4l1.5-2.5H1.5zM32 2H22l-1 4 1 3h6l-1.5-2.5h4z"/></svg>'};
function renderWho(){
  document.documentElement.classList.toggle('pf-p2',ui.profile==='p2');
  $('#who').innerHTML=['p1','p2'].map(p=>`<button type="button" class="whoBtn" data-who="${p}" aria-pressed="${p===ui.profile}">${ICO[p]}<span>${esc(nice(nameOf(p)))}</span></button>`).join('');
}
function renderSync(){
  const off=!navigator.onLine||ui.netErr,s=$('#sync');document.documentElement.classList.toggle('offline',!navigator.onLine);
  s.classList.toggle('off',off);s.textContent=ui.loading?'Actualizando…':off?'Sin conexión':flightsDoc?'Al día':'';
}
function showView(v){ui.view=v;$('#v-home').hidden=v!=='home';$('#v-settings').hidden=v!=='settings';if(v==='settings')renderSettings();scrollTo(0,0)}
function renderHome(){renderCal();renderDay();renderTrip();renderFlights();renderFoot()}
function renderAll(){compose();pickRoute();renderWho();renderWelcome();renderHome();renderSync();if(ui.view==='settings')renderSettings()}

/* ---------- Datos: lo guardado primero, luego la red ---------- */
async function unlock(){
  if(!key){pub=null;ui.locked='';return}
  if(!box||!box.ct){pub=null;ui.locked='none';return}
  try{pub=await decrypt(box,key);ui.locked=''}catch(e){pub=null;ui.locked='bad'}
}
async function getJson(name){
  const c=new AbortController(),t=setTimeout(()=>c.abort(),12000);
  try{
    const r=await fetch(`data/${name}.json?t=${Date.now()}`,{cache:'no-store',signal:c.signal});
    if(!r.ok||r.redirected)throw 0; /* la wifi de un avión u hotel puede responder con su portal */
    return await r.json();
  }finally{clearTimeout(t)}
}
async function refresh(force){
  if(ui.loading||(!force&&Date.now()-ui.lastTry<60000))return;
  if(!navigator.onLine){ui.netErr=true;renderSync();if(ui.view==='settings')renderData();return}
  ui.lastTry=Date.now();ui.loading=true;renderSync();renderWelcome();if(ui.view==='settings')renderData();
  let changed=false;
  const [f,b]=await Promise.allSettled([getJson('flights'),getJson('rosters')]);
  if(f.status==='fulfilled'&&f.value&&Array.isArray(f.value.flights)){changed=!flightsDoc||f.value.updated!==flightsDoc.updated;flightsDoc=f.value;store.set('flights',f.value)}
  if(b.status==='fulfilled'&&b.value&&b.value.v===1&&(b.value.ct||!box)){if(!box||b.value.ct!==box.ct){changed=true;box=b.value;store.set('box',box);await unlock()}}
  ui.loading=false;ui.netErr=f.status==='rejected'||b.status==='rejected';
  if(ui.codeEdit){renderSync();return}
  if(changed)renderAll();else{renderSync();renderWelcome();if(!flightsDoc)renderFlights();if(ui.view==='settings')renderData()}
}
async function setKey(k){if(!store.set('key',k)){ui.keyMsg='Este móvil no deja guardar la clave. Comprueba que no estés en navegación privada.';return renderWelcome()}
  key=k;ui.keyMsg='';ui.paste=false;try{navigator.storage&&navigator.storage.persist&&navigator.storage.persist()}catch(e){}
  await unlock();renderAll();refresh(true)}
function copy(text,tag,after){
  const ok=()=>{ui.copied=tag;after();setTimeout(()=>{if(ui.copied===tag){ui.copied='';after()}},1600)};
  try{navigator.clipboard.writeText(text).then(ok,()=>{})}catch(e){}
}

/* ---------- Eventos ---------- */
function slide(c){const e=$('#cal');e.classList.remove('nx','pv');void e.offsetWidth;e.classList.add(c)}
/* deslizar el calendario cambia de mes */
let tch=null;
$('.calcard').addEventListener('touchstart',e=>{tch=e.touches.length===1?[e.touches[0].clientX,e.touches[0].clientY]:null},{passive:true});
$('.calcard').addEventListener('touchend',e=>{if(!tch)return;const p=e.changedTouches[0],x=p.clientX-tch[0],y=p.clientY-tch[1];tch=null;if(Math.abs(x)>55&&Math.abs(y)<40)$(x<0?'#mNext':'#mPrev').click()},{passive:true});
document.addEventListener('click',async e=>{
  const b=e.target.closest('button');if(!b)return;const ds=b.dataset;
  if(ds.day){ui.sel=ds.day;ui.codeEdit=null;pickRoute();return renderHome()}
  if(ds.who){if(ds.who!==ui.profile){ui.profile=ds.who;store.set('profile',ds.who);ui.route=null;ui.codeEdit=null;renderAll()}return}
  if(ds.pair!=null){const i=+ds.pair,p=PAIRS[i],{from,to}=ui.route,on=(from===p[0]&&to===p[1])||(from===p[1]&&to===p[0]),n=on?[to,from]:(ui.pairDir[i]||p);
    ui.pairDir[i]=n;ui.route={from:n[0],to:n[1]};if(on)ui.flip=i;renderTrip();renderFlights();return renderFoot()}
  if(ds.copyleg)return copy(ds.code,ds.copyleg,renderDay);
  if(ds.addcode){ui.codeEdit=ds.addcode;renderDay();const i=$('#legCode');if(i)i.focus();return}
  if(ds.savecode){const v=$('#legCode').value.replace(/\s+/g,'').toUpperCase().slice(0,8);if(v)local.codes[ds.savecode]=v;saveLocal();ui.codeEdit=null;return renderDay()}
  if(ds.mv){const [i,s]=ds.mv.split(',').map(Number),a=[...state.prefs.airlines];[a[i],a[i+s]]=[a[i+s],a[i]];setPref('airlines',a);renderSettings();return renderFlights()}
  switch(b.id){
    case 'openSettings':return showView(ui.view==='settings'?'home':'settings');
    case 'back':return showView('home');
    case 'mPrev':case 'mNext':ui.month=new Date(ui.month.getFullYear(),ui.month.getMonth()+(b.id==='mNext'?1:-1),1);renderCal();slide(b.id==='mNext'?'nx':'pv');return;
    case 'mToday':today=new Date();ui.month=new Date(today.getFullYear(),today.getMonth(),1);ui.sel=iso(today);pickRoute();return renderHome();
    case 'refresh':return refresh(true);
    case 'anyway':ui.anyway=true;return renderWelcome();
    case 'doPaste':ui.paste=true;ui.keyMsg='';return renderWelcome();
    case 'noPaste':ui.paste=false;ui.keyMsg='';return renderWelcome();
    case 'mkKey':b.disabled=true;try{return await setKey(await newKey())}catch(x){ui.keyMsg='No se ha podido crear la clave en este móvil.';return renderWelcome()}
    case 'useSec':try{return await setKey(await readSecret($('#secIn').value))}catch(x){const v=$('#secIn').value;ui.keyMsg=v.includes(PUB)?'Ese es el código público. Necesitas la clave: Ajustes, «Copiar clave para el otro móvil».':'Esa clave no es válida. Cópiala entera desde el otro móvil.';return renderWelcome()}
    case 'resetKey':store.del('key');key=null;await unlock();return renderAll();
    case 'payOn':{const r=readPay($('#payIn').value);ui.payOpen=true;ui.payMsg=!r?'Ese código no es válido. Cópialo entero.':store.set('importes',r)?'':'Este móvil no deja guardar los importes.';renderPay();return renderCal()}
    case 'payOff':store.del('importes');ui.payMsg='';renderPay();return renderCal();
    case 'copyPub':return copy(pubCode(key),'pub',()=>{renderWelcome();if(ui.view==='settings')renderData()});
    case 'copySec':return copy(secCode(key),'sec',renderData);
  }
});
document.addEventListener('toggle',e=>{if(e.target.id==='ground')ui.ground=e.target.open},true);
document.addEventListener('change',e=>{
  const t=e.target,num=(lo,hi,def)=>{const n=+t.value;return t.value!==''&&isFinite(n)?Math.max(lo,Math.min(hi,n)):def};
  const N={pBufUX:['bufferUX',0,240],pBufOther:['bufferOther',0,240]}[t.id];
  if(t.id==='pName'){local.name=t.value.trim().slice(0,24)||undefined;saveLocal();state.name=nameOf(ui.profile);return renderWho()}
  if(t.id==='pHome'||t.id==='pBase'){setPref(t.id==='pHome'?'home':'base',t.value);ui.route=null;pickRoute();return renderHome()}
  if(N){setPref(N[0],num(N[1],N[2],PREFS[N[0]]));t.value=state.prefs[N[0]];return renderHome()}
});
document.addEventListener('keydown',e=>{if(e.target.id==='legCode'&&e.key==='Enter'){e.preventDefault();$('[data-savecode]').click()}});
document.addEventListener('visibilitychange',()=>{
  if(document.visibilityState!=='visible')return;
  const n=new Date();if(iso(n)!==iso(today)){const was=iso(today);today=n;if(ui.sel===was){ui.sel=iso(n);ui.month=new Date(n.getFullYear(),n.getMonth(),1);pickRoute()}renderHome()}
  refresh();
});
addEventListener('online',()=>refresh(true));addEventListener('offline',renderSync);

/* ---------- Pantalla de carga de iOS, dibujada a la medida del móvil ---------- */
function splash(){
  if(standalone||!/iP(hone|ad)/.test(navigator.userAgent))return;
  try{const r=devicePixelRatio,w=screen.width*r,h=screen.height*r,c=document.createElement('canvas'),x=c.getContext('2d'),im=new Image();c.width=w;c.height=h;
    im.onload=()=>{x.fillStyle='#0E2747';x.fillRect(0,0,w,h);const s=w*.3,l=(w-s)/2,t=h*.38;x.save();x.beginPath();x.roundRect(l,t,s,s,s*.225);x.clip();x.drawImage(im,l,t,s,s);x.restore();
      const k=document.createElement('link');k.rel='apple-touch-startup-image';k.href=c.toDataURL('image/png');document.head.append(k)};
    im.src=$('link[rel=apple-touch-icon]').href}catch(e){}
}

/* ---------- Arranque ---------- */
(async()=>{
  try{await unlock()}catch(e){}
  renderAll();refresh(true);splash();
  if('serviceWorker' in navigator){
    const had=!!navigator.serviceWorker.controller;let done=false;
    navigator.serviceWorker.addEventListener('controllerchange',()=>{if(had&&!done&&!ui.codeEdit&&!ui.paste){done=true;location.reload()}});
    navigator.serviceWorker.register('sw.js',{updateViaCache:'none'}).catch(()=>{});
  }
})();

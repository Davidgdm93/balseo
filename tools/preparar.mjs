// Uso: node preparar.mjs <flights.jsonl> <rosters.jsonl> <meta-updated ISO> <codigo publico | -> <carpeta data>
// Los .jsonl son las colecciones flights y rosters del artefacto Balseo (db_list con as_file).
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {webcrypto as c} from 'node:crypto';
const [,,ff,rf,upd,pub,out]=process.argv;
const rows=f=>readFileSync(f,'utf8').split('\n').filter(l=>l.trim().startsWith('{')).map(l=>JSON.parse(l));
const b64=u=>Buffer.from(u).toString('base64url');
mkdirSync(out,{recursive:true});
const F=['from','to','airline','code','dep','arr','days','skip','validFrom','validTo','date'];
// Sin los vuelos de meses pasados, para que la descarga sea ligera
const mes=upd.slice(0,8)+'01';
const flights=rows(ff).filter(r=>!(r.data.validTo<mes)&&!(r.data.date<mes)).map(r=>({id:r.id,...Object.fromEntries(F.filter(k=>r.data[k]!=null&&r.data[k]!==''&&!(k==='skip'&&!r.data[k].length)).map(k=>[k,r.data[k]]))}));
writeFileSync(out+'/flights.json',JSON.stringify({updated:upd,flights}).replace(/\},\{/g,'},\n{')+'\n');
if(pub==='-'){writeFileSync(out+'/rosters.json','{"v":1}\n');process.exit()}
const [x,y]=pub.trim().replace('BALSEO-PUBLICO-','').split('.');
const profiles={};
for(const r of rows(rf)){const {name,duties,extras,viajes,prefs,tarifa}=r.data;profiles[r.id]={name,duties,extras,viajes,prefs,tarifa}}
const labels=JSON.parse(process.env.LABELS||'{}'); // {"clave":{"name":"…","hours":"…"}}: textos privados, nunca en el repositorio
const plain=new TextEncoder().encode(JSON.stringify({v:1,updated:new Date().toISOString(),labels,profiles}));
const EC={name:'ECDH',namedCurve:'P-256'};
const P=await c.subtle.importKey('jwk',{kty:'EC',crv:'P-256',x,y},EC,false,[]);
const e=await c.subtle.generateKey(EC,true,['deriveBits']),epk=new Uint8Array(await c.subtle.exportKey('raw',e.publicKey));
const hk=await c.subtle.importKey('raw',await c.subtle.deriveBits({name:'ECDH',public:P},e.privateKey,256),'HKDF',false,['deriveKey']);
const aes=await c.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:epk,info:new TextEncoder().encode('balseo-v1')},hk,{name:'AES-GCM',length:256},false,['encrypt']);
const iv=c.getRandomValues(new Uint8Array(12)),ct=new Uint8Array(await c.subtle.encrypt({name:'AES-GCM',iv},aes,plain));
writeFileSync(out+'/rosters.json',JSON.stringify({v:1,epk:b64(epk),iv:b64(iv),ct:b64(ct)})+'\n');

/* Guarda la app en el móvil para que abra sin conexión. Los datos los guarda app.js. */
const V='1.0.0',SHELL='balseo-app-'+V,FONTS='balseo-fuentes';
const FILES=['./','app.js','styles.css','manifest.webmanifest','icon.svg','icons/icon-180.png','icons/icon-192.png'];
const FCSS='https://fonts.googleapis.com/css2?family=Barlow:wght@400;500;600;700&family=Barlow+Condensed:wght@600;700&family=JetBrains+Mono:wght@500;700&display=swap';
async function fonts(){
  const c=await caches.open(FONTS);if(await c.match(FCSS))return;
  const r=await fetch(FCSS,{mode:'cors'});if(!r.ok)return;
  const css=await r.clone().text(),urls=[...css.matchAll(/\/\* latin \*\/[^}]*?url\(([^)]+)\)/g)].map(m=>m[1]);
  await Promise.all([...new Set(urls)].map(u=>c.add(new Request(u,{mode:'cors'}))));
  await c.put(FCSS,r);
}
self.addEventListener('install',e=>{
  e.waitUntil(caches.open(SHELL).then(c=>c.addAll(FILES.map(f=>new Request(f,{cache:'reload'})))).then(()=>self.skipWaiting()));
});
self.addEventListener('activate',e=>{
  e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith('balseo-')&&k!==SHELL&&k!==FONTS)await caches.delete(k);await self.clients.claim();fonts().catch(()=>{})})());
});
self.addEventListener('fetch',e=>{
  const q=e.request,u=new URL(q.url);if(q.method!=='GET')return;
  if(u.hostname==='fonts.googleapis.com'||u.hostname==='fonts.gstatic.com'){
    e.respondWith(caches.open(FONTS).then(async c=>{const h=await c.match(q.url);if(h)return h;const r=await fetch(q.url,{mode:'cors'});if(r.ok)c.put(q.url,r.clone());return r}));return;
  }
  const scope=new URL(self.registration.scope);
  if(u.origin!==scope.origin||!u.pathname.startsWith(scope.pathname)||u.pathname.includes('/data/'))return;
  e.respondWith(caches.open(SHELL).then(async c=>(await c.match(q.mode==='navigate'?'./':q,{ignoreSearch:true}))||fetch(q)));
});

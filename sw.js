/* Guarda la app en el móvil para que abra sin conexión. Los datos los guarda app.js. */
const V='2.3.0',SHELL='balseo-app-'+V;
const FILES=['./','app.js','styles.css','manifest.webmanifest','icon.svg','icons/icon-180.png','icons/icon-192.png'];
self.addEventListener('install',e=>{
  e.waitUntil(caches.open(SHELL).then(c=>c.addAll(FILES.map(f=>new Request(f,{cache:'reload'})))).then(()=>self.skipWaiting()));
});
self.addEventListener('activate',e=>{
  e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith('balseo-')&&k!==SHELL)await caches.delete(k);await self.clients.claim()})());
});
self.addEventListener('fetch',e=>{
  const q=e.request,u=new URL(q.url);if(q.method!=='GET')return;
  const scope=new URL(self.registration.scope);
  if(u.origin!==scope.origin||!u.pathname.startsWith(scope.pathname)||u.pathname.includes('/data/'))return;
  e.respondWith(caches.open(SHELL).then(async c=>(await c.match(q.mode==='navigate'?'./':q,{ignoreSearch:true}))||fetch(q)));
});

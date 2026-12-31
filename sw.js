// Adds the headers the browser needs to use several CPU cores (GitHub Pages cannot send them itself).
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||new URL(r.url).origin!==location.origin||(r.cache==='only-if-cached'&&r.mode!=='same-origin'))return;
  e.respondWith(fetch(r).then(s=>{if(s.status===0)return s;const h=new Headers(s.headers);h.set('Cross-Origin-Opener-Policy','same-origin');h.set('Cross-Origin-Embedder-Policy','require-corp');h.set('Cross-Origin-Resource-Policy','same-origin');return new Response(s.body,{status:s.status,statusText:s.statusText,headers:h})}))});

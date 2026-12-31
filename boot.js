// Start once with the service worker in control (several cores); if that is not possible, start anyway on one core.
const go=()=>import('./app.js');
let again=false;try{again=sessionStorage.getItem('coi')==='1'}catch{}
if(self.crossOriginIsolated||!('serviceWorker'in navigator)||again)go();
else{const t=setTimeout(go,6000);navigator.serviceWorker.register('./sw.js').then(()=>navigator.serviceWorker.ready).then(()=>new Promise(r=>{if(navigator.serviceWorker.controller)r();else navigator.serviceWorker.addEventListener('controllerchange',r,{once:true})})).then(()=>{clearTimeout(t);try{sessionStorage.setItem('coi','1')}catch{return go()}location.reload()}).catch(()=>{clearTimeout(t);go()})}

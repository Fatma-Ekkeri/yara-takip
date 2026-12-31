import * as ort from './ort/ort.wasm.min.mjs';
import {segment,decode,resize} from './engine.js';
ort.env.wasm.wasmPaths=new URL('./ort/',import.meta.url).href;
const cores=navigator.hardwareConcurrency||1,forced=+new URL(import.meta.url).searchParams.get('t');
ort.env.wasm.numThreads=self.crossOriginIsolated?(forced||(/Android|iPhone|iPad|Mobile/i.test(navigator.userAgent)?Math.min(4,cores):Math.min(6,cores))):1;
let S=null;
async function load(){ if(S)return S; const {version,models}=await(await fetch('./models.json',{cache:'no-cache'})).json(),out=[],key='yara-models-'+version;
  let c=null; try{for(const k of await caches.keys())if(k.startsWith('yara-models-')&&k!==key)await caches.delete(k);c=await caches.open(key)}catch{}
  const total=models.reduce((a,m)=>a+m.size,0);let n=0;
  for(const m of models){ const buf=new Uint8Array(m.size);let o=0;
    for(const p of m.parts){ const u=new URL(p,import.meta.url).href; let r=c&&await c.match(u);
      if(r){const b=new Uint8Array(await r.arrayBuffer());buf.set(b,o);o+=b.length;n+=b.length;postMessage({type:'load',n,total});continue}
      const f=await fetch(u); if(!f.ok)throw Error('Model indirilemedi ('+f.status+')'); const rd=f.body.getReader(),st=o;
      for(;;){const{done,value}=await rd.read();if(done)break;buf.set(value,o);o+=value.length;n+=value.length;postMessage({type:'load',n,total})}
      if(c)try{await c.put(u,new Response(buf.slice(st,o)))}catch{} }
    if(o!==m.size)throw Error('Model dosyası eksik indirildi');
    out.push(await ort.InferenceSession.create(buf,{executionProviders:['wasm']})) }
  return S=out }
// same definitions as quality_features() in the original app: grey (Pillow L), long side 768, Laplacian variance (reflect edges), mean, share >=250
function quality({rgb,W,H}){ const g=new Uint8ClampedArray(W*H); for(let i=0;i<g.length;i++)g[i]=(rgb[3*i]*19595+rgb[3*i+1]*38470+rgb[3*i+2]*7471+32768)>>16;
  const s=768/Math.max(W,H),w=Math.max(1,Math.round(W*s)),h=Math.max(1,Math.round(H*s)),a=resize(g,W,H,w,h,1,true); let m=0,o=0,L=0,L2=0;
  for(let y=0;y<h;y++)for(let x=0;x<w;x++){const v=a[y*w+x];m+=v;if(v>=250)o++;
    const l=a[y*w+Math.max(0,x-1)]+a[y*w+Math.min(w-1,x+1)]+a[Math.max(0,y-1)*w+x]+a[Math.min(h-1,y+1)*w+x]-4*v;L+=l;L2+=l*l}
  const N=w*h; return{sharpness:L2/N-(L/N)**2,brightness:m/N,overexposed:100*o/N}}
let q=Promise.resolve();
onmessage=({data})=>{ q=q.then(async()=>{ try{ if(data.type==='load'){await load();postMessage({type:'ready'});return}
  const ss=await load(), d=await decode(data.blob), t=performance.now(), ql=quality(d), r=await segment(ort,ss,d.rgb,d.W,d.H);
  let edge=false; for(let x=0;x<d.W;x++)if(r.mask[x]||r.mask[(d.H-1)*d.W+x])edge=true; for(let y=0;y<d.H;y++)if(r.mask[y*d.W]||r.mask[y*d.W+d.W-1])edge=true;
  postMessage({type:'done',id:data.id,mask:r.mask,area:r.area,pct:r.pct,W:d.W,H:d.H,edge,q:ql,ms:performance.now()-t,threads:ort.env.wasm.numThreads},[r.mask.buffer]) }
  catch(e){postMessage({type:'error',id:data.id,msg:String(e&&e.message||e)})} }) };

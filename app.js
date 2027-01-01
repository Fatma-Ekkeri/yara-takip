const $=i=>document.getElementById(i),esc=s=>String(s??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';'),nf=(v,d=0)=>Number(v).toLocaleString('tr-TR',{maximumFractionDigits:d,minimumFractionDigits:d});
const REL=[[.5,65.7],[1,34.5],[2,25.5],[5,21.5],[100,10.1]],Q={s1:4.3849,s5:8.6944,b1:83.7367,b99:168.6274,o99:7.6021},UNC=21;
/* ---- storage: IndexedDB on this device ---- */
const db=await new Promise((ok,no)=>{const r=indexedDB.open('yara',1);r.onupgradeneeded=()=>{const d=r.result;d.createObjectStore('users',{keyPath:'user'});d.createObjectStore('wounds',{keyPath:'id',autoIncrement:true});d.createObjectStore('visits',{keyPath:'id',autoIncrement:true})};r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)});
const tx=(st,mode,f)=>new Promise((ok,no)=>{const t=db.transaction(st,mode),r=f(t);t.oncomplete=()=>ok(r&&r.result);t.onerror=t.onabort=()=>no(t.error)});
const all=s=>tx([s],'readonly',t=>t.objectStore(s).getAll());
const wounds=async()=>(await all('wounds')).filter(w=>w.owner===me),visits=async id=>(await all('visits')).filter(v=>v.wound===id).sort((a,b)=>a.date.localeCompare(b.date)||a.id-b.id);
navigator.storage?.persist?.();
/* ---- model worker ---- */
let wk,oneCore=false;const wait=new Map();let n=0;
const modelBad=m=>{$('ml').hidden=false;$('ml').className='msg bad';$('ml').textContent=m};
function start(){wk=new Worker(oneCore?'./worker.js?t=1':'./worker.js',{type:'module'});
  const fail=m=>{for(const[,no]of wait.values())no(Error(m));wait.clear();if(self.crossOriginIsolated&&!oneCore){oneCore=true;wk.terminate();start()}else modelBad('Model yüklenemedi: '+m+'. İnternet bağlantısını kontrol edip sayfayı yenileyin.')};
  wk.onmessage=({data:d})=>{if(d.type==='load')$('mp').value=d.n/d.total;else if(d.type==='ready')$('ml').hidden=true;
    else if(d.id&&wait.has(d.id)){const[ok,no]=wait.get(d.id);wait.delete(d.id);d.type==='done'?ok(d):no(Error(d.msg))}else if(d.type==='error')fail(d.msg)};
  wk.onerror=e=>fail(e.message||'tarayıcı desteklemiyor');wk.postMessage({type:'load'})}
start();const analyse=blob=>new Promise((ok,no)=>{const id=++n;wait.set(id,[ok,no]);wk.postMessage({type:'run',id,blob})});
/* ---- accounts ---- */
let me=null;const hx=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const hash=async(p,s)=>hx(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',iterations:200000,salt:new TextEncoder().encode(s)},await crypto.subtle.importKey('raw',new TextEncoder().encode(p),'PBKDF2',false,['deriveBits']),256));
// view: in = login, up = register, fp = new password (checked with the registered name; there is no server, so no e-mail is sent)
let view='in';const norm=x=>x.trim().replace(/\s+/g,' ').toLocaleLowerCase('tr-TR');
const bad=m=>$('a-msg').innerHTML=`<div class="msg bad">${m}</div>`,getU=u=>tx(['users'],'readonly',t=>t.objectStore('users').get(u));
const mode=v=>{view=v;const u=v==='up',f=v==='fp',h=(i,x)=>$(i).hidden=!x;
  h('l-name',u||f);h('l-pw2',u||f);h('f-tip',f);h('t-fp',v==='in');h('t-in',v!=='in');h('t-up',v==='in');$('a-pw').value=$('a-pw2').value='';
  $('a-pw').autocomplete=v==='in'?'current-password':'new-password';$('s-pw').textContent=f?'Yeni şifre':'Şifre';$('a-go').textContent={in:'Giriş Yap',up:'Kayıt Ol',fp:'Şifreyi Değiştir'}[v];$('a-msg').innerHTML=''};
$('t-in').onclick=()=>mode('in');$('t-up').onclick=()=>mode('up');$('t-fp').onclick=()=>mode('fp');
$('fa').onsubmit=async e=>{e.preventDefault();const u=$('a-user').value.trim().toLowerCase(),p=$('a-pw').value,nm=$('a-name').value.trim();
  const none='Bu cihazda bu e-posta ile bir hesap yok. "Kayıt Ol" ile yeni hesap oluşturun.';
  const old=await getU(u);
  if(view==='in'){if(!old)return bad(none);if(await hash(p,old.salt)!==old.hash)return bad('Şifre yanlış. Hatırlamıyorsanız "Şifremi unuttum" düğmesine basın.')}
  else{if(nm.length<2)return bad('Ad soyad girin.');if(view==='up'&&!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(u))return bad('Geçerli bir e-posta adresi girin (ör. ad@ornek.com).');
    if(view==='up'&&old)return bad('Bu e-posta ile zaten bir hesap var. "Giriş Yap" düğmesine basın.');if(view==='fp'&&!old)return bad(none);if(view==='fp'&&norm(nm)!==norm(old.name))return bad('Ad soyad, kayıt olurken yazdığınızla aynı değil.');
    if(p.length<6)return bad('Şifre en az 6 karakter olmalı.');if(p!==$('a-pw2').value)return bad('Şifreler aynı değil.');
    const salt=hx(crypto.getRandomValues(new Uint8Array(16))),h=await hash(p,salt);await tx(['users'],'readwrite',t=>t.objectStore('users').put({user:u,name:old?old.name:nm,salt,hash:h}));
    if(view==='fp'){mode('in');$('a-user').value=u;$('a-msg').innerHTML='<div class="msg">Şifreniz değiştirildi. Yeni şifrenizle giriş yapın.</div>';return}}
  me=u;$('fa').reset();mode('in');$('auth').hidden=true;$('app').hidden=$('out').hidden=false;tab('new')};
$('out').onclick=()=>{stop();clear();me=null;$('app').hidden=$('out').hidden=true;$('auth').hidden=false;mode('in')};
/* ---- tabs ---- */
let cur='new',blob=null,src='',R=null,first=null,seq=0;const today=()=>{const d=new Date();return new Date(d-d.getTimezoneOffset()*6e4).toISOString().slice(0,10)};
document.querySelectorAll('#tabs button').forEach(b=>b.onclick=()=>tab(b.dataset.t));
async function fill(s){const w=await wounds(),k=s.value;s.innerHTML=w.map(x=>`<option value="${x.id}">${esc(x.name)}${x.loc?' – '+esc(x.loc):''}</option>`).join('');if(w.some(x=>x.id==k))s.value=k;return w.length}
async function tab(t){cur=t;stop();clear();document.querySelectorAll('#tabs button').forEach(b=>b.setAttribute('aria-current',b.dataset.t===t));$('p-cap').hidden=t!=='new'&&t!=='fol';$('p-tr').hidden=t!=='tr';$('p-ab').hidden=t!=='ab';
  if(t==='new'||t==='fol'){const f=t==='fol';$('c-h').textContent=f?'Takip seansı':'Yeni yara: ilk seans';$('n-f').hidden=f;$('f-l').hidden=!f;$('c-date').value=today();$('c-date').max=today();first=null;$('b-cam').disabled=$('b-file').disabled=false;
    $('c-tip').textContent=f?'İlk seanstaki mesafe, açı ve ışığı koruyun. Kamerada ilk fotoğraf yara gizlenmiş olarak görünür: yarayı değil, çevresindeki cildi hizalayın.':'Yarayı ortalayın; tamamı ve çevresindeki cilt görünsün. Bu fotoğraf sonraki karşılaştırmaların referansıdır.';
    if(f){if(!await fill($('f-w'))){$('b-cam').disabled=$('b-file').disabled=true;say('Henüz kayıtlı yara yok. Önce "Yeni Yara" sekmesinden ilk seansı kaydedin.','warn')}else await pick()}}
  if(t==='tr'){if(!demoRun)$('d-msg').innerHTML='';await fill($('t-w'));trend();demoUI()}}
async function pick(){stop();clear();first=(await visits(+$('f-w').value))[0]||null}$('f-w').onchange=pick;$('t-w').onchange=()=>trend();
const say=(m,c='')=>$('c-msg').innerHTML=m?`<div class="msg ${c}">${esc(m)}</div>`:'';
function clear(){seq++;blob=null;R=null;$('prev').hidden=$('res').hidden=true;$('b-an').disabled=false;say('')}
/* ---- photo ---- */
async function setPhoto(b,s){clear();const k=seq;try{let i=await createImageBitmap(b);if(i.width*i.height>16e6){const z=Math.sqrt(16e6/(i.width*i.height)),c=document.createElement('canvas');c.width=i.width*z|0;c.height=i.height*z|0;c.getContext('2d').drawImage(i,0,0,c.width,c.height);b=await new Promise(r=>c.toBlob(r,'image/jpeg',.95))}}catch{return say('Bu dosya açılamadı. JPG veya PNG bir fotoğraf seçin.','bad')}
  if(k!==seq)return;blob=b;src=s;URL.revokeObjectURL($('p-img').src);$('p-img').src=URL.createObjectURL(b);$('prev').hidden=false}
$('b-file').onclick=()=>$('file').click();$('file').onchange=e=>{const f=e.target.files[0];e.target.value='';if(f){stop();setPhoto(f,'yükleme')}};
let st=null;function stop(){st?.getTracks().forEach(t=>t.stop());st=null;$('cam').hidden=true}$('b-stop').onclick=stop;
$('b-cam').onclick=async()=>{clear();try{st=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:1920},height:{ideal:1440}}})}catch(e){return say('Kamera açılamadı. Tarayıcıda kamera izni verin ya da "Fotoğraf Yükle" kullanın.','bad')}
  $('vid').srcObject=st;$('cam').hidden=false;await $('vid').play();const bx=document.querySelector('.cam');bx.style.aspectRatio=first?`${first.W}/${first.H}`:'auto';$('vid').style.cssText=first?'height:100%;object-fit:cover':'';const g=$('ghost');g.hidden=$('g-l').hidden=!first;if(first){g.src=await hidden(first);g.style.opacity=$('g-o').value/100}};
$('g-o').oninput=e=>$('ghost').style.opacity=e.target.value/100;
$('b-shot').onclick=async()=>{const v=$('vid'),c=document.createElement('canvas');let w=v.videoWidth,h=v.videoHeight,sx=0,sy=0;if(!w)return;
  if(first){const a=first.W/first.H;if(w/h>a){const k=Math.round(h*a);sx=(w-k)>>1;w=k}else{const k=Math.round(w/a);sy=(h-k)>>1;h=k}}
  c.width=w;c.height=h;c.getContext('2d').drawImage(v,sx,sy,w,h,0,0,w,h);const b=await new Promise(r=>c.toBlob(r,'image/jpeg',.95));stop();setPhoto(b,'kamera')};
// first photo with the wound covered by a grey disc, so the user cannot match the new wound to the old size
async function hidden(v){const i=await createImageBitmap(v.img),c=document.createElement('canvas');c.width=v.W;c.height=v.H;const g=c.getContext('2d');g.drawImage(i,0,0);if(v.box){const[x0,y0,x1,y1]=v.box,r=Math.max(Math.hypot(x1-x0,y1-y0)*.5*1.4,.08*Math.min(v.W,v.H));g.fillStyle='#969696';g.beginPath();g.arc((x0+x1)/2,(y0+y1)/2,r,0,7);g.fill()}return c.toDataURL('image/jpeg',.8)}
/* ---- analysis ---- */
const overlay=async(b,m,W,H,c)=>{const i=await createImageBitmap(b);c.width=W;c.height=H;const g=c.getContext('2d');g.drawImage(i,0,0);const d=g.getImageData(0,0,W,H),p=d.data,e=Math.max(1,Math.round(Math.max(W,H)/500));
  for(let y=0;y<H;y++)for(let x=0;x<W;x++){const k=y*W+x;if(!m[k])continue;const ed=x<e||y<e||x>=W-e||y>=H-e||!m[k-e]||!m[k+e]||!m[k-e*W]||!m[k+e*W],a=ed?1:.4;p[4*k]=p[4*k]*(1-a)+230*a;p[4*k+1]*=1-a;p[4*k+2]=p[4*k+2]*(1-a)+40*a}g.putImageData(d,0,0)};
// the binary mask itself: white = wound, black = everything else, same size as the analysed photo
const drawMask=(m,W,H,c)=>{c.width=W;c.height=H;const g=c.getContext('2d'),d=g.createImageData(W,H);for(let k=0;k<m.length;k++){const v=m[k]?255:0;d.data[4*k]=d.data[4*k+1]=d.data[4*k+2]=v;d.data[4*k+3]=255}g.putImageData(d,0,0);return new Promise(r=>c.toBlob(r,'image/png'))};
// capture checks of one analysed photo; f1 = first session of the wound (or null)
function check(r,first){const F=[],w=[],q=r.q;
  if(!r.area)F.push(first?'Yara tespit edilmedi. Yara kapanmış olabilir; bunu model belirleyemez, uzman değerlendirmesi gerekir.':'Yara tespit edilmedi. Yarayı ortalayıp net bir fotoğraf çekin.');
  if(r.edge)F.push('Yara kadrajın kenarına değiyor: alan eksik ölçülür. Biraz uzaklaşın.');
  if(q.sharpness<Q.s1)F.push('Fotoğraf çok bulanık.');else if(q.sharpness<Q.s5)w.push('Fotoğraf biraz bulanık; mümkünse yeniden çekin.');
  if(q.brightness<Q.b1)F.push('Fotoğraf çok karanlık.');if(q.brightness>Q.b99)F.push('Fotoğraf çok aydınlık.');if(q.overexposed>Q.o99)F.push('Parlama fazla: flaşı kapatın.');
  if(first&&Math.abs(r.W/r.H/(first.W/first.H)-1)>.02)F.push('Yön veya en-boy oranı ilk seanstan farklı.');else if(first&&(first.W!==r.W||first.H!==r.H))w.push('Çözünürlük ilk seanstan farklı; değişim görüntü yüzdesiyle hesaplanır.');
  const err=r.area?REL.find(x=>r.pct<=x[0])[1]:null;if(err&&r.pct<=1)w.push('Yara görüntüde çok küçük: ölçüm güvenilirliği düşük.');
  let bx=null;if(r.area){let a=r.W,c=r.H,d=0,e=0;for(let y=0;y<r.H;y++)for(let x=0;x<r.W;x++)if(r.mask[y*r.W+x]){a=Math.min(a,x);d=Math.max(d,x);c=Math.min(c,y);e=Math.max(e,y)}bx=[a,c,d,e]}
  return{F,w,box:bx,err}}
const shrink=async(cv,W,H)=>{const c=document.createElement('canvas'),z=Math.min(1,900/Math.max(W,H));c.width=W*z;c.height=H*z;c.getContext('2d').drawImage(cv,0,0,c.width,c.height);return new Promise(r=>c.toBlob(r,'image/jpeg',.88))};
$('b-an').onclick=async()=>{const b=blob,k=seq;$('b-an').disabled=true;$('res').hidden=true;say('Analiz ediliyor… Cihaza göre yarım dakika veya daha uzun sürebilir.');let r;try{r=await analyse(b)}catch(e){if(k===seq){say('Analiz başarısız: '+e.message,'bad');$('b-an').disabled=false}return}
  if(k!==seq)return;$('b-an').disabled=false;say('');const{F,w,box:bx,err}=check(r,first);
  const mk=await drawMask(r.mask,r.W,r.H,$('mk'));R={...r,F,box:bx,mk};await overlay(b,r.mask,r.W,r.H,$('cv'));$('r-a').textContent=`Yara alanı: ${nf(r.area)} piksel (görüntünün %${nf(r.pct,2)}'i)`;
  $('r-n').textContent=(err?`Bu boyuttaki yaralarda tipik alan hatası yaklaşık ±%${nf(err)}. `:'')+`Süre: ${nf(r.ms/1000,1)} sn. Çözünürlük: ${r.W}×${r.H}.`;
  $('r-c').innerHTML=F.map(x=>`<li style="color:var(--bad)"><b>Uygun değil:</b> ${esc(x)}</li>`).join('')+w.map(x=>`<li style="color:var(--warn)"><b>Dikkat:</b> ${esc(x)}</li>`).join('')||'<li>Çekim kontrolleri geçti.</li>';
  $('ov').checked=false;$('ov-l').hidden=!(F.length&&first);$('b-save').disabled=!!F.length;$('res').hidden=false};
$('b-mk').onclick=()=>{if(!R)return;const a=document.createElement('a');a.href=URL.createObjectURL(R.mk);a.download='maske.png';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5e3)};
$('ov').onchange=()=>$('b-save').disabled=!!R?.F.length&&!$('ov').checked;
$('b-save').onclick=async()=>{const nm=$('n-name').value.trim(),dt=$('c-date').value,isN=cur==='new';if(isN&&!nm)return say('Yara adı veya kodu girin.','bad');if(!dt||dt>today())return say('Geçerli bir seans tarihi girin.','bad');if(first&&dt<first.date)return say('Takip tarihi ilk seanstan önce olamaz.','bad');$('b-save').disabled=true;
  try{const ov=await shrink($('cv'),R.W,R.H);
    const v={date:dt,img:blob,ov,mk:R.mk,W:R.W,H:R.H,area:R.area,pct:R.pct,box:R.box,src,ok:!R.F.length,why:R.F},fw=+$('f-w').value;
    await tx(['wounds','visits'],'readwrite',t=>{const vs=t.objectStore('visits');if(isN)t.objectStore('wounds').add({owner:me,name:nm,loc:$('n-loc').value.trim()}).onsuccess=e=>vs.add({...v,wound:e.target.result});else vs.add({...v,wound:fw})});
    clear();$('n-name').value=$('n-loc').value='';say(isN?'Kaydedildi. Sonraki fotoğrafı "Takip Seansı" sekmesinden ekleyin.':'Seans kaydedildi. Sonucu "Değişim" sekmesinde görün.')}
  catch(e){say('Kaydedilemedi: '+(e?.name==='QuotaExceededError'?'cihazda yer kalmadı.':e?.message||e),'bad');$('b-save').disabled=false}};
/* ---- example records: public LUTSeg photos (CC BY 4.0), fetched from their source and analysed on this device ---- */
const DEMO=[[34,[1,2,3]],[20,[1,4]],[39,[1,2,3]],[37,[1,2]]],DAYS=['2026-11-24','2026-12-01','2026-12-08'];let demoRun=false;
const demoLeft=async()=>{const h=new Set((await wounds()).map(w=>w.demo));return DEMO.filter(([p])=>!h.has(p))};
async function demoUI(){$('demo').hidden=!demoRun&&!(await demoLeft()).length;$('b-demo').disabled=demoRun}
$('b-demo').onclick=async()=>{if(demoRun)return;demoRun=true;$('b-demo').disabled=true;const owner=me,todo=await demoLeft(),N=todo.reduce((a,[,v])=>a+v.length,0);let k=0;const st=(m,c='')=>$('d-msg').innerHTML=`<div class="msg ${c}">${esc(m)}</div>`;
  try{for(const[p,vs]of todo){let f=null;const out=[];for(const[i,v]of vs.entries()){if(me!==owner)return;st(`Hasta ${p}: ${i+1}. ziyaret analiz ediliyor (${++k}/${N}). Sayfayı kapatmayın.`);
      const q=await fetch(`https://huggingface.co/datasets/ksanchez84/LUTSeg/resolve/main/Images/Patient_${p}/P${p}T_${v}.jpg`);if(!q.ok)throw Error('örnek fotoğraf indirilemedi');const b=await q.blob(),r=await analyse(b),c=check(r,f),cv=document.createElement('canvas');await overlay(b,r.mask,r.W,r.H,cv);
      const x={date:DAYS[i],img:b,ov:await shrink(cv,r.W,r.H),mk:await drawMask(r.mask,r.W,r.H,document.createElement('canvas')),W:r.W,H:r.H,area:r.area,pct:r.pct,box:c.box,src:'LUTSeg',ok:i===0||!c.F.length,why:c.F};f??=x;out.push(x)}
    if(me!==owner)return;await tx(['wounds','visits'],'readwrite',t=>{t.objectStore('wounds').add({owner,name:'LUTSeg Hasta '+p,loc:'örnek kayıt',demo:p}).onsuccess=e=>out.forEach(x=>t.objectStore('visits').add({...x,wound:e.target.result}))});
    if(cur==='tr'){await fill($('t-w'));await trend()}}
    st('Örnek kayıtlar hesabınıza eklendi.')}
  catch(e){st('Örnek kayıtlar tamamlanamadı: '+(e?.message||e)+'. Tekrar deneyebilirsiniz; eklenenler korunur.','bad')}finally{demoRun=false;demoUI()}};
/* ---- change over time ---- */
// why a session is left out of the comparison (older records did not store it: only the shape can be re-checked)
const reason=(v,f)=>v.why?.length?v.why.join(' '):Math.abs(v.W/v.H/(f.W/f.H)-1)>.02?'Fotoğrafın en-boy oranı ilk seanstan farklı.':'';
// wound area (% of the photo) per session; sessions that are not comparable: hollow marker, dashed grey line
function chart(V,w){const H=300,L=46,R=w-24,T=44,B=H-62,top=Math.max(...V.map(v=>v.pct),.1)*1.2,st=[.1,.2,.5,1,2,5,10,20,25].find(x=>top/x<=5)||25,mx=Math.ceil(top/st)*st,
  X=i=>L+34+i*(R-L-68)/(V.length-1),Y=p=>B-p/mx*(B-T),d=x=>x.split('-').reverse().join('.'),gap=(R-L-68)/(V.length-1),every=Math.ceil(84/gap),vev=Math.ceil(56/gap);let g='',ln='',pt='',pi=null;
  for(let k=0;k<=Math.round(mx/st);k++){const p=k*st;g+=`<path d="M${L} ${Y(p)}H${R}" stroke="${k?'#e1e8e5':'#5b6965'}"/><text x="${L-8}" y="${Y(p)+4}" text-anchor="end">${nf(p,st<1?1:0)}</text>`}
  g+=`<path d="M${L} ${T-8}V${B}" stroke="#5b6965"/>`;
  V.forEach((v,i)=>{if(v.ok){if(pi!==null)ln+=`<path d="M${X(pi)} ${Y(V[pi].pct)}L${X(i)} ${Y(v.pct)}" stroke="#0f5c4d" stroke-width="2.5"/>`;pi=i}else if(i)ln+=`<path d="M${X(i-1)} ${Y(V[i-1].pct)}L${X(i)} ${Y(v.pct)}" stroke="#7b8985" stroke-width="2" stroke-dasharray="5 5"/>`;
    pt+=`<circle cx="${X(i)}" cy="${Y(v.pct)}" r="5.5" ${v.ok?'fill="#0f5c4d"':'fill="#fff" stroke="#7b8985" stroke-width="2"'}/>`;if(i%vev===0||i===V.length-1)pt+=`<text x="${X(i)}" y="${Y(v.pct)-13}" text-anchor="middle" font-weight="700" fill="#17211e">%${nf(v.pct,1)}</text>`;
    if(i%every===0)pt+=`<text x="${X(i)}" y="${B+20}" text-anchor="middle">${d(v.date)}</text>`});
  return`<h3>Karşılaştırma grafiği</h3><svg viewBox="0 0 ${w} ${H}" role="img" aria-label="Yara alanı, görüntünün yüzdesi: ${V.map(v=>d(v.date)+' %'+nf(v.pct,1)+(v.ok?'':' (karşılaştırılamaz)')).join(', ')}" style="width:100%;display:block" font-size="13" fill="#5b6965"><text x="4" y="18">Yara alanı (görüntünün %'si)</text>${g}${ln}${pt}<text x="${(L+R)/2}" y="${H-16}" text-anchor="middle">Seans tarihi</text></svg><p class="note">● Karşılaştırılabilir seans${V.some(v=>!v.ok)?' &nbsp; ○ Karşılaştırılamayan seans (yalnızca bilgi)':''}. ±%${UNC}'den küçük değişimler ölçüm belirsizliği içindedir.</p>`}
let urls=[];async function trend(){const id=+$('t-w').value,o=$('t-out');urls.forEach(URL.revokeObjectURL);urls=[];if(!id){o.innerHTML='<p>Henüz kayıtlı yara yok.</p>';return}
  const V=await visits(id),dm=(await wounds()).find(w=>w.id===id)?.demo,f=V[0],pc=(a,b)=>100*(a.pct-b.pct)/b.pct,sg=x=>(x>0?'+':x<0?'−':'')+'%'+nf(Math.abs(x),1);let pv=null;
  const rows=V.map((v,i)=>{let a='—',b='—',c=i?'':'Referans';if(i&&v.ok){const d=pc(v,f);a=sg(d);b=pv?sg(pc(v,pv)):'—';c=Math.abs(d)<UNC?'Ölçüm belirsizliği içinde':d<0?'Küçülme':'Büyüme'}else if(i)c='Karşılaştırılamaz'+(reason(v,f)?'<br><span class="note">'+esc(reason(v,f))+'</span>':'');if(v.ok)pv=v;return`<tr><td>${v.date.split('-').reverse().join('.')}</td><td>${nf(v.area)}</td><td>%${nf(v.pct,2)}</td><td>${a}</td><td>${b}</td><td>${c}</td><td>${i||V.length===1?`<button class="d" data-v="${v.id}">Sil</button>`:''}</td></tr>`});
  const svg=V.length>1?chart(V,Math.max(300,o.clientWidth||600)):'<p class="note">Karşılaştırma grafiği ikinci seanstan sonra burada görünür.</p>';
  o.innerHTML=(dm?`<p class="note">Fotoğraflar: <a href="https://huggingface.co/datasets/ksanchez84/LUTSeg" target="_blank" rel="noopener">LUTSeg</a> veri seti (CC BY 4.0), Hasta ${dm}. Ziyaret sırası gerçek, tarihler temsilîdir.</p>`:'')+`<div class="tw"><table><thead><tr><th>Tarih<th>Alan (piksel)<th>Görüntü payı<th>İlk seansa göre<th>Öncekine göre<th>Yorum<th></tr></thead><tbody>${rows.join('')}</tbody></table></div><div class="gal" style="margin:16px 0">${V.map(v=>{const im=(b,t)=>{if(!b)return'';const u=URL.createObjectURL(b);urls.push(u);return`<img src="${u}" alt="${t}">`};return`<figure><div class="${v.mk?'vis':''}">${im(v.ov,'Yara bölgesi işaretli seans fotoğrafı')}${im(v.mk,'Maske')}</div><figcaption>${v.date.split('-').reverse().join('.')}</figcaption></figure>`}).join('')}</div>${svg}<button class="d" id="t-del">Yarayı ve tüm seansları sil</button>`;
  o.querySelectorAll('[data-v]').forEach(b=>b.onclick=async()=>{if(!confirm('Bu seans silinsin mi?'))return;if(V.length===1)await wipe(id,V);else await tx(['visits'],'readwrite',t=>t.objectStore('visits').delete(+b.dataset.v));tab('tr')});
  $('t-del').onclick=async()=>{if(confirm('Bu yara ve tüm seansları silinsin mi? Geri alınamaz.')){await wipe(id,V);tab('tr')}}}
const wipe=(id,V)=>tx(['wounds','visits'],'readwrite',t=>{t.objectStore('wounds').delete(id);V.forEach(v=>t.objectStore('visits').delete(v.id))});

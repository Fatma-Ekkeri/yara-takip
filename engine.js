// Same steps as wound_infer.py: letterbox 768 (Pillow bilinear), ImageNet normalisation, h-flip TTA, mean of the models, back to original size, threshold 0.45
export const SIZE=768, THR=0.45, MEAN=[0.485,0.456,0.406], STD=[0.229,0.224,0.225];
const even=v=>{const f=Math.floor(v),d=v-f;return d<.5?f:d>.5?f+1:(f%2?f+1:f)}; // Python round()
function coeffs(inS,outS){ // Pillow's antialiased triangle filter
  const sc=inS/outS, fs=Math.max(sc,1), out=[];
  for(let i=0;i<outS;i++){const c=(i+.5)*sc; const a=Math.max(0,Math.trunc(c-fs+.5)), b=Math.min(inS,Math.trunc(c+fs+.5));
    const w=[];let s=0;for(let x=a;x<b;x++){const v=Math.max(0,1-Math.abs((x-c+.5)/fs));w.push(v);s+=v} out.push([a,w.map(v=>v/s)])}
  return out}
export function resize(src,w,h,nw,nh,ch,u8){
  const cx=coeffs(w,nw),cy=coeffs(h,nh),A=u8?Uint8ClampedArray:Float32Array,r=u8?v=>Math.floor(v+.5):v=>v;
  const t=new A(nw*h*ch),o=new A(nw*nh*ch);
  for(let y=0;y<h;y++)for(let x=0;x<nw;x++){const[a,ws]=cx[x];for(let c=0;c<ch;c++){let s=0;for(let k=0;k<ws.length;k++)s+=src[(y*w+a+k)*ch+c]*ws[k];t[(y*nw+x)*ch+c]=r(s)}}
  for(let y=0;y<nh;y++){const[a,ws]=cy[y];for(let i=0;i<nw*ch;i++){let s=0;for(let k=0;k<ws.length;k++)s+=t[(a+k)*nw*ch+i]*ws[k];o[y*nw*ch+i]=r(s)}}
  return o}
export async function segment(ort,sessions,rgb,W,H){
  const sc=Math.min(SIZE/W,SIZE/H),nw=Math.max(1,even(W*sc)),nh=Math.max(1,even(H*sc)),pl=(SIZE-nw)>>1,pt=(SIZE-nh)>>1;
  const s=resize(rgb,W,H,nw,nh,3,true),N=SIZE*SIZE,x=new Float32Array(3*N),xf=new Float32Array(3*N);
  for(let c=0;c<3;c++){x.fill(-MEAN[c]/STD[c],c*N,(c+1)*N);
    for(let y=0;y<nh;y++)for(let i=0;i<nw;i++)x[c*N+(y+pt)*SIZE+i+pl]=(s[(y*nw+i)*3+c]/255-MEAN[c])/STD[c];
    for(let y=0;y<SIZE;y++)for(let i=0;i<SIZE;i++)xf[c*N+y*SIZE+i]=x[c*N+y*SIZE+SIZE-1-i]}
  const p=new Float32Array(N),k=1/(2*sessions.length),sg=v=>1/(1+Math.exp(-v));
  for(const m of sessions){
    for(const[d,fl]of[[x,0],[xf,1]]){const t=new ort.Tensor('float32',d,[1,3,SIZE,SIZE]);const r=await m.run({x:t});const l=r.logits.data;
      for(let y=0;y<SIZE;y++)for(let i=0;i<SIZE;i++)p[y*SIZE+i]+=k*sg(l[y*SIZE+(fl?SIZE-1-i:i)]);r.logits.dispose?.()}}
  const crop=new Float32Array(nw*nh);for(let y=0;y<nh;y++)for(let i=0;i<nw;i++)crop[y*nw+i]=p[(y+pt)*SIZE+i+pl];
  const prob=resize(crop,nw,nh,W,H,1,false),mask=new Uint8Array(W*H);let area=0,max=0;
  for(let i=0;i<mask.length;i++){if(prob[i]>max)max=prob[i];if(prob[i]>=THR){mask[i]=1;area++}}
  return{mask,area,max,pct:100*area/(W*H)}}
export async function decode(blob){const b=await createImageBitmap(blob,{colorSpaceConversion:'none'});const c=new OffscreenCanvas(b.width,b.height),g=c.getContext('2d');g.drawImage(b,0,0);
  const d=g.getImageData(0,0,b.width,b.height).data,r=new Uint8ClampedArray(b.width*b.height*3);for(let i=0,j=0;i<d.length;i+=4){r[j++]=d[i];r[j++]=d[i+1];r[j++]=d[i+2]}return{rgb:r,W:b.width,H:b.height}}

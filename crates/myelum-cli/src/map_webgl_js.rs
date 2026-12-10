//! Self-contained offline WebGL2 renderer and interactive HUD script for `myelum map` (`Pilon 4`).
//!
//! Zero external URLs, zero CDN dependencies, fade-only smooth transitions,
//! zero full-screen flashing, and `textContent`-only DOM updates.

/// Embedded WebGL2 + fallback 3D engine for the Poincare `D^2` x altitude `z` map.
pub(crate) const MAP_WEBGL_JS: &str = r#"(function(){
'use strict';
const raw=document.getElementById('m-data').textContent;
const D=JSON.parse(raw);
const dirs=D.dirs||[],crates=D.crates||[],nodes=D.nodes||[],edges=D.edges||[];
const snaps=D.snapshots||[],bvh=D.bvh||[];
const SCAR_NAMES=['large>450L','antibody','cycle-scc','upward-dz','stale','high-churn'];
const fullPath=n=>(dirs[n[0]]?dirs[n[0]]+'/':'')+n[1];
const cv=document.getElementById('c');
const reduced=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const lerpK=reduced?1.0:0.14;

const S={
  yaw:0.62,pitch:0.56,dist:2.75,tx:0,ty:0.32,tz:0,
  tYaw:0.62,tPitch:0.56,tDist:2.75,tTx:0,tTy:0.32,tTz:0,
  heat:true,upOnly:false,scars:true,showBvh:false,
  snap:0,sel:-1,q:'',drag:0,lx:0,ly:0,dx0:0,dy0:0
};

const pts=nodes.map(n=>[n[3]/32768,n[5]/32768*1.15,n[4]/32768]);
const adjIn=nodes.map(()=>[]),adjOut=nodes.map(()=>[]);
for(let i=0;i<edges.length;i++){
  const e=edges[i];
  if(e[0]<nodes.length&&e[1]<nodes.length){adjOut[e[0]].push(e);adjIn[e[1]].push(e);}
}

const elStats=document.getElementById('stats');
const elInsp=document.getElementById('insp');
const elSnap=document.getElementById('snap');
const elSnapLbl=document.getElementById('snap-lbl');
const elSearch=document.getElementById('q');
elSnap.max=String(snaps.length);

function setText(el,s){el.textContent=s;}
function row(parent,k,v,cls){
  const d=document.createElement('div');d.className='kv';
  const sk=document.createElement('span');sk.className='k';sk.textContent=k;
  const sv=document.createElement('span');sv.className=cls||'v';sv.textContent=v;
  d.appendChild(sk);d.appendChild(sv);parent.appendChild(d);
}

function updateStats(){
  const m=D.meta||{};
  setText(elStats,
    'Nodes '+nodes.length+' | Edges '+edges.length+
    ' | Upward dz>0: '+(m.upwardEdges||0)+
    ' | Cycle SCCs: '+(m.cycleSccs||0)+
    ' | LBVH: '+(m.lbvhNodes||0)+'x32B');
}

function updateSnapLabel(){
  if(S.snap===0){setText(elSnapLbl,'HEAD (all '+nodes.length+' files)');return;}
  const sn=snaps[S.snap-1];
  setText(elSnapLbl,sn?('#'+S.snap+' '+sn[0]+' ('+sn[2].length+' files): '+sn[1]):'HEAD');
}

function activeSnapSet(){
  if(S.snap<=0||S.snap>snaps.length)return null;
  const sn=snaps[S.snap-1];
  const core=new Set(sn[2]);
  const hop=new Set();
  for(const id of core){
    for(const e of adjIn[id])hop.add(e[0]);
    for(const e of adjOut[id])hop.add(e[1]);
  }
  return {core,hop};
}

function nodeVisibleFactor(i,snapSet,qLow){
  let f=1.0;
  if(snapSet){
    if(snapSet.core.has(i))f=1.0;
    else if(snapSet.hop.has(i))f=0.55;
    else f=0.14;
  }
  if(qLow){
    const p=fullPath(nodes[i]).toLowerCase();
    const cr=(crates[nodes[i][2]]||'').toLowerCase();
    if(!p.includes(qLow)&&!cr.includes(qLow))f=Math.min(f,0.10);
  }
  return f;
}

function heatColor(h,crateIdx){
  if(S.heat){
    const t=Math.min(1,Math.max(0,h/65535));
    if(t<0.5){
      const k=t*2;
      return [0.16+0.12*k,0.58+0.26*k,0.88-0.25*k];
    }
    const k=(t-0.5)*2;
    return [0.28+0.70*k,0.84-0.46*k,0.63-0.42*k];
  }
  const pal=[[0.31,0.74,0.96],[0.45,0.85,0.62],[0.95,0.72,0.34],[0.76,0.58,0.96],[0.94,0.52,0.66],[0.55,0.82,0.86]];
  return pal[crateIdx%pal.length];
}

function renderInspector(){
  elInsp.textContent='';
  if(S.sel<0||S.sel>=nodes.length){
    const p=document.createElement('div');
    p.className='hint';
    p.textContent='Click any node to inspect Poincare D2 coords, SCC altitude, blast heat, and edges. Drag=orbit, Shift+drag=pan, Wheel=zoom, R=reset.';
    elInsp.appendChild(p);
    return;
  }
  const n=nodes[S.sel];
  const title=document.createElement('div');
  title.className='ititle';
  title.textContent=fullPath(n);
  elInsp.appendChild(title);
  row(elInsp,'Crate',crates[n[2]]||'root');
  row(elInsp,'Poincare D2','('+(n[3]/32768).toFixed(3)+', '+(n[4]/32768).toFixed(3)+')');
  row(elInsp,'Altitude z',(n[5]/32768).toFixed(3)+' (SCC #'+n[8]+', size '+n[9]+')');
  row(elInsp,'Blast Heat',Math.round(n[6]*100/65535)+'% | LOC '+n[7]+' | Churn '+n[11]);
  const flags=[];
  for(let b=0;b<SCAR_NAMES.length;b++)if(n[10]&(1<<b))flags.push(SCAR_NAMES[b]);
  row(elInsp,'Scars',flags.length?flags.join(', '):'clean',flags.length?'warn':'ok');
  const upOut=adjOut[S.sel].filter(e=>e[2]===1);
  row(elInsp,'Imports / Callers',adjOut[S.sel].length+' out / '+adjIn[S.sel].length+' in'+(upOut.length?' ('+upOut.length+' upward dz>0)':''),upOut.length?'bad':'v');
  const list=document.createElement('div');list.className='elist';
  const show=adjOut[S.sel].slice(0,6);
  for(const e of show){
    const item=document.createElement('div');
    item.className=e[2]===1?'ei bad':'ei';
    item.textContent=(e[2]===1?'[UP dz>0] -> ':'-> ')+fullPath(nodes[e[1]]);
    list.appendChild(item);
  }
  if(show.length)elInsp.appendChild(list);
}

function matMul(a,b){
  const o=new Float32Array(16);
  for(let c=0;c<4;c++)for(let r=0;r<4;r++)
    o[c*4+r]=a[r]*b[c*4]+a[4+r]*b[c*4+1]+a[8+r]*b[c*4+2]+a[12+r]*b[c*4+3];
  return o;
}

function makeMvp(w,h){
  const aspect=Math.max(0.2,w/Math.max(1,h));
  const f=1/Math.tan(0.68/2),zn=0.05,zf=40;
  const P=new Float32Array([f/aspect,0,0,0,0,f,0,0,0,0,(zf+zn)/(zn-zf),-1,0,0,(2*zf*zn)/(zn-zf),0]);
  const cp=Math.cos(S.pitch),sp=Math.sin(S.pitch),cy=Math.cos(S.yaw),sy=Math.sin(S.yaw);
  const ex=S.tx+S.dist*cp*cy,ey=S.ty+S.dist*sp,ez=S.tz+S.dist*cp*sy;
  let fx=S.tx-ex,fy=S.ty-ey,fz=S.tz-ez;
  const fl=Math.hypot(fx,fy,fz)||1;fx/=fl;fy/=fl;fz/=fl;
  let rx=-fz,ry=0,rz=fx;
  const rl=Math.hypot(rx,ry,rz)||1;rx/=rl;ry/=rl;rz/=rl;
  const ux=ry*fz-rz*fy,uy=rz*fx-rx*fz,uz=rx*fy-ry*fx;
  const V=new Float32Array([
    rx,ux,-fx,0,ry,uy,-fy,0,rz,uz,-fz,0,
    -(rx*ex+ry*ey+rz*ez),-(ux*ex+uy*ey+uz*ez),fx*ex+fy*ey+fz*ez,1
  ]);
  return matMul(P,V);
}

function project(mvp,p,w,h){
  const x=mvp[0]*p[0]+mvp[4]*p[1]+mvp[8]*p[2]+mvp[12];
  const y=mvp[1]*p[0]+mvp[5]*p[1]+mvp[9]*p[2]+mvp[13];
  const z=mvp[2]*p[0]+mvp[6]*p[1]+mvp[10]*p[2]+mvp[14];
  const cw=mvp[3]*p[0]+mvp[7]*p[1]+mvp[11]*p[2]+mvp[15];
  if(cw<=0.01)return null;
  return [(x/cw*0.5+0.5)*w,(0.5-y/cw*0.5)*h,z/cw];
}

const gl=cv.getContext('webgl2',{antialias:true,alpha:false});
let lineProg=null,ptProg=null,lineBuf=null,ptBuf=null;

function compile(type,src){
  const sh=gl.createShader(type);gl.shaderSource(sh,src);gl.compileShader(sh);
  return gl.getShaderParameter(sh,gl.COMPILE_STATUS)?sh:null;
}
function link(vs,fs){
  const p=gl.createProgram();
  const s1=compile(gl.VERTEX_SHADER,vs),s2=compile(gl.FRAGMENT_SHADER,fs);
  if(!s1||!s2)return null;
  gl.attachShader(p,s1);gl.attachShader(p,s2);gl.linkProgram(p);
  return gl.getProgramParameter(p,gl.LINK_STATUS)?p:null;
}

if(gl){
  lineProg=link(
    '#version 300 es\nprecision mediump float;layout(location=0)in vec3 aP;layout(location=1)in vec4 aC;uniform mat4 uM;out vec4 vC;void main(){vC=aC;gl_Position=uM*vec4(aP,1.0);}',
    '#version 300 es\nprecision mediump float;in vec4 vC;out vec4 o;void main(){o=vC;}'
  );
  ptProg=link(
    '#version 300 es\nprecision mediump float;layout(location=0)in vec3 aP;layout(location=1)in vec4 aC;layout(location=2)in float aS;layout(location=3)in float aH;uniform mat4 uM;uniform float uDpr;out vec4 vC;out float vH;void main(){vC=aC;vH=aH;vec4 cp=uM*vec4(aP,1.0);gl_Position=cp;gl_PointSize=clamp(aS*uDpr/max(0.55,cp.w),4.0,42.0);}',
    '#version 300 es\nprecision mediump float;in vec4 vC;in float vH;out vec4 o;void main(){vec2 d=gl_PointCoord-vec2(0.5);float r=length(d);if(r>0.5)discard;float core=smoothstep(0.28,0.12,r);float ring=vH*smoothstep(0.49,0.36,r)*smoothstep(0.24,0.34,r);float glow=smoothstep(0.5,0.16,r)*0.35;float a=clamp((core+ring*0.85+glow)*vC.a,0.0,1.0);vec3 col=mix(vC.rgb,vec3(0.98,0.78,0.35),ring*0.75);o=vec4(col,a);}'
  );
  lineBuf=gl.createBuffer();
  ptBuf=gl.createBuffer();
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
  gl.enable(gl.DEPTH_TEST);
}

const ringVerts=[];
for(const rad of [0.5,0.85,1.0]){
  const segs=72;
  for(let i=0;i<segs;i++){
    const a0=i/segs*Math.PI*2,a1=(i+1)/segs*Math.PI*2;
    const al=rad>0.95?0.26:0.12;
    ringVerts.push(Math.cos(a0)*rad,0,Math.sin(a0)*rad,0.28,0.45,0.68,al);
    ringVerts.push(Math.cos(a1)*rad,0,Math.sin(a1)*rad,0.28,0.45,0.68,al);
  }
}

function pushBox(arr,b){
  const x0=b[0]/32768,y0=b[2]/32768*1.15,z0=b[1]/32768;
  const x1=b[3]/32768,y1=b[5]/32768*1.15,z1=b[4]/32768;
  const c=[[x0,y0,z0],[x1,y0,z0],[x1,y0,z1],[x0,y0,z1],[x0,y1,z0],[x1,y1,z0],[x1,y1,z1],[x0,y1,z1]];
  const seg=[[0,1],[1,2],[2,3],[3,0],[4,5],[5,6],[6,7],[7,4],[0,4],[1,5],[2,6],[3,7]];
  for(const s of seg){
    arr.push(c[s[0]][0],c[s[0]][1],c[s[0]][2],0.30,0.75,0.65,0.24);
    arr.push(c[s[1]][0],c[s[1]][1],c[s[1]][2],0.30,0.75,0.65,0.24);
  }
}

const curAlpha=nodes.map(()=>1.0);
let lastMvp=null;

function draw(){
  const dpr=Math.min(2,window.devicePixelRatio||1);
  const w=cv.clientWidth||window.innerWidth,h=cv.clientHeight||window.innerHeight;
  if(cv.width!==Math.floor(w*dpr)||cv.height!==Math.floor(h*dpr)){cv.width=Math.floor(w*dpr);cv.height=Math.floor(h*dpr);}
  S.yaw+=(S.tYaw-S.yaw)*lerpK;S.pitch+=(S.tPitch-S.pitch)*lerpK;S.dist+=(S.tDist-S.dist)*lerpK;
  S.tx+=(S.tTx-S.tx)*lerpK;S.ty+=(S.tTy-S.ty)*lerpK;S.tz+=(S.tTz-S.tz)*lerpK;
  const mvp=makeMvp(w,h);lastMvp=mvp;
  const snapSet=activeSnapSet(),qLow=S.q.trim().toLowerCase();
  for(let i=0;i<nodes.length;i++){
    const tgt=nodeVisibleFactor(i,snapSet,qLow);
    curAlpha[i]+=(tgt-curAlpha[i])*lerpK;
  }

  if(!gl||!lineProg||!ptProg){draw2d(mvp,w,h,dpr);requestAnimationFrame(draw);return;}
  gl.viewport(0,0,cv.width,cv.height);
  gl.clearColor(0.043,0.059,0.090,1.0);
  gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);

  const lv=ringVerts.slice();
  if(S.showBvh)for(const b of bvh)pushBox(lv,b);
  for(let i=0;i<edges.length;i++){
    const e=edges[i],up=e[2]===1;
    if(S.upOnly&&!up)continue;
    const p0=pts[e[0]],p1=pts[e[1]];
    if(!p0||!p1)continue;
    const vis=Math.min(curAlpha[e[0]],curAlpha[e[1]]);
    const selBoost=(S.sel===e[0]||S.sel===e[1])?1.0:0.0;
    const a=up?Math.min(0.95,(0.72+0.23*selBoost)*Math.max(0.35,vis)):((0.18+0.55*selBoost)*vis);
    const col=up?[0.98,0.28,0.34]:(selBoost>0?[0.55,0.85,1.0]:[0.24,0.44,0.68]);
    lv.push(p0[0],p0[1],p0[2],col[0],col[1],col[2],a);
    lv.push(p1[0],p1[1],p1[2],col[0],col[1],col[2],a);
  }
  gl.useProgram(lineProg);
  gl.uniformMatrix4fv(gl.getUniformLocation(lineProg,'uM'),false,mvp);
  gl.bindBuffer(gl.ARRAY_BUFFER,lineBuf);
  gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(lv),gl.DYNAMIC_DRAW);
  gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,false,28,0);
  gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,4,gl.FLOAT,false,28,12);
  gl.depthMask(false);
  gl.drawArrays(gl.LINES,0,lv.length/7);

  const pv=new Float32Array(nodes.length*9);
  for(let i=0;i<nodes.length;i++){
    const n=nodes[i],p=pts[i],c=heatColor(n[6],n[2]);
    const isSel=i===S.sel;
    const hasScar=S.scars&&n[10]!==0;
    const sz=(isSel?30:(11+Math.min(16,Math.sqrt(n[7])*0.65)+(S.heat?n[6]/65535*9:0)));
    const o=i*9;
    pv[o]=p[0];pv[o+1]=p[1];pv[o+2]=p[2];
    pv[o+3]=isSel?1.0:c[0];pv[o+4]=isSel?0.97:c[1];pv[o+5]=isSel?0.85:c[2];
    pv[o+6]=isSel?1.0:curAlpha[i];
    pv[o+7]=sz;
    pv[o+8]=(hasScar||isSel)?1.0:(S.heat&&n[6]>38000?0.6:0.0);
  }
  gl.useProgram(ptProg);
  gl.uniformMatrix4fv(gl.getUniformLocation(ptProg,'uM'),false,mvp);
  gl.uniform1f(gl.getUniformLocation(ptProg,'uDpr'),dpr);
  gl.bindBuffer(gl.ARRAY_BUFFER,ptBuf);
  gl.bufferData(gl.ARRAY_BUFFER,pv,gl.DYNAMIC_DRAW);
  gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,false,36,0);
  gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,4,gl.FLOAT,false,36,12);
  gl.enableVertexAttribArray(2);gl.vertexAttribPointer(2,1,gl.FLOAT,false,36,28);
  gl.enableVertexAttribArray(3);gl.vertexAttribPointer(3,1,gl.FLOAT,false,36,32);
  gl.drawArrays(gl.POINTS,0,nodes.length);
  gl.depthMask(true);
  requestAnimationFrame(draw);
}

function draw2d(mvp,w,h,dpr){
  const ctx=cv.getContext('2d');if(!ctx)return;
  ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.fillStyle='#0b0f17';ctx.fillRect(0,0,w,h);
  for(const e of edges){
    const up=e[2]===1;if(S.upOnly&&!up)continue;
    const a=project(mvp,pts[e[0]],w,h),b=project(mvp,pts[e[1]],w,h);
    if(!a||!b)continue;
    ctx.strokeStyle=up?'rgba(255,77,90,0.8)':'rgba(64,116,178,0.22)';
    ctx.beginPath();ctx.moveTo(a[0],a[1]);ctx.lineTo(b[0],b[1]);ctx.stroke();
  }
  for(let i=0;i<nodes.length;i++){
    const pr=project(mvp,pts[i],w,h);if(!pr)continue;
    const c=heatColor(nodes[i][6],nodes[i][2]);
    ctx.fillStyle='rgba('+Math.round(c[0]*255)+','+Math.round(c[1]*255)+','+Math.round(c[2]*255)+','+curAlpha[i].toFixed(2)+')';
    ctx.beginPath();ctx.arc(pr[0],pr[1],i===S.sel?6:3.5,0,Math.PI*2);ctx.fill();
  }
}

cv.addEventListener('mousedown',e=>{S.drag=(e.button===2||e.shiftKey)?2:1;S.lx=e.clientX;S.ly=e.clientY;S.dx0=0;S.dy0=0;});
window.addEventListener('mouseup',e=>{
  if(S.drag===1&&Math.hypot(S.dx0,S.dy0)<5&&lastMvp){
    const r=cv.getBoundingClientRect(),mx=e.clientX-r.left,my=e.clientY-r.top;
    let best=-1,bestD=20;
    for(let i=0;i<nodes.length;i++){
      const pr=project(lastMvp,pts[i],r.width,r.height);if(!pr)continue;
      const d=Math.hypot(pr[0]-mx,pr[1]-my);
      if(d<bestD){bestD=d;best=i;}
    }
    S.sel=best;renderInspector();
  }
  S.drag=0;
});
window.addEventListener('mousemove',e=>{
  if(!S.drag)return;
  const dx=e.clientX-S.lx,dy=e.clientY-S.ly;S.lx=e.clientX;S.ly=e.clientY;S.dx0+=dx;S.dy0+=dy;
  if(S.drag===1){S.tYaw-=dx*0.007;S.tPitch=Math.max(-1.42,Math.min(1.42,S.tPitch+dy*0.007));}
  else{S.tTx-=dx*0.0025*S.tDist;S.tTy+=dy*0.0025*S.tDist;}
});
cv.addEventListener('contextmenu',e=>e.preventDefault());
cv.addEventListener('wheel',e=>{e.preventDefault();S.tDist=Math.max(0.65,Math.min(8.5,S.tDist*(1+e.deltaY*0.001)));},{passive:false});
function resetCam(){S.tYaw=0.62;S.tPitch=0.56;S.tDist=2.75;S.tTx=0;S.tTy=0.32;S.tTz=0;}
cv.addEventListener('dblclick',resetCam);
window.addEventListener('keydown',e=>{if((e.key==='r'||e.key==='R')&&document.activeElement!==elSearch)resetCam();});

document.getElementById('t-heat').onchange=e=>{S.heat=e.target.checked;};
document.getElementById('t-up').onchange=e=>{S.upOnly=e.target.checked;};
document.getElementById('t-scar').onchange=e=>{S.scars=e.target.checked;};
document.getElementById('t-bvh').onchange=e=>{S.showBvh=e.target.checked;};
document.getElementById('btn-rst').onclick=resetCam;
elSnap.oninput=e=>{S.snap=Number(e.target.value)||0;updateSnapLabel();};
elSearch.oninput=e=>{S.q=e.target.value||'';};

updateStats();updateSnapLabel();renderInspector();requestAnimationFrame(draw);
})();"#;

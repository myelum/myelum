//! Self-contained offline WebGL2 renderer and interactive HUD script for `myelum map` (`Pilon 4`).
//!
//! Zero external URLs, zero CDN dependencies, fade-only smooth transitions,
//! zero full-screen flashing, and `textContent`-only DOM updates.

/// Embedded WebGL2 + fallback 3D engine for the Poincare `D^2` x altitude `z` map.
pub(crate) const MAP_WEBGL_JS: &str = r#"(function(){
'use strict';
const D=JSON.parse(document.getElementById('m-data').textContent);
const dirs=D.dirs||[],crates=D.crates||[],nodes=D.nodes||[],edges=D.edges||[];
const snaps=D.snapshots||[],bvh=D.bvh||[],meta=D.meta||{};
const SCAR_NAMES=['large>450L','antibody','cycle-scc','upward-dz','stale','high-churn'];
const fullPath=n=>(dirs[n[0]]?dirs[n[0]]+'/':'')+n[1];
const cv=document.getElementById('c');
const reduced=window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const lerpK=reduced?1.0:0.14,Z_SCALE=0.68;

const S={
  yaw:1.58,pitch:0.46,dist:2.92,tx:0.0,ty:0.24,tz:0.0,
  tYaw:1.58,tPitch:0.46,tDist:2.92,tTx:0.0,tTy:0.24,tTz:0.0,
  heat:true,upOnly:false,scars:true,showBvh:false,labels:true,
  snap:0,sel:-1,hov:-1,q:'',drag:0,lx:0,ly:0,dx0:0,dy0:0
};

const pts=nodes.map(n=>[n[3]/32768,n[5]/32768*Z_SCALE,n[4]/32768]);
const adjIn=nodes.map(()=>[]),adjOut=nodes.map(()=>[]);
for(let i=0;i<edges.length;i++){
  const e=edges[i];
  if(e[0]<nodes.length&&e[1]<nodes.length){adjOut[e[0]].push(e);adjIn[e[1]].push(e);}
}

let topHot=-1;
for(let i=0;i<nodes.length;i++)if(topHot<0||nodes[i][6]>nodes[topHot][6])topHot=i;
S.sel=topHot;

const crateAnchors=[];
{const acc=new Map();
for(let i=0;i<nodes.length;i++){
  const c=nodes[i][2],p=pts[i];let a=acc.get(c);
  if(!a){a=[0,0,0,0,0];acc.set(c,a);}
  a[0]+=p[0];a[1]+=p[1];a[2]+=p[2];a[3]++;if(p[1]>a[4])a[4]=p[1];
}
acc.forEach((a,c)=>{
  if(a[3]>0){const cx=a[0]/a[3],cz=a[2]/a[3],r=Math.hypot(cx,cz)||1,sc=Math.min(1.06,r+0.14)/r;
    crateAnchors.push({name:crates[c]||'root',p:[cx*sc,Math.min(0.76,a[4]+0.08),cz*sc]});}
});}

const elStats=document.getElementById('stats'),elInsp=document.getElementById('insp');
const elSnap=document.getElementById('snap'),elSnapLbl=document.getElementById('snap-lbl');
const elSearch=document.getElementById('q'),elLbls=document.getElementById('lbls');
elSnap.max=String(snaps.length);

const lblEls=crateAnchors.map(ca=>{
  const d=document.createElement('div');d.className='clbl';d.textContent=ca.name;
  d.onclick=()=>{S.q=S.q===ca.name?'':ca.name;elSearch.value=S.q;updateLabelActive();};
  elLbls.appendChild(d);return d;
});
function updateLabelActive(){const ql=S.q.trim().toLowerCase();for(let i=0;i<lblEls.length;i++)lblEls[i].className=(ql&&crateAnchors[i].name.toLowerCase()===ql)?'clbl act':'clbl';}
function row(parent,k,v,cls){const d=document.createElement('div'),sk=document.createElement('span'),sv=document.createElement('span');d.className='kv';sk.className='k';sk.textContent=k;sv.className=cls||'v';sv.textContent=v;d.appendChild(sk);d.appendChild(sv);parent.appendChild(d);}
function updateStats(){elStats.textContent=nodes.length+' files \u00b7 '+edges.length+' edges \u00b7 '+(meta.cycleSccs||0)+' cycles';}
function updateSnapLabel(){if(S.snap===0){elSnapLbl.textContent='HEAD';elSnapLbl.title='HEAD ('+nodes.length+' files)';return;}const sn=snaps[S.snap-1];elSnapLbl.textContent=sn?(sn[0]+' ('+sn[2].length+')'):'HEAD';elSnapLbl.title=sn?('#'+S.snap+' '+sn[0]+': '+sn[1]):'HEAD';}
function activeSnapSet(){if(S.snap<=0||S.snap>snaps.length)return null;const sn=snaps[S.snap-1],core=new Set(sn[2]),hop=new Set();for(const id of core){for(const e of adjIn[id])hop.add(e[0]);for(const e of adjOut[id])hop.add(e[1]);}return {core,hop};}
function nodeVisibleFactor(i,snapSet,qLow){let f=1.0;if(snapSet)f=snapSet.core.has(i)?1.0:(snapSet.hop.has(i)?0.55:0.14);if(qLow){const p=fullPath(nodes[i]).toLowerCase(),cr=(crates[nodes[i][2]]||'').toLowerCase();if(!p.includes(qLow)&&!cr.includes(qLow))f=Math.min(f,0.10);}return f;}

function heatColor(h,crateIdx){
  if(S.heat){
    const t=Math.min(1,Math.max(0,h/65535));
    if(t<0.38){const k=t/0.38;return [0.22+0.02*k,0.70+0.18*k,0.98-0.18*k];}
    if(t<0.72){const k=(t-0.38)/0.34;return [0.24+0.74*k,0.88-0.28*k,0.80-0.56*k];}
    const k=(t-0.72)/0.28;return [0.98+0.02*k,0.60-0.28*k,0.24-0.06*k];
  }
  const pal=[[0.28,0.78,0.98],[0.26,0.86,0.72],[0.98,0.66,0.26],[0.64,0.58,0.98],[0.96,0.48,0.66],[0.45,0.88,0.92]];
  return pal[crateIdx%pal.length];
}

function renderInspector(){
  elInsp.textContent='';
  const idx=S.hov>=0?S.hov:S.sel;
  if(idx<0||idx>=nodes.length){
    const p=document.createElement('div');p.className='hint';
    p.textContent='Click any node to inspect Poincare D2 coords, SCC altitude, blast heat, and edges. Drag=orbit, Shift+drag=pan, Wheel=zoom, R=reset.';
    elInsp.appendChild(p);return;
  }
  const n=nodes[idx],title=document.createElement('div'),dot=document.createElement('i');
  title.className='ititle';
  dot.className=(n[6]>38000)?'dot h':((n[10]&8)?'dot u':((n[10]&4)?'dot y':'dot s'));
  title.appendChild(dot);
  const sp=document.createElement('span');sp.textContent=fullPath(n);
  title.appendChild(sp);elInsp.appendChild(title);
  const lvl=Math.min(4,Math.floor(n[5]/32768*4));
  row(elInsp,'crate:',crates[n[2]]||'root');
  row(elInsp,'altitude:','L'+lvl+' \u00b7 '+(n[5]/32768).toFixed(2)+' (SCC #'+n[8]+', sz '+n[9]+')');
  row(elInsp,'blast heat:',(n[6]/65535).toFixed(2)+' ('+n[7]+' LOC \u00b7 '+n[11]+' churn)');
  const upOut=adjOut[idx].filter(e=>e[2]===1);
  row(elInsp,'edges:',adjIn[idx].length+' in / '+adjOut[idx].length+' out'+(upOut.length?' ('+upOut.length+' dz>0)':''),upOut.length?'bad':'v');
  const flags=[];
  for(let b=0;b<SCAR_NAMES.length;b++)if(n[10]&(1<<b))flags.push(SCAR_NAMES[b]);
  row(elInsp,'scars:',flags.length?flags.join(', '):'clean',flags.length?'warn':'ok');
  const show=adjOut[idx].slice(0,5);
  if(show.length){
    const list=document.createElement('div');list.className='elist';
    for(const e of show){
      const it=document.createElement('div'),tp=fullPath(nodes[e[1]]);
      it.className=e[2]===1?'ei bad':'ei';
      it.textContent=(e[2]===1?'[dz>0] -> ':'-> ')+tp;it.title=tp;
      list.appendChild(it);
    }
    elInsp.appendChild(list);
  }
}

function matMul(a,b){
  const o=new Float32Array(16);
  for(let c=0;c<4;c++)for(let r=0;r<4;r++)
    o[c*4+r]=a[r]*b[c*4]+a[4+r]*b[c*4+1]+a[8+r]*b[c*4+2]+a[12+r]*b[c*4+3];
  return o;
}

function makeMvp(w,h){
  const aspect=Math.max(0.2,w/Math.max(1,h)),f=1/Math.tan(0.64/2),zn=0.05,zf=40;
  const P=new Float32Array([f/aspect,0,0,0,0,f,0,0,0,0,(zf+zn)/(zn-zf),-1,0,0,(2*zf*zn)/(zn-zf),0]);
  const cp=Math.cos(S.pitch),sp=Math.sin(S.pitch),cy=Math.cos(S.yaw),sy=Math.sin(S.yaw);
  const ex=S.tx+S.dist*cp*cy,ey=S.ty+S.dist*sp,ez=S.tz+S.dist*cp*sy;
  let fx=S.tx-ex,fy=S.ty-ey,fz=S.tz-ez;const fl=Math.hypot(fx,fy,fz)||1;fx/=fl;fy/=fl;fz/=fl;
  let rx=-fz,ry=0,rz=fx;const rl=Math.hypot(rx,ry,rz)||1;rx/=rl;ry/=rl;rz/=rl;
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
let bgProg=null,lineProg=null,ptProg=null,bgBuf=null,discBuf=null,staticLineBuf=null,dynLineBuf=null,ptBuf=null;
let discCount=0,staticLineCount=0;

function compile(type,src){
  const sh=gl.createShader(type);gl.shaderSource(sh,src);gl.compileShader(sh);
  return gl.getShaderParameter(sh,gl.COMPILE_STATUS)?sh:null;
}
function link(vs,fs){
  const p=gl.createProgram(),s1=compile(gl.VERTEX_SHADER,vs),s2=compile(gl.FRAGMENT_SHADER,fs);
  if(!s1||!s2)return null;
  gl.attachShader(p,s1);gl.attachShader(p,s2);gl.linkProgram(p);
  return gl.getProgramParameter(p,gl.LINK_STATUS)?p:null;
}

function pushRing(arr,rad,y,segs,r,g,b,a){
  for(let i=0;i<segs;i++){
    const a0=i/segs*Math.PI*2,a1=(i+1)/segs*Math.PI*2;
    arr.push(Math.cos(a0)*rad,y,Math.sin(a0)*rad,r,g,b,a,Math.cos(a1)*rad,y,Math.sin(a1)*rad,r,g,b,a);
  }
}

function pushDiscFill(arr,rad,y,segs,r,g,b,aIn,aOut){
  for(let i=0;i<segs;i++){
    const a0=i/segs*Math.PI*2,a1=(i+1)/segs*Math.PI*2;
    arr.push(0,y,0,r,g,b,aIn,Math.cos(a0)*rad,y,Math.sin(a0)*rad,r,g,b,aOut,Math.cos(a1)*rad,y,Math.sin(a1)*rad,r,g,b,aOut);
  }
}

function pushGeodesics(arr,count,delta,segs,r,g,b,a){
  const sec=1/Math.cos(delta),rad=Math.tan(delta);
  for(let k=0;k<count;k++){
    const th=k/count*Math.PI*2,cx=sec*Math.cos(th),cz=sec*Math.sin(th);
    const p0=th+Math.PI*0.5+delta,p1=th+Math.PI*1.5-delta;
    for(let s=0;s<segs;s++){
      const t0=p0+(p1-p0)*(s/segs),t1=p0+(p1-p0)*((s+1)/segs);
      arr.push(cx+rad*Math.cos(t0),0,cz+rad*Math.sin(t0),r,g,b,a,cx+rad*Math.cos(t1),0,cz+rad*Math.sin(t1),r,g,b,a);
    }
  }
}

const discVerts=[],staticLineVerts=[];
pushDiscFill(discVerts,1.0,0.0,96,0.16,0.34,0.56,0.16,0.08);
for(const y of [0.17,0.34,0.51,0.68]){
  pushDiscFill(discVerts,1.0,y,80,0.22,0.48,0.76,0.018,0.042);
  pushRing(staticLineVerts,1.0,y,108,0.38,0.68,0.96,y>0.6?0.42:0.24);
  pushRing(staticLineVerts,0.60,y,72,0.28,0.52,0.80,0.09);
}
for(const [rad,al] of [[0.24,0.22],[0.48,0.30],[0.74,0.34],[0.94,0.34],[0.985,0.38],[1.0,0.68]]){
  pushRing(staticLineVerts,rad,0,120,0.40,0.72,1.0,al);
}
for(let k=0;k<12;k++){
  const th=k/12*Math.PI*2,c=Math.cos(th),s=Math.sin(th);
  staticLineVerts.push(c*0.24,0,s*0.24,0.32,0.58,0.88,0.18,c*1.0,0,s*1.0,0.32,0.58,0.88,0.18);
}
pushGeodesics(staticLineVerts,8,0.92,18,0.34,0.64,0.94,0.24);
pushGeodesics(staticLineVerts,16,0.52,14,0.38,0.70,0.98,0.28);
pushGeodesics(staticLineVerts,36,0.24,10,0.42,0.76,1.0,0.36);
for(const ang of [Math.PI*1.18,Math.PI*1.5,Math.PI*1.82]){
  const x=Math.cos(ang),z=Math.sin(ang);
  staticLineVerts.push(x,0,z,0.38,0.64,0.92,0.30,x,0.68,z,0.38,0.64,0.92,0.30);
  for(let t=1;t<=12;t++){
    const ty=t/12*0.68,tk=t%3===0?0.036:0.018;
    staticLineVerts.push(x*(1-tk),ty,z*(1-tk),0.46,0.74,1.0,0.36,x,ty,z,0.46,0.74,1.0,0.36);
  }
}

if(gl){
  bgProg=link(
    '#version 300 es\nlayout(location=0)in vec2 aP;out vec2 vU;void main(){vU=aP;gl_Position=vec4(aP,0.999,1.0);}',
    '#version 300 es\nprecision mediump float;in vec2 vU;out vec4 o;void main(){float d=length((vU-vec2(0.06,-0.02))*vec2(0.85,1.15));vec3 c=mix(vec3(0.063,0.114,0.192),vec3(0.024,0.035,0.067),smoothstep(0.0,1.25,d));o=vec4(c,1.0);}'
  );
  lineProg=link(
    '#version 300 es\nprecision mediump float;layout(location=0)in vec3 aP;layout(location=1)in vec4 aC;uniform mat4 uM;out vec4 vC;void main(){vC=aC;gl_Position=uM*vec4(aP,1.0);}',
    '#version 300 es\nprecision mediump float;in vec4 vC;out vec4 o;void main(){o=vC;}'
  );
  ptProg=link(
    '#version 300 es\nprecision mediump float;layout(location=0)in vec3 aP;layout(location=1)in vec4 aC;layout(location=2)in float aS;layout(location=3)in float aH;uniform mat4 uM;uniform float uDpr;out vec4 vC;out float vH;void main(){vC=aC;vH=aH;vec4 cp=uM*vec4(aP,1.0);gl_Position=cp;gl_PointSize=clamp(aS*uDpr/max(0.55,cp.w),6.0,46.0);}',
    '#version 300 es\nprecision mediump float;in vec4 vC;in float vH;out vec4 o;void main(){vec2 d=gl_PointCoord-vec2(0.5);float r=length(d);if(r>0.5)discard;float hot=smoothstep(0.14,0.03,r);float core=smoothstep(0.24,0.11,r);float bloom=exp(-r*6.8)*0.48;float ring=step(0.5,vH)*smoothstep(0.46,0.38,r)*smoothstep(0.30,0.36,r);vec3 rCol=vH>2.5?vec3(1.0,0.96,0.82):(vH>1.5?vec3(0.38,0.68,1.0):vec3(0.98,0.76,0.24));vec3 col=mix(vC.rgb,vec3(1.0),hot*0.65);col=mix(col,rCol,ring*0.92);float a=clamp((core+bloom+ring*0.90)*vC.a,0.0,1.0);o=vec4(col,a);}'
  );
  bgBuf=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,bgBuf);
  gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
  discBuf=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,discBuf);
  gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(discVerts),gl.STATIC_DRAW);discCount=discVerts.length/7;
  staticLineBuf=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,staticLineBuf);
  gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(staticLineVerts),gl.STATIC_DRAW);staticLineCount=staticLineVerts.length/7;
  dynLineBuf=gl.createBuffer();ptBuf=gl.createBuffer();
  gl.enable(gl.BLEND);gl.enable(gl.DEPTH_TEST);
}

function pushCurve(arr,p0,p1,up,col,a0,a1){
  const d=Math.hypot(p1[0]-p0[0],p1[1]-p0[1],p1[2]-p0[2]);
  let mx=(p0[0]+p1[0])*0.5,mz=(p0[2]+p1[2])*0.5;
  const my=Math.max(p0[1],p1[1])+(up?(0.16+d*0.28):(0.05+d*0.14));
  if(up){mx*=1.16;mz*=1.16;}
  const segs=up?10:7;
  let px=p0[0],py=p0[1],pz=p0[2];
  for(let s=1;s<=segs;s++){
    const t=s/segs,u=1-t;
    const qx=u*u*p0[0]+2*u*t*mx+t*t*p1[0],qy=u*u*p0[1]+2*u*t*my+t*t*p1[1],qz=u*u*p0[2]+2*u*t*mz+t*t*p1[2];
    const al=a0+(a1-a0)*t;
    arr.push(px,py,pz,col[0],col[1],col[2],al,qx,qy,qz,col[0],col[1],col[2],al);
    px=qx;py=qy;pz=qz;
  }
}

function pushBox(arr,b){
  const x0=b[0]/32768,y0=b[2]/32768*Z_SCALE,z0=b[1]/32768,x1=b[3]/32768,y1=b[5]/32768*Z_SCALE,z1=b[4]/32768;
  const c=[[x0,y0,z0],[x1,y0,z0],[x1,y0,z1],[x0,y0,z1],[x0,y1,z0],[x1,y1,z0],[x1,y1,z1],[x0,y1,z1]];
  const seg=[[0,1],[1,2],[2,3],[3,0],[4,5],[5,6],[6,7],[7,4],[0,4],[1,5],[2,6],[3,7]];
  for(const s of seg)
    arr.push(c[s[0]][0],c[s[0]][1],c[s[0]][2],0.18,0.83,0.75,0.28,c[s[1]][0],c[s[1]][1],c[s[1]][2],0.18,0.83,0.75,0.28);
}

function bindColorBuf(buf){
  gl.bindBuffer(gl.ARRAY_BUFFER,buf);
  gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,false,28,0);
  gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,4,gl.FLOAT,false,28,12);
}

const curAlpha=nodes.map(()=>1.0);
let lastMvp=null;

function updateLabels(mvp,w,h){
  elLbls.style.display=S.labels?'block':'none';
  if(!S.labels)return;
  const placed=[];
  for(let i=0;i<crateAnchors.length;i++){
    const pr=project(mvp,crateAnchors[i].p,w,h);
    placed.push(pr&&pr[0]>40&&pr[0]<w-40&&pr[1]>40&&pr[1]<h-40?[pr[0],pr[1],i]:null);
  }
  for(let pass=0;pass<3;pass++){
    for(let i=0;i<placed.length;i++){
      if(!placed[i])continue;
      for(let j=i+1;j<placed.length;j++){
        if(!placed[j])continue;
        const dx=placed[j][0]-placed[i][0],dy=placed[j][1]-placed[i][1];
        if(Math.abs(dx)<96&&Math.abs(dy)<26){
          const push=(26-Math.abs(dy))*0.55*(dy>=0?1:-1);
          placed[i][1]-=push;placed[j][1]+=push;
        }
      }
    }
  }
  for(let i=0;i<lblEls.length;i++){
    const el=lblEls[i],p=placed[i];
    if(!p){el.style.opacity='0';continue;}
    el.style.opacity='1';el.style.left=Math.round(p[0])+'px';el.style.top=Math.round(p[1])+'px';
  }
}

function draw(){
  const dpr=Math.min(2,window.devicePixelRatio||1);
  const w=cv.clientWidth||window.innerWidth,h=cv.clientHeight||window.innerHeight;
  if(cv.width!==Math.floor(w*dpr)||cv.height!==Math.floor(h*dpr)){cv.width=Math.floor(w*dpr);cv.height=Math.floor(h*dpr);}
  S.yaw+=(S.tYaw-S.yaw)*lerpK;S.pitch+=(S.tPitch-S.pitch)*lerpK;S.dist+=(S.tDist-S.dist)*lerpK;
  S.tx+=(S.tTx-S.tx)*lerpK;S.ty+=(S.tTy-S.ty)*lerpK;S.tz+=(S.tTz-S.tz)*lerpK;
  const mvp=makeMvp(w,h);lastMvp=mvp;
  const snapSet=activeSnapSet(),qLow=S.q.trim().toLowerCase();
  for(let i=0;i<nodes.length;i++)curAlpha[i]+=(nodeVisibleFactor(i,snapSet,qLow)-curAlpha[i])*lerpK;
  updateLabels(mvp,w,h);

  if(!gl||!bgProg||!lineProg||!ptProg){draw2d(mvp,w,h,dpr);requestAnimationFrame(draw);return;}
  gl.viewport(0,0,cv.width,cv.height);
  gl.clear(gl.DEPTH_BUFFER_BIT);
  gl.disable(gl.DEPTH_TEST);gl.disable(gl.BLEND);
  gl.useProgram(bgProg);gl.bindBuffer(gl.ARRAY_BUFFER,bgBuf);
  gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0);
  gl.disableVertexAttribArray(1);gl.disableVertexAttribArray(2);gl.disableVertexAttribArray(3);
  gl.drawArrays(gl.TRIANGLE_STRIP,0,4);

  gl.enable(gl.BLEND);gl.enable(gl.DEPTH_TEST);gl.depthMask(false);
  gl.useProgram(lineProg);
  gl.uniformMatrix4fv(gl.getUniformLocation(lineProg,'uM'),false,mvp);
  gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
  bindColorBuf(discBuf);gl.drawArrays(gl.TRIANGLES,0,discCount);

  gl.blendFunc(gl.SRC_ALPHA,gl.ONE);
  bindColorBuf(staticLineBuf);gl.drawArrays(gl.LINES,0,staticLineCount);

  const lv=[],focus=S.hov>=0?S.hov:S.sel;
  if(S.showBvh)for(const b of bvh)pushBox(lv,b);
  for(let i=0;i<edges.length;i++){
    const e=edges[i],up=e[2]===1;
    if(S.upOnly&&!up)continue;
    const p0=pts[e[0]],p1=pts[e[1]];if(!p0||!p1)continue;
    const vis=Math.min(curAlpha[e[0]],curAlpha[e[1]]),selB=(focus===e[0]||focus===e[1])?1.0:0.0;
    if(up){
      const al=((S.upOnly?0.52:0.26)+0.52*selB)*Math.max(0.25,vis);
      pushCurve(lv,p0,p1,true,[1.0,0.56,0.18],al,al*0.65);
    }else{
      const al=(0.08+0.48*selB)*vis;
      pushCurve(lv,p0,p1,false,selB>0?[0.34,0.88,0.98]:[0.18,0.68,0.84],al,al*0.65);
    }
  }
  if(lv.length){
    gl.bindBuffer(gl.ARRAY_BUFFER,dynLineBuf);
    gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(lv),gl.DYNAMIC_DRAW);
    bindColorBuf(dynLineBuf);gl.drawArrays(gl.LINES,0,lv.length/7);
  }

  gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);
  const pv=new Float32Array(nodes.length*9);
  for(let i=0;i<nodes.length;i++){
    const n=nodes[i],p=pts[i],c=heatColor(n[6],n[2]);
    const isSel=i===S.sel||i===S.hov,isCyc=(n[10]&4)!==0,hasScar=S.scars&&((n[10]&~4)!==0);
    const sz=isSel?38:(14+Math.min(16,Math.sqrt(n[7])*0.62)+(S.heat?n[6]/65535*9:0));
    const o=i*9;
    pv[o]=p[0];pv[o+1]=p[1];pv[o+2]=p[2];
    pv[o+3]=isSel?1.0:c[0];pv[o+4]=isSel?0.92:c[1];pv[o+5]=isSel?0.78:c[2];
    pv[o+6]=isSel?1.0:curAlpha[i];pv[o+7]=sz;
    pv[o+8]=isSel?3.0:(hasScar?1.0:(isCyc?2.0:0.0));
  }
  gl.useProgram(ptProg);
  gl.uniformMatrix4fv(gl.getUniformLocation(ptProg,'uM'),false,mvp);
  gl.uniform1f(gl.getUniformLocation(ptProg,'uDpr'),dpr);
  gl.bindBuffer(gl.ARRAY_BUFFER,ptBuf);gl.bufferData(gl.ARRAY_BUFFER,pv,gl.DYNAMIC_DRAW);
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
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.fillStyle='#070b14';ctx.fillRect(0,0,w,h);
  for(const e of edges){
    const up=e[2]===1;if(S.upOnly&&!up)continue;
    const a=project(mvp,pts[e[0]],w,h),b=project(mvp,pts[e[1]],w,h);if(!a||!b)continue;
    ctx.strokeStyle=up?'rgba(251,146,60,0.75)':'rgba(45,180,210,0.22)';
    ctx.beginPath();ctx.moveTo(a[0],a[1]);ctx.lineTo(b[0],b[1]);ctx.stroke();
  }
  for(let i=0;i<nodes.length;i++){
    const pr=project(mvp,pts[i],w,h);if(!pr)continue;
    const c=heatColor(nodes[i][6],nodes[i][2]);
    ctx.fillStyle='rgba('+Math.round(c[0]*255)+','+Math.round(c[1]*255)+','+Math.round(c[2]*255)+','+curAlpha[i].toFixed(2)+')';
    ctx.beginPath();ctx.arc(pr[0],pr[1],i===S.sel?6:3.5,0,Math.PI*2);ctx.fill();
  }
}

function pickNode(clientX,clientY){
  if(!lastMvp)return -1;
  const r=cv.getBoundingClientRect(),mx=clientX-r.left,my=clientY-r.top;
  let best=-1,bestD=18;
  for(let i=0;i<nodes.length;i++){
    const pr=project(lastMvp,pts[i],r.width,r.height);if(!pr)continue;
    const d=Math.hypot(pr[0]-mx,pr[1]-my);if(d<bestD){bestD=d;best=i;}
  }
  return best;
}

cv.addEventListener('mousedown',e=>{S.drag=(e.button===2||e.shiftKey)?2:1;S.lx=e.clientX;S.ly=e.clientY;S.dx0=0;S.dy0=0;});
window.addEventListener('mouseup',e=>{
  if(S.drag===1&&Math.hypot(S.dx0,S.dy0)<5){const hit=pickNode(e.clientX,e.clientY);if(hit>=0){S.sel=hit;renderInspector();}}
  S.drag=0;
});
window.addEventListener('mousemove',e=>{
  if(!S.drag){
    const hit=pickNode(e.clientX,e.clientY);
    if(hit!==S.hov){S.hov=hit;cv.style.cursor=hit>=0?'pointer':'grab';renderInspector();}
    return;
  }
  const dx=e.clientX-S.lx,dy=e.clientY-S.ly;S.lx=e.clientX;S.ly=e.clientY;S.dx0+=dx;S.dy0+=dy;
  if(S.drag===1){S.tYaw-=dx*0.007;S.tPitch=Math.max(-1.42,Math.min(1.42,S.tPitch+dy*0.007));}
  else{S.tTx-=dx*0.0025*S.tDist;S.tTy+=dy*0.0025*S.tDist;}
});
cv.addEventListener('contextmenu',e=>e.preventDefault());
cv.addEventListener('wheel',e=>{e.preventDefault();S.tDist=Math.max(0.75,Math.min(8.0,S.tDist*(1+e.deltaY*0.001)));},{passive:false});
function resetCam(){S.tYaw=1.58;S.tPitch=0.46;S.tDist=2.92;S.tTx=0;S.tTy=0.24;S.tTz=0;}
cv.addEventListener('dblclick',resetCam);
window.addEventListener('keydown',e=>{if((e.key==='r'||e.key==='R')&&document.activeElement!==elSearch)resetCam();});

function wireTog(id,key,cls){const el=document.getElementById(id);el.onclick=()=>{S[key]=!S[key];el.className='tog'+(S[key]?' '+cls:'');};}
wireTog('t-heat','heat','on-c');wireTog('t-scar','scars','on-g');
wireTog('t-up','upOnly','on-a');wireTog('t-bvh','showBvh','on-t');wireTog('t-lbl','labels','on-c');
document.getElementById('btn-rst').onclick=()=>{S.q='';elSearch.value='';S.snap=0;elSnap.value='0';updateLabelActive();updateSnapLabel();resetCam();};
elSnap.oninput=e=>{S.snap=Number(e.target.value)||0;updateSnapLabel();};
elSearch.oninput=e=>{S.q=e.target.value||'';updateLabelActive();};

updateStats();updateSnapLabel();renderInspector();requestAnimationFrame(draw);
})();"#;

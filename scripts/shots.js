// 使用手冊截圖：node scripts/shots.js [名稱…]（不給名稱＝全部）
// 需要 playwright。全部用範例資料（虛構），輸出到 manual/*.jpg。
const {chromium}=require('playwright');const path=require('path');const fs=require('fs');
const ROOT=path.resolve(__dirname,'..'),U='file://'+ROOT+'/index.html',OUT=n=>path.join(ROOT,'manual',n+'.jpg');
const Q={type:'jpeg',quality:86};
async function open(b,vp,o={}){const c=await b.newContext({viewport:vp,deviceScaleFactor:o.dpr||1,isMobile:!!o.mobile,hasTouch:!!o.mobile,colorScheme:'dark'});const p=await c.newPage();p.on('pageerror',e=>console.log('  ERR',e.message));
  await p.goto(U);await p.waitForTimeout(1200);if(o.tpl!==false){await p.click(`[data-tpl="${o.tpl||'office'}"]`);await p.waitForTimeout(900)}
  await p.evaluate(()=>{document.querySelectorAll('.toast').forEach(t=>t.remove())});return{c,p}}
const quiet=p=>p.evaluate(()=>{document.querySelectorAll('.toast').forEach(t=>t.remove())});
/* 範例辦公室加一張 3F 平面圖（虛構） */
const addPlan=p=>p.evaluate(()=>{S.plans=[{id:'pl3f',name:'3F 辦公室',w:1300,h:820,op:.7,shapes:[
  {id:'z1',k:'room',x:40,y:40,w:300,h:260,t:'機房'},{id:'z2',k:'rect',x:380,y:40,w:780,h:400,t:'辦公座位區'},{id:'z3',k:'rect',x:380,y:480,w:420,h:300,t:'會議室'},
  {id:'w1',k:'wall',x:830,y:480,x2:830,y2:780}]}];
  const P=(n,x,y)=>{const d=S.devices.find(d=>d.name===n);if(d)d.plan={id:'pl3f',x,y}};
  S.devices.filter(d=>d.type==='seat').forEach((d,i)=>d.plan={id:'pl3f',x:520+i*240,y:150});
  P('SW-CORE-01',190,170);P('影印區印表機',600,600);P('HUB-會議室',700,560);P('AP-3F-01',1000,330);
  save();ui.planId='pl3f'});
const SHOTS={
  async welcome(b){const {c,p}=await open(b,{width:1100,height:820},{tpl:false});await p.locator('.modal').first().screenshot({path:OUT('welcome'),...Q});await c.close()},
  async map(b){const {c,p}=await open(b,{width:1440,height:840});await p.evaluate(()=>{fitTo(devBoxR(),1)});await p.waitForTimeout(500);await quiet(p);await p.screenshot({path:OUT('map'),...Q});await c.close()},
  async plan(b){const {c,p}=await open(b,{width:1360,height:820});await addPlan(p);await p.evaluate(()=>setView('plan'));await p.waitForTimeout(700);
    await p.evaluate(()=>{const s=S.devices.find(d=>d.type==='seat');ui.plSel=s.id;ui.sel={dev:s.id};ui.detail=s.id;renderAll()});await p.waitForTimeout(600);await quiet(p);await p.screenshot({path:OUT('plan'),...Q});await c.close()},
  async 'plan-smart'(b){const {c,p}=await open(b,{width:1360,height:820});await addPlan(p);
    await p.evaluate(()=>{const pl=S.plans[0];
      pl.shapes=pl.shapes.filter(x=>x.id!=='w1');
      pl.shapes.push({id:'z4',k:'rect',x:840,y:480,w:320,h:300,t:'行政區'},{id:'rk',k:'rack',rack:'R1',x:120,y:110},
        {id:'d1',k:'desk',x:450,y:190,w:150,h:70,t:''},{id:'d2',k:'desk',x:690,y:190,w:150,h:70,t:''},{id:'d3',k:'desk',x:930,y:190,w:150,h:70,t:''},
        {id:'d4',k:'desk',x:470,y:580,w:240,h:110,t:'會議桌'},{id:'d5',k:'desk',x:880,y:600,w:130,h:64,t:''},
        {id:'i1',k:'icon',ic:'door',x:1110,y:400,s:30,t:'門'},{id:'i2',k:'icon',ic:'plant',x:1120,y:60,s:30},{id:'i3',k:'icon',ic:'ups',x:270,y:250,s:30,t:'UPS'},{id:'i4',k:'icon',ic:'door',x:760,y:730,s:30,t:'門'});
      S.devices.filter(d=>d.type==='seat').forEach((d,i)=>d.plan={id:'pl3f',x:525+i*240,y:290});
      const ap=S.devices.find(d=>d.name==='AP-3F-01');if(ap)ap.plan={id:'pl3f',x:1040,y:380};
      const hub=S.devices.find(d=>d.name==='HUB-會議室');if(hub)hub.plan={id:'pl3f',x:640,y:530};
      const cam=addDev('end',{name:'CAM-大門',kind:'IP Cam',ip:'192.168.1.61',x:0,y:0});cam.plan={id:'pl3f',x:1080,y:730};const pc=addDev('end',{name:'PC-行政01',kind:'PC 桌機',ip:'192.168.1.71',x:0,y:0});pc.plan={id:'pl3f',x:945,y:690};
      const pr=S.devices.find(d=>d.name==='影印區印表機');if(pr)pr.plan={id:'pl3f',x:1060,y:560};normalize(S);
      /* 截圖用：讓攝影機看起來斷線，其餘在線（不寫回資料） */
      const ds=devState;window.devState=d=>d&&d.name==='CAM-大門'?'bad':d&&!d.off&&d.type!=='seat'?'ok':ds(d);
      prefs.plTheme='smart';setView('plan')});await p.waitForTimeout(900);await quiet(p);
    await p.screenshot({path:OUT('plan-smart'),...Q});
    await p.hover('#plCv .plcard.pst-ok');await p.waitForTimeout(400);await p.screenshot({path:OUT('plan-smart-hover'),...Q});
    await p.evaluate(()=>{prefs.plTheme='light';savePrefs()});await c.close()},
  async 'plan-edit'(b){const {c,p}=await open(b,{width:1360,height:820});await addPlan(p);await p.evaluate(()=>{setView('plan');ui.plEdit=true;ui.plMulti=new Set(S.devices.filter(d=>d.type==='seat').map(d=>d.id));renderAll()});await p.waitForTimeout(800);await quiet(p);await p.screenshot({path:OUT('plan-edit'),...Q});await c.close()},
  async gamemode(b){const {c,p}=await open(b,{width:1080,height:675},{dpr:2});await p.evaluate(()=>{setIsoMode(true)});await p.waitForTimeout(1200);
    await p.evaluate(()=>{const n=ISO.scene.nodes.find(n=>n.dev&&n.dev.name==='SW-CORE-01');if(n){ISO.selId=n.id;isoComputeTrace();isoRenderInsp();isoRenderHUD()}});await p.waitForTimeout(800);await quiet(p);await p.screenshot({path:OUT('gamemode'),...Q});await c.close()},
  async 'gamemode-home'(b){const {c,p}=await open(b,{width:1080,height:675},{dpr:2,tpl:'home'});await p.evaluate(()=>{setIsoMode(true)});await p.waitForTimeout(1500);await quiet(p);await p.screenshot({path:OUT('gamemode-home'),...Q});await c.close()},
  async 'mobile-map'(b){const {c,p}=await open(b,{width:390,height:664},{dpr:1.5,mobile:true});await p.evaluate(()=>{fitTo(devBoxR(),1)});await p.waitForTimeout(600);await quiet(p);await p.screenshot({path:OUT('mobile-map'),...Q});await c.close()},
  async 'mobile-bar'(b){const {c,p}=await open(b,{width:390,height:411},{dpr:1.5,mobile:true});await p.click('#topFold');await p.waitForTimeout(300);
    await p.evaluate(()=>{I=idx();const c=S.cables.find(c=>{const t=[I.owner[c.a].type,I.owner[c.b].type].sort().join();return t==='fw,sw'})||S.cables[0];const a=I.owner[c.a],b=I.owner[c.b];const bx=devBoxR(new Set([a.id,b.id]));bx.t-=260;bx.b+=80;fitTo(bx,1);ui.sel={cable:c.id};renderAll()});await p.waitForTimeout(600);await quiet(p);await p.screenshot({path:OUT('mobile-bar'),...Q});await c.close()},
  async 'mobile-iso'(b){const {c,p}=await open(b,{width:390,height:740},{dpr:1.5,mobile:true});await p.evaluate(()=>setIsoMode(true));await p.waitForTimeout(1500);await quiet(p);await p.screenshot({path:OUT('mobile-iso'),...Q});await c.close()},
  async vm(b){const {c,p}=await open(b,{width:1360,height:820});
    await p.evaluate(()=>{const sv=addDev('end',{name:'SRV-HV01',kind:'Server',brand:'Dell',model:'PowerEdge R650',ip:'192.168.1.10',x:150,y:560});normalize(S);I=idx();const sw=S.devices.find(d=>d.name==='SW-CORE-01');const fp=sw.ports.find(x=>!I.cab[x.id]&&x.kind!=='sfp');S.cables.push({id:uid('c'),a:fp.id,b:sv.ports[0].id,label:'SV-01',color:'#22c55e',type:'Cat6',wps:[]});
      const vms=[['AD-DC01','192.168.1.11'],['ERP-APP','192.168.1.12'],['FILE-01','192.168.1.13']].map(([n,ip])=>addDev('end',{name:n,kind:'Server',ip,x:1180,y:520}));normalize(S);assignVmHost(vms.map(v=>v.id),sv.id);I=idx();ui.sel={dev:sv.id};ui.detail=sv.id;renderAll();fitTo(devBoxR(),1)});
    await p.waitForTimeout(700);await quiet(p);await p.screenshot({path:OUT('vm'),...Q});await c.close()},
  async 'search-all'(b){const {c,p}=await open(b,{width:1360,height:820});await p.fill('#q','A-0');await p.waitForTimeout(700);await quiet(p);await p.screenshot({path:OUT('search-all'),...Q});await c.close()},
};
(async()=>{const want=process.argv.slice(2);const b=await chromium.launch();for(const [k,f] of Object.entries(SHOTS)){if(want.length&&!want.includes(k))continue;process.stdout.write(k+' … ');try{await f(b);console.log('ok')}catch(e){console.log('失敗：',e.message.split('\n')[0])}}await b.close()})();

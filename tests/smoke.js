// RackTrace 冒煙測試：電腦、手機、監控服務三種情境。CI 每次推上去都會跑，任何一項失敗就不發布。
// 用法：node tests/smoke.js [服務網址，預設 http://127.0.0.1:18799/]
const {chromium,devices}=require('playwright');const path=require('path');
const FILE='file://'+path.resolve(__dirname,'..','index.html');const SRV=process.argv[2]||'http://127.0.0.1:18799/';
let fails=0;const ok=(c,m)=>{console.log((c?'  ✓ ':'  ✗ ')+m);if(!c)fails++};
async function page(b,opt){const ctx=await b.newContext(opt);const p=await ctx.newPage();p.errs=[];p.on('pageerror',e=>p.errs.push(e.message));p.on('dialog',d=>d.accept());return p}
(async()=>{const b=await chromium.launch();
  console.log('電腦（線上版）');
  let p=await page(b,{viewport:{width:1440,height:900}});await p.goto(FILE);await p.waitForTimeout(1500);
  await p.click('[data-tpl="office"]');await p.waitForTimeout(1200);
  ok(await p.evaluate(()=>S.devices.length>10&&S.cables.length>10),'範例載入');
  ok(await p.evaluate(()=>{const d=S.devices.find(x=>x.type==='end'&&x.ports.length);ui.sel={dev:d.id};renderAll();return document.querySelectorAll('#wires g.hot').length>0}),'點設備亮出路徑');
  ok(await p.evaluate(()=>{const c=S.cables[0];ui.sel={cable:c.id};prefs.ctxOn=true;renderAll();return !$('ctx').hidden}),'點線出現屬性列');
  for(const [n,fn] of [['資料檢查','openDataCheck()'],['待接線清單','openPendList()'],['現場快速卡','openQuickCard()'],['線標列印','openLabels()'],['分享','openShare(null)']]){
    await p.evaluate(f=>{closeModal();return eval(f)},fn);await p.waitForTimeout(300);ok(await p.evaluate(()=>!!document.querySelector('#mod')),n+'視窗');}
  await p.evaluate(()=>{closeModal();setView('triage')});await p.waitForTimeout(300);ok(await p.evaluate(()=>!!document.querySelector('#triageView .tri-col')),'排障視圖');
  for(const v of ['rack','table','map']){await p.evaluate(v=>setView(v),v);await p.waitForTimeout(200)}
  await p.evaluate(()=>{S.plans=[{id:'pl1',name:'3F',w:1200,h:800,shapes:[{id:'s1',k:'rect',x:40,y:40,w:200,h:120,t:'會議室'}]}];S.devices.filter(d=>d.type==='seat').forEach((d,i)=>d.plan={id:'pl1',x:300+i*150,y:300});setView('plan')});await p.waitForTimeout(300);
  ok(await p.evaluate(()=>document.querySelectorAll('#planView .plcard').length>0&&document.querySelector('#planView .plcard .pj i, #planView .plcard .pjr i.jk')),'平面圖顯示座位與線號');
  ok(await p.evaluate(()=>JSON.stringify(projData()).includes('"plans"')),'平面圖會存進專案');
  ok(await p.evaluate(()=>{S.racks=S.racks.length?S.racks:[{name:'R1',size:42}];const rn=S.racks[0].name;let d=S.devices.find(x=>x.rack===rn);if(!d){d=S.devices.find(x=>rackable(x));d.rack=rn}planRackModal(rn);const a=!!document.querySelector('#inspBody [data-rkact]')&&!document.querySelector('#planView .plbox:not(.plmin) .rkrow');document.querySelector(`#inspBody [data-rkd="${d.id}"] [data-rkedit]`).click();const b=ui.sel.dev===d.id&&!!document.querySelector('#inspBody [data-rkback]');document.querySelector('#inspBody [data-rkback]').click();const c=ui.sel.rack===rn&&!!document.querySelector('#inspBody [data-rkd]');ui.sel=null;ui.detail=null;renderAll();return a&&b&&c}),'機櫃顯示在右側屬性欄，可進入設備再返回');
  ok(await p.evaluate(()=>{ui.plRack=null;const seat=S.devices.find(d=>d.plan&&d.type==='seat'&&d.ports.some(p=>I.cab[p.id]));if(!seat)return true;const t=planTargets(seat,null);const sw=[...S.devices].find(d=>!TYPES[d.type].pass&&d.type!=='end'&&d.ports.some(p=>planTargets(d,p.id).devs.has(seat.id)));if(!sw)return true;ui.sel={dev:sw.id};ui.detail=sw.id;renderAll();const ok1=!!document.querySelector('#inspBody .plports [data-plhp]');const pp=sw.ports.find(p=>planTargets(sw,p.id).devs.has(seat.id));document.querySelector(`#inspBody [data-plhp="${pp.id}"]`).click();return ok1&&document.querySelector(`#planView [data-pdev="${seat.id}"]`).classList.contains('plhi')}),'點設備的埠會標出平面圖上的座位');
  ok(await p.evaluate(()=>{const seat=S.devices.find(d=>d.plan&&d.type==='seat'&&planSwLinks(d).length);if(!seat)return true;ui.plSel=null;document.querySelector(`#planView [data-pdev="${seat.id}"]`).click();const pop=$('plPop');const ok1=!!pop&&!!pop.querySelector('.ppg button.on');document.querySelector(`#planView [data-pdev="${seat.id}"]`).dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,cancelable:true,clientX:200,clientY:200}));const ok2=!!$('plMenu');$('plMenu')&&$('plMenu').remove();return ok1&&ok2}),'點座位跳出交換器埠位、右鍵選單');
  ok(await p.evaluate(()=>{const pl=curPlan();const L=S.devices.filter(d=>d.plan&&d.plan.id===pl.id);if(L.length<2)return true;ui.plEdit=true;ui.plMulti=new Set(L.map(d=>'d:'+d.id));renderPlan();const bar=!!document.querySelector('.plmbar');const s0=L[0].plan.s||1;planMultiScale(1.15);const ok1=Math.abs((L[0].plan.s||1)-s0*1.15)<.02;undo();const L2=S.devices.filter(d=>d.plan&&d.plan.id===curPlan().id);ui.plMulti=new Set(L2.map(d=>'d:'+d.id));planMultiAlign('left');const xs=new Set(L2.map(d=>d.plan.x));const ok2=xs.size===1;undo();ui.plMulti.clear();ui.plEdit=false;renderAll();return bar&&ok1&&ok2}),'平面圖多選、縮放與對齊');
  ok(await p.evaluate(()=>{const ok1=!!document.querySelector('#planView .plfloat')&&!!document.querySelector('#planView .plstat .plpill');const prev=prefs.plLod;prefs.plLod='on';renderPlan();const ok2=$('plCv').classList.contains('pl-lod');prefs.plLod=prev;renderPlan();const d=S.devices.find(x=>x.plan&&x.plan.id===curPlan().id);planApplySearch(d.name);const ok3=document.querySelector(`[data-pdev="${d.id}"]`).classList.contains('hit');planApplySearch('');return ok1&&ok2&&ok3}),'平面圖狀態摘要、LOD 精簡與即時搜尋高亮');
  ok(await p.evaluate(()=>{const s=addDev('seat',{name:'CI座位',x:0,y:0});s.plan={id:curPlan().id,x:900,y:900};const pc=addDev('end',{name:'CI-PC',x:0,y:0});const ok1=planSeatLink(s,pc);normalize(S);I=idx();const ok2=planInfo(s).pcs.includes(pc);S.devices=S.devices.filter(d=>d!==s&&d!==pc);S.cables=S.cables.filter(c=>I.owner[c.a]&&I.owner[c.b]&&I.owner[c.a]!==s&&I.owner[c.b]!==s);I=idx();renderAll();return ok1&&ok2}),'座位直接加入設備');
  ok(await p.evaluate(()=>{const cv=document.createElement('canvas');cv.width=800;cv.height=600;const g=cv.getContext('2d');g.fillStyle='#fff';g.fillRect(0,0,800,600);g.fillStyle='#000';g.fillRect(50,50,600,10);g.fillStyle='#bfe3ee';g.fillRect(200,200,50,50);g.fillRect(300,200,50,50);const D={cv,g,W:800,H:600,d:g.getImageData(0,0,800,600).data};const R=planDetectImg(D);return R.boxes.length===2&&R.walls.some(w=>w.y===w.y2&&w.x2-w.x>500)}),'平面圖底圖自動辨識（方框與牆）');
  ok(await p.evaluate(()=>planKeyN('c03')===planKeyN('C3')&&planFixTok('bo4')==='B04'),'座位配置編號比對');
  ok(await p.evaluate(()=>planFixTok('BS19')==='BS19'&&planLayoutOut(curPlan()).space==='plan'),'平面圖配置匯出');
  ok(await p.evaluate(()=>{const st=addDev('seat',{name:'CIW',x:0,y:0});const pc=addDev('end',{name:'PCZ',x:0,y:0});const b=st.ports.find(p=>p.side===1);b.wire='Z77';b.dev=pc.id;normalize(S);I=idx();const sw=S.devices.find(d=>!TYPES[d.type].pass&&d.type!=='end'&&d.ports.some(p=>!I.cab[p.id]));const fp=sw.ports.find(p=>!I.cab[p.id]);portWireGo(fp.id,'z077');I=idx();const c=I.cab[fp.id];const ok=!!c&&c.label==='Z77'&&(I.owner[c.b]===pc||I.owner[c.a]===pc)&&jackResolve(st,b).dev===pc&&!S.cables.some(x=>st.ports.some(q=>q.id===x.a||q.id===x.b));S.cables=S.cables.filter(x=>x!==c);S.devices=S.devices.filter(d=>d!==st&&d!==pc);I=idx();renderAll();return ok}),'交換器埠填線號 → 座位孔上的電腦（座位不進拓樸）');
  ok(await p.evaluate(()=>{const s0=S.devices.find(d=>d.type==='seat'&&seatLegacy(d));if(!s0)return true;const before=S.cables.length;convertSeats([s0]);I=idx();const ok=!seatLegacy(s0)&&seatRows(s0).some(r=>r.dev&&r.label);undo();I=idx();return ok&&seatLegacy(S.devices.find(d=>d.id===s0.id))}),'舊座位轉換＋復原');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const P=wiParse('樓層\t配線架\t埠\t線號\t座位\t類型\n9F\tPP-T9\t1\tC91\tZ91\t網路\n9F\tPP-T9\t2\tT91\tZ91\t電話');const st=wiRun(P,{});I=idx();const pp=S.devices.find(d=>d.name==='PP-T9'),z=S.devices.find(d=>d.name==='Z91');const rows=z?seatRows(z).map(r=>r.kind+':'+r.label).join(','):'';const ok=!!pp&&pp.ports.some(x=>x.side===1&&x.wire==='C91')&&rows==='data:C91,phone:T91'&&st.newSeats===1&&(S.plans||[]).some(x=>x.name==='9F');S=JSON.parse(keep);I=idx();renderAll();return ok}),'匯入弱電清冊（配線架、座位孔、樓層）');
  ok(await p.evaluate(()=>{const d=S.devices.find(x=>x.ip);if(!d)return true;const X=deidCopy(S,{ip:1,mac:1,note:1,user:1});return!JSON.stringify(X).includes(d.ip)&&S.devices.some(x=>x.ip===d.ip)}),'對外交付遮掉 IP（原圖不變）');
  ok(await p.evaluate(()=>{const d=S.devices.find(x=>x.type==='end');const was=d.ping;setDevOff(d,true);const ok1=d.off&&d.ping===false&&devState(d)==='none'&&quietDown(d);setDevOff(d,false);return ok1&&!d.off&&d.ping===was}),'設備標示停用與恢復');
  await p.evaluate(()=>setView('map'));
  ok(await p.evaluate(()=>{const n=S.cables.length;snap();S.cables.pop();renderAll();undo();return S.cables.length===n}),'復原');
  ok(await p.evaluate(()=>esc("a'b\"<>&")==="a&#39;b&quot;&lt;&gt;&amp;"),'HTML 跳脫含單引號');
  ok(await p.evaluate(()=>{const d=S.devices[0];ui.sel={dev:d.id};ui.detail=d.id;renderAll();const ir=$('insp').getBoundingClientRect();const ok=[...$('insp').querySelectorAll('.field input,.field select')].every(el=>el.getBoundingClientRect().right<=ir.right-2);ui.sel=null;ui.detail=null;renderAll();return ok}),'右側屬性欄欄位不溢位');
  ok(await p.evaluate(()=>{const fake='data:image/jpeg;base64,'+'A'.repeat(25000);const keep=S.plans;S.plans=[{id:'pl_bg',name:'1F',w:800,h:600,bg:fake}];const full=JSON.stringify(S).length;snap();const sl=undoS[undoS.length-1].length;S.plans[0].name='2F';undo();const ok=sl<full-15000&&S.plans[0].bg===fake&&S.plans[0].name==='1F';S.plans=keep;return ok}),'底圖 Undo 去重與無損復原');
  ok(await p.evaluate(()=>{openCmdPal();const open=!!document.querySelector('#cmdRoot .cmdbox');closeCmdPal();return open&&!$('cmdRoot').innerHTML}),'Ctrl+K 快速指令面板');
  ok(await p.evaluate(()=>document.querySelectorAll('#popFile .msec').length===4),'檔案選單四分組');
  ok(await p.evaluate(()=>{openLinkWatch();const ok1=!!$('lwSw')&&!!$('lwList');closeModal();return ok1&&!lwState}),'拔插認線視窗開啟與關閉清理');
  ok(await p.evaluate(()=>{const ends=S.devices.filter(d=>d.type==='end').slice(0,2);const n0=S.devices.length;openGroupToHub(ends.map(d=>d.id),{name:'CI-HUB'});const ok1=!!$('ghName');$('ghGo').click();const h=S.devices.find(d=>d.name==='CI-HUB'&&d.type==='hub');const ok2=!!h&&S.devices.length===n0+1;undo();return ok1&&ok2&&S.devices.length===n0}),'多台設備集中接到新 HUB 與復原');
  ok(await p.evaluate(()=>{openCoOutage();const ok1=!!document.querySelector('#mod');closeModal();return ok1}),'同斷同復推斷 HUB 視窗');
  ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  console.log('手機');
  p=await page(b,{...devices['iPhone 13']});await p.goto(FILE);await p.waitForTimeout(1500);await p.click('[data-tpl="office"]');await p.waitForTimeout(1200);
  const tabs=await p.evaluate(()=>{const bs=[...document.querySelectorAll('.views button')].map(e=>e.getBoundingClientRect());return bs.every((r,i)=>i===0||r.left>=bs[i-1].right-1)&&bs.every(r=>r.right<=innerWidth)});ok(tabs,'頁籤不重疊');
  await p.click('#topFold');await p.waitForTimeout(300);ok(await p.evaluate(()=>document.querySelector('header.top').classList.contains('folded')),'收合工具列');
  ok(await p.evaluate(()=>{const c=S.cables[0];ui.sel={cable:c.id};prefs.ctxOn=true;renderAll();const t=document.querySelector('header.top').getBoundingClientRect().bottom,r=$('ctx').getBoundingClientRect();return !$('ctx').hidden&&r.top>=t-1&&r.height>40}),'屬性列在工具列下方');
  ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  console.log('監控服務');
  p=await page(b,{viewport:{width:1440,height:900}});
  try{await p.goto(SRV);await p.waitForTimeout(3000);
    ok(await p.evaluate(()=>!!SRV&&S.devices.length>0),'從服務載入圖');
    const r0=await p.evaluate(()=>ui.srvRev);await p.evaluate(()=>{snap();S.devices[0].note='ci-'+Date.now();save()});await p.waitForTimeout(2500);
    ok(await p.evaluate(r0=>ui.srvRev>r0,r0),'修改會存回服務');
    ok(await p.evaluate(async()=>{const j=await api('/api/projects');return Array.isArray(j.list)}),'專案清單 API');
    ok(await p.evaluate(async()=>{const j=await api('/api/cooutage');return Array.isArray(j.groups)}),'同斷同復推斷 API');
    ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  }catch(e){ok(false,'連不到服務：'+e.message)}
  await b.close();console.log(fails?`\n${fails} 項失敗`:'\n全部通過');process.exit(fails?1:0)})();

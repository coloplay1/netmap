// RackTrace 冒煙測試：電腦、手機、監控服務三種情境。CI 每次推上去都會跑，任何一項失敗就不發布。
// 用法：node tests/smoke.js [服務網址，預設 http://127.0.0.1:18799/]
const {chromium,devices}=require('playwright');const path=require('path');
const FILE='file://'+path.resolve(__dirname,'..','index.html');const SRV=process.argv[2]||'http://127.0.0.1:18799/';
let fails=0,section='啟動';const ok=(c,m)=>{console.log((c?'  ✓ ':'  ✗ ')+m);if(!c)fails++};
/* ── 測試環境固定化：每台機器、每次執行都一樣 ──
   1. 語系固定 UTF-8：沒設 LANG 的環境（容器、部分 CI）下載中文檔名會變成「download」。
   2. 時區固定台北：日期邏輯在 CI（UTC）與開發機（台北）結果一致。
   3. 只允許本機連線：Google 字型、GitHub 版本檔等外部資源一律擋掉，
      排版不受網路快慢與字型載入時機影響，也不會因線上版本更新而改變畫面。 */
const LOCAL=/^(file:|data:|blob:|about:|https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/)/;
function hermetic(b){const nc=b.newContext.bind(b);
  b.newContext=async(o={})=>{const c=await nc({timezoneId:'Asia/Taipei',locale:'zh-TW',...o});c.setDefaultTimeout(15000);
    await c.route(u=>!LOCAL.test(u.href),r=>r.abort('blockedbyclient'));return c};
  b.newPage=async o=>(await b.newContext(o)).newPage();return b}
/* 等到條件成立（取代固定秒數的等待）；逾時時說明在等什麼 */
async function until(p,fn,arg,what,ms=15000){try{await p.waitForFunction(fn,arg,{timeout:ms,polling:50})}catch(e){throw new Error('等候逾時：'+what)}}
async function page(b,opt){const ctx=await b.newContext(opt);const p=await ctx.newPage();p.errs=[];p.on('pageerror',e=>p.errs.push(e.message+' @ '+String(e.stack||'').split('\n').slice(1,14).map(x=>x.trim()).join(' ← ')));p.on('dialog',d=>d.accept());return p}
/* 範本載入：等按鈕出現就點，再等設備畫好 */
async function openDemo(p){await p.goto(FILE);await p.click('[data-tpl="office"]');await until(p,()=>typeof S!=='undefined'&&S.devices.length>10&&S.cables.length>10,null,'範例載入')}
/* 整體逾時：卡住時印出卡在哪一段，不用等到 CI 的 15 分鐘上限 */
const WATCHDOG=setTimeout(()=>{console.log(`\n  ✗ 測試超過 12 分鐘仍未結束，卡在「${section}」`);process.exit(1)},12*60*1000);
(async()=>{const b=hermetic(await chromium.launch({env:{...process.env,LANG:'C.UTF-8',LC_ALL:'C.UTF-8',TZ:'Asia/Taipei'}}));
  console.log('開始頁');section='開始頁與獨立模組';
  try{await require('./welcome')(b)}catch(e){ok(false,e.stack)}
  try{await require('./triage')(b)}catch(e){ok(false,e.stack)}
  try{await require('./monitor')(b)}catch(e){ok(false,e.stack)}
  try{await require('./advisory')(b)}catch(e){ok(false,e.stack)}
  try{await require('./overview')(b)}catch(e){ok(false,e.stack)}
  try{await require('./toolbar')(b)}catch(e){ok(false,e.stack)}
  try{await require('./maps')(b)}catch(e){ok(false,e.stack)}
  console.log('電腦（線上版）');section='電腦（線上版）';
  let p=await page(b,{viewport:{width:1440,height:900}});await openDemo(p);
  ok(await p.evaluate(()=>S.devices.length>10&&S.cables.length>10),'範例載入');
  ok(await p.evaluate(()=>{const d=S.devices.find(x=>x.type==='end'&&x.ports.length);ui.sel={dev:d.id};renderAll();return document.querySelectorAll('#wires g.hot').length>0}),'點設備亮出路徑');
  ok(await p.evaluate(()=>{const c=S.cables[0];ui.sel={cable:c.id};prefs.ctxOn=true;renderAll();return !$('ctx').hidden}),'點線出現屬性列');
  for(const [n,fn] of [['資料檢查','openDataCheck()'],['待接線清單','openPendList()'],['現場快速卡','openQuickCard()'],['線標列印','openLabels()'],['分享','openShare(null)']]){
    await p.evaluate(f=>{closeModal();return eval(f)},fn);ok(await p.waitForSelector('#mod',{timeout:5000}).then(()=>true,()=>false),n+'視窗');}
  await p.evaluate(()=>{closeModal();setView('triage')});ok(await p.waitForSelector('#triageView .tri-col',{timeout:5000}).then(()=>true,()=>false),'排障視圖');
  for(const v of ['rack','table','map']){await p.evaluate(v=>setView(v),v);await until(p,v=>ui.view===v,v,'切換到 '+v)}
  await p.evaluate(()=>{S.plans=[{id:'pl1',name:'3F',w:1200,h:800,shapes:[{id:'s1',k:'rect',x:40,y:40,w:200,h:120,t:'會議室'}]}];S.devices.filter(d=>d.type==='seat').forEach((d,i)=>d.plan={id:'pl1',x:300+i*150,y:300});setView('plan')});await until(p,()=>document.querySelectorAll('#planView .plcard').length>0,null,'平面圖畫好');
  ok(await p.evaluate(()=>document.querySelectorAll('#planView .plcard').length>0&&document.querySelector('#planView .plcard .pj i, #planView .plcard .pjr i.jk')),'平面圖顯示座位與線號');
  ok(await p.evaluate(()=>JSON.stringify(projData()).includes('"plans"')),'平面圖會存進專案');
  ok(await p.evaluate(()=>{S.racks=S.racks.length?S.racks:[{name:'R1',size:42}];const rn=S.racks[0].name;let d=S.devices.find(x=>x.rack===rn);if(!d){d=S.devices.find(x=>rackable(x));d.rack=rn}planRackModal(rn);const a=!!document.querySelector('#inspBody [data-rkact]')&&!document.querySelector('#planView .plbox:not(.plmin) .rkrow');document.querySelector(`#inspBody [data-rkd="${d.id}"] [data-rkedit]`).click();const b=ui.sel.dev===d.id&&!!document.querySelector('#inspBody [data-rkback]');document.querySelector('#inspBody [data-rkback]').click();const c=ui.sel.rack===rn&&!!document.querySelector('#inspBody [data-rkd]');ui.sel=null;ui.detail=null;renderAll();return a&&b&&c}),'機櫃顯示在右側屬性欄，可進入設備再返回');
  ok(await p.evaluate(()=>{ui.plRack=null;const seat=S.devices.find(d=>d.plan&&d.type==='seat'&&d.ports.some(p=>I.cab[p.id]));if(!seat)return true;const t=planTargets(seat,null);const sw=[...S.devices].find(d=>!TYPES[d.type].pass&&d.type!=='end'&&d.ports.some(p=>planTargets(d,p.id).devs.has(seat.id)));if(!sw)return true;ui.sel={dev:sw.id};ui.detail=sw.id;renderAll();const ok1=!!document.querySelector('#inspBody .plports [data-plhp]');const pp=sw.ports.find(p=>planTargets(sw,p.id).devs.has(seat.id));document.querySelector(`#inspBody [data-plhp="${pp.id}"]`).click();return ok1&&document.querySelector(`#planView [data-pdev="${seat.id}"]`).classList.contains('plhi')}),'點設備的埠會標出平面圖上的座位');
  ok(await p.evaluate(()=>{const seat=S.devices.find(d=>d.plan&&d.type==='seat'&&planSwLinks(d).length);if(!seat)return true;ui.plSel=null;document.querySelector(`#planView [data-pdev="${seat.id}"]`).click();const pop=$('plPop');const ok1=!!pop&&!!pop.querySelector('.ppg button.on');document.querySelector(`#planView [data-pdev="${seat.id}"]`).dispatchEvent(new MouseEvent('contextmenu',{bubbles:true,cancelable:true,clientX:200,clientY:200}));const ok2=!!$('plMenu');$('plMenu')&&$('plMenu').remove();return ok1&&ok2}),'點座位跳出交換器埠位、右鍵選單');
  ok(await p.evaluate(()=>{const pl=curPlan();const L=S.devices.filter(d=>d.plan&&d.plan.id===pl.id);if(L.length<2)return true;ui.plEdit=true;ui.plMulti=new Set(L.map(d=>'d:'+d.id));renderPlan();const bar=!!document.querySelector('.plmbar');const s0=L[0].plan.s||1;planMultiScale(1.15);const ok1=Math.abs((L[0].plan.s||1)-s0*1.15)<.02;undo();const L2=S.devices.filter(d=>d.plan&&d.plan.id===curPlan().id);ui.plMulti=new Set(L2.map(d=>'d:'+d.id));planMultiAlign('left');const xs=new Set(L2.map(d=>d.plan.x));const ok2=xs.size===1;undo();ui.plMulti.clear();ui.plEdit=false;renderAll();return bar&&ok1&&ok2}),'平面圖多選、縮放與對齊');
  ok(await p.evaluate(()=>{const ok1=!!document.querySelector('#planView .plfloat')&&!!document.querySelector('#planView .plstat .plpill');const prev=prefs.plLod;prefs.plLod='on';renderPlan();const ok2=$('plCv').classList.contains('pl-lod');prefs.plLod=prev;renderPlan();const d=S.devices.find(x=>x.plan&&x.plan.id===curPlan().id);planApplySearch(d.name);const ok3=document.querySelector(`[data-pdev="${d.id}"]`).classList.contains('hit');planApplySearch('');const es=addDev('seat',{name:'CI空孔',x:0,y:0});es.ports.find(p=>p.side===1).wire='E99';es.plan={id:curPlan().id,x:960,y:320};normalize(S);renderPlan();const eb=document.querySelector('[data-pl="statpop"][data-mode="empty"]');eb&&eb.click();const ok4=!!$('plStatPop')&&$('plCv').classList.contains('plf-empty')&&!!document.querySelector(`#plStatPop [data-pljump="${es.id}"]`);ui.plFilter=null;ui.plStatPop=null;S.devices=S.devices.filter(x=>x!==es);I=idx();renderPlan();return ok1&&ok2&&ok3&&ok4}),'平面圖狀態摘要、空孔清單全亮、LOD 精簡與即時搜尋高亮');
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
  ok(await p.evaluate(()=>{openCoOutage();const ok1=!!document.querySelector('#mod');closeModal();const keep=JSON.stringify(S);const a=addDev('end',{name:'CO-A',kind:'印表機',x:100,y:320}),b=addDev('end',{name:'CO-B',kind:'印表機',x:220,y:320}),c=addDev('end',{name:'CO-C',kind:'印表機',x:340,y:320});const h=addDev('hub',{name:'CO-HUB',n:8,x:160,y:140});S.cables.push({id:uid('c'),a:h.ports[0].id,b:a.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]},{id:uid('c'),a:h.ports[1].id,b:b.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]});normalize(S);I=idx();const raw=[{devices:[{id:c.id},{id:a.id}],count:5,paired:4,last_ts:1000},{devices:[{id:a.id},{id:b.id},{id:c.id}],count:2,paired:2,last_ts:900}];const r1=refineCoOutageGroups(raw,true);const ok2=r1.groups.length===1&&r1.groups[0].mode==='attach'&&r1.groups[0].targetHub.id===h.id&&r1.groups[0].unw.length===1&&r1.groups[0].count===7&&r1.groups[0].confidence==='high';const d1=addDev('end',{name:'CO-LOW1',x:100,y:420}),d2=addDev('end',{name:'CO-LOW2',x:220,y:420});const ap=addDev('ap',{name:'CO-AP',x:400,y:140});const w1=addDev('end',{name:'CO-W1',x:400,y:260}),w2=addDev('end',{name:'CO-W2',x:500,y:260});w1.wifi={ap:ap.id};w2.wifi={ap:ap.id};const fpRaw=[{devices:[{id:d1.id},{id:d2.id}],count:1,paired:0,last_ts:800},{devices:[{id:w1.id},{id:w2.id}],count:4,paired:4,last_ts:850}];const rs=refineCoOutageGroups(fpRaw,{onlyUnwired:true,mode:'strict'});const ra=refineCoOutageGroups(fpRaw,{onlyUnwired:true,mode:'all'});const okFp=rs.groups.length===0&&rs.hiddenLow===1&&ra.groups.length===1&&ra.groups[0].confidence==='low';S.coIgnore=[r1.groups[0].sig];const ri=refineCoOutageGroups(raw,{onlyUnwired:true,mode:'strict'});const okIgn=ri.groups.length===0&&ri.hiddenIgn===1&&JSON.stringify(projData()).includes('"coIgnore"');S.coIgnore=[];attachToExistingNet(h.id,[c.id]);const r2=refineCoOutageGroups(raw,true);const ok3=r2.groups.length===0;S=JSON.parse(keep);I=idx();renderAll();return ok1&&ok2&&okFp&&okIgn&&ok3}),'同斷同復推斷 HUB 視窗、防誤判過濾、忽略清單與既有 HUB 補接');
  ok(await p.evaluate(()=>{$('bGame').click();const on=ISO.on&&!$('isoView').hidden&&ISO.scene&&ISO.scene.nodes.length>0&&document.querySelectorAll('#isoHotbar .ihslot').length===6;$('isoExit').click();const off=!ISO.on&&$('isoView').hidden&&ISO.raf===0;return on&&off}),'2.5D 等角戰情室模式開啟、渲染與關閉釋放資源');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);$('bGame').click();$('isoEditBtn').click();const eOn=ISO.edit&&!$('isoHint').hidden&&!!$('isoHotbar').querySelector('[data-iz="undo"]');const n0=S.devices.length,c0=S.cables.length;isoPlaceNew('hub',5.5,4.25);const nh=S.devices.find(d=>d.id===ISO.selId);const posOk=!!nh&&S.devices.length===n0+1&&(ISO.scene.planMap?!!nh.plan:!!nh.iso);const inp=$('iiName');inp.value='25D-HUB';inp.dispatchEvent(new Event('change'));const renOk=S.devices.find(d=>d.id===nh.id).name==='25D-HUB';isoRotateSel(1);const rotOk=S.devices.find(d=>d.id===nh.id).isoRot===1;isoPlaceNew('end',7.25,4.25);const np=S.devices.find(d=>d.id===ISO.selId);isoWireDevices(nh.id,np.id,nh.ports[0].id,{x:400,y:400});const wireOk=S.cables.length===c0+1;undo();const undoOk=S.cables.length===c0;$('isoExit').click();S=JSON.parse(keep);I=idx();renderAll();return eOn&&posOk&&renOk&&rotOk&&wireOk&&undoOk}),'2.5D 編輯模式（放置、旋轉、即時改名、接線與復原）');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);S.plans=[{id:'plrk',name:'1F',w:1200,h:800,shapes:[{id:'rsh1',k:'rack',rack:'R9',x:200,y:200}]}];S.racks=[{name:'R9',size:42}];const sw=addDev('sw',{name:'CI-GS1900',n:24,x:200,y:200});sw.plan={id:'plrk',x:260,y:320};normalize(S);setView('plan');planRackModal('R9');ui.plRkAdd=true;ui.plRq='CI-GS1900';renderInsp();document.querySelector(`#inspBody [data-rkd="${sw.id}"] [data-rkin]`).click();const noDup=!sw.plan&&document.querySelectorAll(`#planView [data-pdev="${sw.id}"]`).length===0&&document.querySelectorAll(`#planView [data-plrack="R9"] [data-rkli="${sw.id}"]`).length===1;ui.plEdit=true;ui.plShape='rsh1';renderPlan();document.querySelector('#planView [data-pl="shdel"]').click();const cleanDel=!sw.rack&&!sw.u&&!S.racks.some(r=>r.name==='R9');S.racks.push({name:'R9',size:42});const emptyNew=rackDevs('R9').length===0;S=JSON.parse(keep);I=idx();setView('map');renderAll();return noDup&&cleanDel&&emptyNew}),'設備移入機櫃後平面圖不重複顯示、移除機櫃同步清除設備歸屬');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);S.plans=[{id:'pl_iso',name:'2F',w:1200,h:800,shapes:[{id:'rm1',k:'room',x:60,y:60,w:260,h:180,t:'弱電間'}]}];const edge=addDev('router',{name:'Edge-GW',n:8,x:100,y:100});edge.plan={id:'pl_iso',x:180,y:140};const br=addDev('sw',{name:'BR63',n:8,x:320,y:100});br.pending=true;const pc=addDev('end',{name:'CI-PC2',x:400,y:200});pc.plan={id:'pl_iso',x:520,y:260};S.cables.push({id:uid('c'),a:edge.ports[0].id,b:pc.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]});normalize(S);I=idx();ISO.sceneId='plan:pl_iso';setIsoMode(true);const noFakeCore=!ISO.scene.nodeMap.has(br.id)&&!ISO.scene.zones.some(z=>z.label==='機房核心');const edgeKind=ISO.scene.nodeMap.get(edge.id)?.kind==='netbox';ISO.sceneId='auto';isoBuildScene();const brNode=ISO.scene.nodeMap.get(br.id);const autoOk=!!brNode&&brNode.kind==='netbox'&&brNode.unw===true;setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return noFakeCore&&edgeKind&&autoOk}),'2.5D 未確認／非機櫃設備不會誤判為機房機櫃');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const cam=addDev('end',{name:'CAM-01',kind:'IP Cam',x:100,y:100});const ph=addDev('end',{name:'PH-01',kind:'IP Phone',x:200,y:100});const nb=addDev('end',{name:'NB-01',kind:'筆電',x:300,y:100});const nas=addDev('end',{name:'NAS-01',kind:'NAS',x:400,y:100});const plc=addDev('end',{name:'PLC-01',kind:'PLC 控制器',x:500,y:100});const sw=S.devices.find(d=>d.type==='sw'&&d.ports.length>=8);[cam,ph,nb,nas,plc].forEach(d=>{const fp=sw.ports.find(p=>!I.cab[p.id]);if(fp)S.cables.push({id:uid('c'),a:fp.id,b:d.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]});I=idx()});normalize(S);I=idx();ISO.sceneId='auto';setIsoMode(true);const m=ISO.scene.nodeMap;const kindsOk=m.get(cam.id)?.kind==='cam'&&m.get(ph.id)?.kind==='phone'&&m.get(nb.id)?.kind==='laptop'&&m.get(nas.id)?.kind==='nas'&&m.get(plc.id)?.kind==='plc';ISO.selId=cam.id;ISO.inspTab='ports';isoRenderInsp();document.querySelector('#isoInsp [data-ia="tab:info"]').click();const stayIso=ISO.on&&ISO.inspTab==='info'&&!!$('iiKind');$('isoIconIn').click();const scUp=ISO.iconScale>1;$('isoIconVal').click();const scRst=ISO.iconScale===1;const f0=ISO.showFlow;$('isoFlowBtn').click();const fTog=ISO.showFlow===!f0;$('isoFlowBtn').click();setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return kindsOk&&stayIso&&scUp&&scRst&&fTog}),'2.5D 多設備模型、右側原地檢視資訊、圖示縮放與設備下流量開關');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const ht=TEMPLATES.find(t=>t.id==='home');buildTpl(ht);const tab=addDev('end',{name:'iPad',kind:'平板 / HMI',x:0,y:0});tab.plan={id:'pl_home',x:780,y:620};normalize(S);I=idx();const hasHomePlan=S.mode==='home'&&(S.plans||[]).some(pl=>pl.id==='pl_home')&&JSON.stringify(projData()).includes('"isoProps"');ISO.sceneId=null;setIsoMode(true);const stHome=ISO.style==='home'&&ISO.sceneId==='plan:pl_home'&&!$('isoScene').textContent.includes('自動居家實景');const kinds=new Set(ISO.scene.nodes.map(n=>n.kind));const spritesOk=kinds.has('home_router')&&kinds.has('modem')&&kinds.has('tv')&&kinds.has('console')&&kinds.has('iot')&&kinds.has('phone_mob')&&kinds.has('tablet')&&kinds.has('laptop');const np=isoAddProp('sofa',8,8);const pInsp=ISO.selPropId===np.id&&!!$('ipName')&&!!$('ipKind');const pr0=np.rot||0;isoRotateSel(1);const pRot=np.rot===(pr0+1)%4;const dp=isoDupProp(np.id);const pDup=!!dp&&S.isoProps.some(x=>x.id===dp.id);isoDelProp(dp.id);const pDel=!S.isoProps.some(x=>x.id===dp.id);undo();const pUndo=S.isoProps.some(x=>x.id===dp.id);const rtr=ISO.scene.nodes.find(n=>n.kind==='home_router');isoOpenMenu({clientX:400,clientY:300},rtr,null,null);const devMenuOk=!!$('isoMenu')&&!!$('isoMenu').querySelector('[data-im="rename"]')&&!!$('isoMenu').querySelector('[data-im="unplace"]');isoCloseMenu();isoOpenMenu({clientX:400,clientY:300},null,{gx:4,gy:4},null);const bgMenuOk=!!$('isoMenu')&&!!$('isoMenu').querySelector('[data-im="prop:sofa"]');isoCloseMenu();document.querySelector('#isoStyleSeg [data-isostyle="office"]').click();const swOff=ISO.style==='office'&&S.mode==='office';setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return hasHomePlan&&stHome&&spritesOk&&pInsp&&pRot&&pDup&&pDel&&pUndo&&devMenuOk&&bgMenuOk&&swOff}),'暖木家庭風格、手機／平板／筆電／小烏龜專屬模型、2.5D 居家物件編輯與右鍵選單');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const ht=TEMPLATES.find(t=>t.id==='home');buildTpl(ht);ISO.sceneId=null;setIsoMode(true);const tv=ISO.scene.nodes.find(n=>n.kind==='tv');ISO.selId=tv.id;ISO.cam={x:123,y:234,z:1.35};document.querySelector('#isoStyleSeg [data-isostyle="office"]').click();const keepCam1=ISO.cam.x===123&&ISO.cam.y===234&&ISO.cam.z===1.35&&ISO.selId===tv.id;document.querySelector('#isoStyleSeg [data-isostyle="home"]').click();const keepCam2=ISO.cam.x===123&&ISO.cam.y===234&&ISO.cam.z===1.35&&ISO.selId===tv.id;isoOpenMenu({clientX:400,clientY:300},tv,null,null);const sc0=tv.dev.isoSc||1;const hasGrip=!!$('isoMenu').querySelector('.imhd .imgrip');$('isoMenu').querySelector('[data-im="scup"]').click();const stay1=!!$('isoMenu');$('isoMenu').querySelector('[data-im="scup"]').click();const stay2=!!$('isoMenu')&&(tv.dev.isoSc||1)>sc0+0.25&&$('isoMenu').querySelector('[data-imsc]').textContent===Math.round((tv.dev.isoSc||1)*100)+'%';$('isoMenu').querySelector('[data-im="rot"]').click();const stayRot=!!$('isoMenu')&&(tv.dev.isoRot||0)===1;isoCloseMenu();const sf=ISO.scene.props.find(x=>x.kind==='sofa');isoDrawFrame(performance.now()+50);const pr0=(ISO.propHits.find(h=>h.id===sf.id)||{}).r||0;$('isoIconIn').click();$('isoIconIn').click();isoDrawFrame(performance.now()+120);const pr1=(ISO.propHits.find(h=>h.id===sf.id)||{}).r||0;const propFollows=pr0>0&&pr1>pr0*1.2;$('isoIconVal').click();isoOpenMenu({clientX:400,clientY:300},null,{gx:4,gy:4},null);$('isoMenu').querySelector('[data-im="floor:oak"]').click();const flStay=!!$('isoMenu')&&ISO.floor==='oak'&&S.isoFloor==='oak'&&$('isoFloorSel').value==='oak'&&projData().isoFloor==='oak'&&ISO.cam.z===1.35;isoSetFloor('auto',true);isoCloseMenu();setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return keepCam1&&keepCam2&&hasGrip&&stay1&&stay2&&stayRot&&propFollows&&flStay}),'2.5D 切換模式不重置視角與選取、地板多色系、物件隨全域縮放與可拖曳右鍵選單');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),keepLive=ui.live,st0=ISO.style;const ht=TEMPLATES.find(t=>t.id==='home');buildTpl(ht);normalize(S);I=idx();const by=n=>S.devices.find(d=>d.name===n);const rt=by('主路由器 RT-AX86U'),isp=by('中華電信 光世代'),tv=by('客廳 65 吋電視');const wan=rt.ports.find(p=>p.label==='WAN');const c=I.cab[tv.ports[0].id],tvPeer=c.a===tv.ports[0].id?c.b:c.a;ui.live={demoOnly:true,devices:{},ping:{},ports:{[wan.id]:{up:true,in:300e6,out:50e6},[tvPeer]:{up:true,in:4e6,out:80e6}}};ISO.sceneId=null;setIsoMode(true);if(ISO.style!=='home')document.querySelector('#isoStyleSeg [data-isostyle="home"]').click();const m=$('isoMeters'),t1=m.textContent.replace(/\s+/g,' ');const rateOk=t1.includes('↓300M ↑50.0M')&&/無線\s*3/.test(t1)&&/有線\s*5/.test(t1)&&t1.includes(tv.name)&&t1.includes('84.0M')&&m.querySelector('[data-ih="wan"]').classList.contains('ok');ui.live.ports[wan.id]={up:false,in:0,out:0};isoRefreshLive();const cut=m.querySelector('[data-ih="wan"]');const cutOk=cut.classList.contains('bad')&&cut.textContent.includes('外網斷線');ui.live.ping[isp.id]={st:'down'};isoRefreshLive();const w=m.querySelector('[data-ih="wan"]');const badOk=cutOk&&w.classList.contains('bad')&&w.textContent.includes('數據機離線');m.querySelector('[data-ih="top"]').click();const tn=ISO.scene.nodes.find(n=>n.dev===tv||n.members?.includes(tv));const jump=!!tn&&ISO.selId===tn.id&&ISO.inspTab==='flow';document.querySelector('#isoStyleSeg [data-isostyle="office"]').click();const office=!m.querySelector('.ihm')&&!m.parentElement.classList.contains('home')&&m.textContent.includes('埠流量合計');if(ISO.style!==st0)document.querySelector(`#isoStyleSeg [data-isostyle="${st0}"]`).click();setIsoMode(false);ui.live=keepLive;S=JSON.parse(keep);I=idx();renderAll();return rateOk&&badOk&&jump&&office}),'2.5D 家庭模式頂列：外網下載／上傳、無線／有線、發射器、最耗頻寬，可點擊定位');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);S.plans=[{id:'pl_rk3',name:'1F',w:1200,h:800,shapes:[{id:'rs1',k:'rack',rack:'RK_CI',x:200,y:200}]}];S.racks=[{name:'RK_CI',size:42}];const sw1=addDev('sw',{name:'SW-A',n:8,x:100,y:100});sw1.rack='RK_CI';sw1.u=40;const sw2=addDev('sw',{name:'SW-B',n:8,x:100,y:200});sw2.rack='RK_CI';sw2.u=38;const pc1=addDev('end',{name:'PC-X',x:400,y:300});pc1.plan={id:'pl_rk3',x:520,y:360};S.cables.push({id:uid('c'),a:sw1.ports[0].id,b:sw2.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]},{id:uid('c'),a:sw2.ports[1].id,b:pc1.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]});normalize(S);I=idx();setView('plan');planRackModal('RK_CI');ui.plRkAdd=true;renderInsp();const has2dModem=!!document.querySelector('#rkT option[value="end:ISP 數據機"]');ISO.sceneId='plan:pl_rk3';setIsoMode(true);const rkNodes=ISO.scene.nodes.filter(n=>n.isRackCab);const unified=rkNodes.length===1&&rkNodes[0].id==='rack:RK_CI'&&rkNodes[0].devs.length===2&&!ISO.scene.nodeMap.has(sw1.id)&&!ISO.scene.nodeMap.has(sw2.id)&&ISO.scene.devToNode.get(sw2.id)===rkNodes[0];const edgeOk=ISO.scene.edges.some(e=>(e.a.id==='rack:RK_CI'&&e.b.id===pc1.id)||(e.b.id==='rack:RK_CI'&&e.a.id===pc1.id))&&!ISO.scene.edges.some(e=>e.a.id===e.b.id);isoOpenMenu({clientX:300,clientY:300},null,{gx:6,gy:6},null);const bgHasRackModem=!!$('isoMenu').querySelector('[data-im="add:rack"]')&&!!$('isoMenu').querySelector('[data-im="add:modem"]');isoCloseMenu();const nr=isoAddRack(7,5);const emptyRkNd=ISO.scene.nodeMap.get('rack:'+nr.name);isoDrawFrame(performance.now()+30);const emptyOk=!!emptyRkNd&&emptyRkNd.isRackCab&&emptyRkNd.devs.length===0&&emptyRkNd.dev===null&&!!document.querySelector('#irkT option[value="end:ISP 數據機"]');const mdm=isoRackAddNew(nr.name,'end:ISP 數據機','中華小烏龜');const addMdmOk=!!mdm&&mdm.kind==='ISP 數據機'&&mdm.rack===nr.name&&ISO.scene.nodeMap.get('rack:'+nr.name).devs.length===1;ISO.selId=mdm.id;isoRenderInsp();const drillBack=!!document.querySelector('#isoInsp [data-ia="backrack"]');document.querySelector('#isoInsp [data-ia="backrack"]').click();const backOk=ISO.selId==='rack:'+nr.name;isoWriteNodePos(ISO.scene.nodeMap.get('rack:'+nr.name),8.5,6.5);isoBuildScene();const movedOk=Math.abs(ISO.scene.nodeMap.get('rack:'+nr.name).gx-8.5)<0.5;isoRackTakeOut(nr.name,mdm.id);const takeOutOk=!mdm.rack&&ISO.scene.nodeMap.get('rack:'+nr.name).devs.length===0&&ISO.scene.nodeMap.has(mdm.id);setIsoMode(false);S=JSON.parse(keep);I=idx();setView('map');renderAll();return has2dModem&&unified&&edgeOk&&bgHasRackModem&&emptyOk&&addMdmOk&&drillBack&&backOk&&movedOk&&takeOutOk}),'數據機選項、2.5D 機櫃整合單一立體物件與機櫃新增／放入／移出管理');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);addNew('end',{x:420,y:260},'PC 桌機');const d=S.devices[S.devices.length-1];drawUnz();const stayAdd=Math.abs(d.x-420)<=10&&Math.abs(d.y-260)<=10;const c0=S.cables.find(c=>{const a=I.owner[c.a],b=I.owner[c.b];return a&&b&&(a.type==='end'||b.type==='end')});const endD=I.owner[c0.a].type==='end'?I.owner[c0.a]:I.owner[c0.b];const ox=endD.x,oy=endD.y;delCable(c0.id);drawUnz();const stayUnplug=Math.abs(endD.x-ox)<=10&&Math.abs(endD.y-oy)<=10;S=JSON.parse(keep);I=idx();renderAll();return stayAdd&&stayUnplug}),'未配置／拔線設備不會自動彈遠');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const ps=[1,2,3,4,5].map(i=>addDev('end',{name:'PRT-'+i,kind:'印表機',x:100+i*120,y:360}));const h=addDev('hub',{name:'CI-8F-HUB',n:8,x:340,y:160});ps.forEach((pr,i)=>S.cables.push({id:uid('c'),a:h.ports[i].id,b:pr.ports[0].id,label:'',type:'Cat6',dir:'none',wps:[]}));normalize(S);I=idx();const d1=downstreamOf(h.id,false);const ok1=d1.size===6&&ps.every(pr=>d1.has(pr.id));const sw=addDev('sw',{name:'CI-UP-SW',n:8,x:340,y:40});S.cables.push({id:uid('c'),a:sw.ports[0].id,b:h.ports[7].id,label:'',type:'Cat6',dir:'none',wps:[]});normalize(S);I=idx();const d2=downstreamOf(h.id,false);const ok2=d2.size===6&&ps.every(pr=>d2.has(pr.id))&&!d2.has(sw.id);S=JSON.parse(keep);I=idx();renderAll();return ok1&&ok2}),'獨立 HUB 與接上層交換器的 HUB 右鍵選取底下全部終端');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);S.plans=[{id:'pl_tip',name:'1F',w:1200,h:800,shapes:[]}];const sw=S.devices.find(d=>d.type==='sw'&&d.ports.some(p=>!I.cab[p.id]));const pc=addDev('end',{name:'PJ10',ip:'192.168.3.49',mac:'AA:BB:CC:11:22:33',x:200,y:200});pc.user='王小明';pc.plan={id:'pl_tip',x:300,y:300};const fp=sw.ports.find(p=>!I.cab[p.id]);S.cables.push({id:uid('c'),a:fp.id,b:pc.ports[0].id,label:'B12',type:'Cat6',dir:'none',wps:[]});ui.names=Object.assign({},ui.names||{},{'aa:bb:cc:11:22:33':{name:'PC-WANG-01',ip:'192.168.3.49'}});normalize(S);I=idx();ISO.sceneId='plan:pl_tip';setIsoMode(true);const nd=ISO.scene.nodeMap.get(pc.id);const h=isoTipHTML(nd,null);const tipOk=h.includes('王小明')&&h.includes('PC-WANG-01')&&h.includes('B12')&&h.includes('192.168.3.49')&&!h.includes('右鍵')&&!h.includes('長按移動');setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return tipOk}),'2.5D 滑鼠提示顯示使用人、主機名稱、線號與網路狀態（不含右鍵／長按文字）');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);S.plans=[{id:'pl_i2',name:'1F',w:1200,h:800,shapes:[]}];const ap=addDev('ap',{name:'AP-CI',x:100,y:100});ap.plan={id:'pl_i2',x:200,y:200};const pc=addDev('end',{name:'CI-NB',ip:'192.168.1.88',x:200,y:200});pc.plan={id:'pl_i2',x:400,y:300};const st=addDev('seat',{name:'座位 Z1',x:0,y:0});st.plan={id:'pl_i2',x:560,y:300};normalize(S);I=idx();ISO.sceneId='plan:pl_i2';setIsoMode(true);ISO.selId=pc.id;ISO.inspTab='info';isoRenderInsp();$('iiUser').value='林志明';$('iiUser').dispatchEvent(new Event('change'));$('iiGw').value='192.168.1.254';$('iiGw').dispatchEvent(new Event('change'));$('iiTrack').value='dns';$('iiTrack').dispatchEvent(new Event('change'));const hasDns=!!$('iiDns');const wj=document.querySelector('#isoInsp [data-ipwj]');wj.value='Z01';wj.dispatchEvent(new Event('change'));const wfOn=document.querySelector('#isoInsp [data-iwfm="wifi"]');wfOn.click();const wifiOk=!!pc.wifi&&!!$('iiWfAp')&&!!$('iiWfBand');$('iiType').value='sw';$('iiType').dispatchEvent(new Event('change'));const typeSwOk=pc.type==='sw'&&!!$('iiVar')&&!!$('iiRack');ISO.selId=st.id;ISO.inspTab='info';isoRenderInsp();const j0=seatJacks(st).length;document.querySelector('#isoInsp [data-ipjadd="phone"]').click();const seatAddOk=seatJacks(st).length===j0+1;setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return pc.user==='林志明'&&pc.gw==='192.168.1.254'&&hasDns&&wifiOk&&typeSwOk&&seatAddOk}),'2.5D 設備資訊補齊日常平面欄位（使用人、線號／座位孔、GW／追蹤、Wi-Fi、機櫃與類型切換）');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const prevSwap=prefs.plSwap;prefs.plSwap=false;S.plans=[{id:'pl_ly',name:'1F',w:1200,h:800,shapes:[]}];normalize(S);I=idx();setView('plan');ui.plEdit=true;renderPlan();const st1=document.querySelector('#planView .plstage').getBoundingClientRect(),sd1=document.querySelector('#planView .plside').getBoundingClientRect(),sp1=$('plSplit').getBoundingClientRect();const lr1=st1.left<sd1.left&&sp1.width>=8;document.querySelector('#planView [data-pl="swap"]').click();const st2=document.querySelector('#planView .plstage').getBoundingClientRect(),sd2=document.querySelector('#planView .plside').getBoundingClientRect();const lr2=sd2.left<st2.left&&prefs.plSwap===true;document.querySelector('#planView [data-pl="swap"]').click();ui.plEdit=false;prefs.plSwap=prevSwap;savePrefs();setView('map');setIsoMode(true);const defCol=$('isoQuest').classList.contains('col')&&$('isoInsp').hidden&&!!$('isoQuest').querySelector('.iqhd .iqgrip');const nd=ISO.scene.nodes[0];ISO.selId=nd.id;ISO.inspCol=false;isoRenderInsp();const hasGrip=!!$('isoInsp').querySelector('.iihd .iigrip')&&!!$('isoInspCol');$('isoInspCol').click();const colOk=$('isoInsp').classList.contains('col');ISO.inspPos={left:48,top:80};isoApplyPanelPos($('isoInsp'),ISO.inspPos);const moveOk=parseInt($('isoInsp').style.left,10)>=6&&parseInt($('isoInsp').style.top,10)>=6;setIsoMode(false);S=JSON.parse(keep);I=idx();renderAll();return lr1&&lr2&&defCol&&hasGrip&&colOk&&moveOk}),'平面圖可調分割與對調位置、2.5D 預設收合任務與管理卡可收合及拖曳移動');
  ok(await p.evaluate(()=>{const q=$('q');q.value='PC-01';q.dispatchEvent(new Event('input',{bubbles:true}));const qr=q.getBoundingClientRect(),qc=$('qcount').getBoundingClientRect(),cs=getComputedStyle(q);const textW=qr.width-parseFloat(cs.paddingLeft)-parseFloat(cs.paddingRight);const noOverlap=qc.left>=qr.right-1;q.value='';q.dispatchEvent(new Event('input',{bubbles:true}));return textW>=50&&noOverlap}),'頂部搜尋框輸入文字可見且不與筆數重疊');
  ok(await p.evaluate(()=>{const vis=!$('fScan').hidden;openScan();const hasGuide=$('mod').innerHTML.includes('127.0.0.1:8080')&&!!$('scGuide');closeModal();return vis&&hasGuide}),'掃描設備選單常駐顯示，線上版點開顯示本機服務引導');
  ok(await p.evaluate(()=>{const lc=$('liveChip'),bm=$('bMrtg'),bs=$('bSettings'),ba=$('bAuth');const h0=[lc.hidden,bm.hidden,bs.hidden,ba.hidden];lc.hidden=false;lc.innerHTML='<i></i>42 在線 · 3 異常';bm.hidden=false;bs.hidden=false;ba.hidden=false;const fr=document.querySelector('[data-popbtn="popFile"]').getBoundingClientRect();const ok1=fr.right<=innerWidth+1;lc.hidden=h0[0];bm.hidden=h0[1];bs.hidden=h0[2];ba.hidden=h0[3];return ok1}),'監控服務工具列全部顯示時「檔案」按鈕不超出畫面');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const host=addDev('end',{name:'ESXi-CI',kind:'伺服器',ip:'192.168.10.2',x:300,y:200});const v1=addDev('end',{name:'AD01-CI',kind:'伺服器',ip:'192.168.10.11',x:500,y:200});const v2=addDev('end',{name:'AD02-CI',kind:'伺服器',ip:'192.168.10.12',x:500,y:320});renderAll();$('q').value='192.168.10.';$('q').dispatchEvent(new Event('input',{bubbles:true}));$('qsel').click();const selOk=ui.grp.has(v1.id)&&ui.grp.has(v2.id)&&!$('grpbar').hidden&&!!$('grpbar').querySelector('[data-g="tovm"]');$('qbox').click();const boxOn=ui.boxMode&&$('qbox').classList.contains('on');$('qbox').click();assignVmHost([v1.id,v2.id],host.id);const hidOk=!document.querySelector(`#devs [data-dev="${v1.id}"]`)&&!!document.querySelector(`#devs [data-dev="${host.id}"] .vmbadge`)&&vmsOf(host).length===2&&v1.track==='ip';$('q').value='AD01-CI';$('q').dispatchEvent(new Event('input',{bubbles:true}));const hostLit=ui.match&&ui.match.lit.has(host.id);const cardOk=$('inspBody').innerHTML.includes('AD01-CI')&&$('inspBody').innerHTML.includes('AD02-CI');ejectVm(v1.id);const ejOk=!isVm(v1)&&vmsOf(host).length===1;$('q').value='';ui.q='';S=JSON.parse(keep);I=idx();renderAll();return selOk&&boxOn&&hidOk&&hostLit&&cardOk&&ejOk}),'搜尋結果全選／框選與實體伺服器 VM 歸入、隱藏、徽章、搜尋高亮及移出');
  ok(await p.evaluate(()=>{const prevG=ISO.iconScale;setIsoMode(true);isoSetIconScale(1.8);const nd=ISO.scene.nodes.find(n=>n.dev&&!n.isRackCab&&!String(n.id).startsWith('rack:'));const d=nd.dev;const prevD=d.isoSc;isoSetDevScale(d,1.35);isoDrawFrame((ISO.lastT||0)+100);const r1=(ISO.hits.find(h=>h.id===nd.id)||{}).r||0;isoSetDevScale(d,1.8);isoDrawFrame((ISO.lastT||0)+100);const r2=(ISO.hits.find(h=>h.id===nd.id)||{}).r||0;if(prevD==null)delete d.isoSc;else d.isoSc=prevD;isoSetIconScale(prevG);setIsoMode(false);return r2>r1*1.2}),'2.5D 全域 180% 時單台設備從 135% 放大到 180% 實際畫面仍持續放大');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const prevSrv=window.NETMAP_SERVER;window.NETMAP_SERVER={pid:'ci_iso'};S.isoProps=[{id:'ip_ci',scene:'auto',kind:'sofa',name:'測試沙發',gx:4,gy:4,rot:0,sc:1}];S.isoFloor='walnut';isoLocalSave();const merged=isoLocalMerge({devices:[],cables:[],racks:[]});localStorage.removeItem(isoLocalKey());window.NETMAP_SERVER=prevSrv;S=JSON.parse(keep);return Array.isArray(merged.isoProps)&&merged.isoProps.length===1&&merged.isoProps[0].id==='ip_ci'&&merged.isoFloor==='walnut'}),'2.5D 居家物件與地板設定自動保存與本機備援還原');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),th=prefs.plTheme;prefs.plTheme='light';S.plans=[{id:'pl_sm',name:'1F',w:1200,h:800,shapes:[{id:'rm1',k:'rect',x:20,y:20,w:900,h:600,t:'業務部'}]}];
    const a=addDev('end',{name:'PC-SM1',kind:'PC 桌機',x:0,y:0}),b=addDev('end',{name:'PRN-SM1',kind:'印表機',x:0,y:0}),c=addDev('end',{name:'CAM-SM1',kind:'IP Cam',x:0,y:0});a.plan={id:'pl_sm',x:200,y:200};b.plan={id:'pl_sm',x:400,y:200};c.plan={id:'pl_sm',x:600,y:200};normalize(S);I=idx();ui.planId='pl_sm';setView('plan');
    const std=!$('planView').classList.contains('pl-smart');document.querySelector('#planView [data-pl="theme"]').click();const smart=$('planView').classList.contains('pl-smart')&&prefs.plTheme==='smart'&&!!document.querySelector('#planView .plcard .pic')&&!!document.querySelector('#planView .plrstat');
    const bar=[...document.querySelectorAll('#planView .plcat')];const cnt=k=>+(document.querySelector(`#planView .plcat[data-cat="${k}"] b`)||{}).textContent;const nOk=bar.length===7&&cnt('prn')===1&&cnt('cam')===1&&cnt('pc')===1;
    document.querySelector('#planView .plcat[data-cat="prn"]').click();const hiP=document.querySelector(`#planView [data-pdev="${b.id}"]`),loP=document.querySelector(`#planView [data-pdev="${a.id}"]`);const filt=hiP.classList.contains('plcm')&&!loP.classList.contains('plcm')&&+getComputedStyle(loP).opacity<.5&&+getComputedStyle(hiP).opacity>.9&&$('plCv').classList.contains('plcat-on');
    document.querySelector('#planView .plcat[data-cat="prn"]').click();const clr=!ui.plCat&&!$('plCv').classList.contains('plcat-on');
    const card=getComputedStyle(document.querySelector(`#planView [data-pdev="${a.id}"] .pn`));const det=document.querySelector(`#planView [data-pdev="${a.id}"] .pdet`);const tip=!!det&&getComputedStyle(det).display==="none";const room=getComputedStyle(document.querySelector('#planView .plshape.rect'));const floor=/gradient/.test(room.backgroundImage)&&parseFloat(room.borderTopWidth)>=6;const glass=/blur/.test(card.backdropFilter||card.webkitBackdropFilter||'')&&parseFloat(card.borderTopLeftRadius)>=12;
    document.querySelector('#planView [data-pl="theme"]').click();const back=!$('planView').classList.contains('pl-smart')&&prefs.plTheme==='light';
    prefs.plTheme=th;savePrefs();S=JSON.parse(keep);I=idx();ui.plCat=null;setView('map');renderAll();return std&&smart&&nOk&&filt&&clr&&glass&&tip&&floor&&back}),'平面圖暗色智慧平面切換（明亮地板、厚牆、單行膠囊、細節收合）與分類膠囊篩選');
  ok(await p.evaluate(async()=>{const keep=JSON.stringify(S),th=prefs.plTheme,hi=prefs.plHideIp;prefs.plTheme='smart';prefs.plHideIp=false;ui.plGuideOff=false;S.plans=[{id:'pl_bp',name:'空白1F',w:1200,h:800,shapes:[]}];normalize(S);I=idx();ui.planId='pl_bp';ui.plEdit=false;setView('plan');
    const guideOk=!!$('plGuide');document.querySelector('#plGuide [data-pl="guidex"]').click();const guideOff=!$('plGuide');
    document.querySelector('#planView [data-pl="noip"]').click();const noipOk=$('plCv').classList.contains('pl-noip');
    const pl=curPlan();pl.bg='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';pl.bw=800;pl.bh=600;renderPlan();
    document.querySelector('#planView [data-pl="bgbp"]').click();const bpOk=pl.bgMode==='blueprint'&&!!document.querySelector('#planView img.plbg.plbg-bp');
    /* 測試純前端 PPTX（ZIP）圖片抽取 */
    const mkZip=(name,data)=>{const nb=new TextEncoder().encode(name),lh=new Uint8Array(30+nb.length+data.length),lv=new DataView(lh.buffer);lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint32(18,data.length,true);lv.setUint32(22,data.length,true);lv.setUint16(26,nb.length,true);lh.set(nb,30);lh.set(data,30+nb.length);const cd=new Uint8Array(46+nb.length),cv=new DataView(cd.buffer);cv.setUint32(0,0x02014b50,true);cv.setUint16(4,20,true);cv.setUint16(6,20,true);cv.setUint32(20,data.length,true);cv.setUint32(24,data.length,true);cv.setUint16(28,nb.length,true);cd.set(nb,46);const eo=new Uint8Array(22),ev=new DataView(eo.buffer);ev.setUint32(0,0x06054b50,true);ev.setUint16(8,1,true);ev.setUint16(10,1,true);ev.setUint32(12,cd.length,true);ev.setUint32(16,lh.length,true);const out=new Uint8Array(lh.length+cd.length+eo.length);out.set(lh,0);out.set(cd,lh.length);out.set(eo,lh.length+cd.length);return out.buffer};
    const fakePng=new Uint8Array(1500);fakePng.set([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]);
    const imgs=await planUnzipPptxImages(mkZip('ppt/media/image1.png',fakePng));
    const pptxOk=imgs.length===1&&imgs[0].data.startsWith('data:image/png;base64,');
    prefs.plTheme=th;prefs.plHideIp=hi;savePrefs();ui.plGuideOff=false;S=JSON.parse(keep);I=idx();setView('map');renderAll();return guideOk&&guideOff&&noipOk&&bpOk&&pptxOk}),'智慧平面空白引導、僅名稱切換、暗色藍圖濾鏡與 PPTX 圖片抽取');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    const h1=addDev('end',{name:'HP-DL380p-01',kind:'伺服器',brand:'HPE',model:'ProLiant DL380p Gen8',ip:'192.168.10.1',track:'ip',x:120,y:120});
    const h2=addDev('end',{name:'HP-DL380p-02',kind:'伺服器',brand:'HPE',model:'ProLiant DL380p Gen8',ip:'192.168.10.2',track:'ip',x:320,y:120});
    const vc=addDev('end',{name:'vCenter',kind:'PC 桌機',ip:'192.168.10.5',x:520,y:120});
    normalize(S);I=idx();ui.sel={dev:vc.id};ui.detail=vc.id;renderAll();
    const kindOk=END_KINDS.includes('虛擬伺服器')&&!rackable({type:'end',kind:'虛擬伺服器'});
    const sel=$('devVmHost');const firstOpt=sel&&sel.options[1]&&sel.options[1].value;
    const orderOk=!!sel&&(firstOpt===h1.id||firstOpt===h2.id);
    /* 從右側欄下拉直接歸入 HP-DL380p-01 */
    sel.value=h1.id;sel.dispatchEvent(new Event('change',{bubbles:true}));
    const assignedOk=vc.vmHost===h1.id&&vc.kind==='虛擬伺服器'&&!document.querySelector(`#devs [data-dev="${vc.id}"]`)&&ui.sel.dev===h1.id&&!!document.querySelector(`[data-vmrow="${vc.id}"]`);
    /* 點開 VM 並用下拉移轉到 HP-DL380p-02，再移出為獨立設備 */
    ui.sel={dev:vc.id};ui.detail=vc.id;renderAll();
    const sel2=$('devVmHost');sel2.value=h2.id;sel2.dispatchEvent(new Event('change',{bubbles:true}));
    const movedOk=vc.vmHost===h2.id&&vmsOf(h1).length===0&&vmsOf(h2).length===1;
    ui.sel={dev:vc.id};ui.detail=vc.id;renderAll();
    const sel3=$('devVmHost');sel3.value='';sel3.dispatchEvent(new Event('change',{bubbles:true}));
    const ejectOk=!vc.vmHost&&!!document.querySelector(`#devs [data-dev="${vc.id}"]`);
    /* 2.5D 設備資訊分頁也有 #iiVmHost 並可直接歸入 */
    setIsoMode(true);ISO.edit=true;ISO.selId=vc.id;ISO.inspTab='info';isoRenderInsp();
    const ii=$('iiVmHost');const isoHas=!!ii;
    if(ii){ii.value=h1.id;ii.onchange({target:ii})}
    const isoOk=isoHas&&vc.vmHost===h1.id&&ISO.selId===h1.id;
    setIsoMode(false);S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return kindOk&&orderOk&&assignedOk&&movedOk&&ejectOk&&isoOk}),'虛擬伺服器種類（不佔機櫃）與 2D／2.5D 右側欄所屬實體主機直接歸入／移轉／移出');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),z0=ui.zoom;setZoom(1);
    const sz=()=>({w:parseFloat($('sizer').style.width),h:parseFloat($('sizer').style.height)});
    const base=sz();
    /* 在很遠處加一台設備 → 邊界跟著擴大 */
    const far=addDev('end',{name:'FarDev',kind:'PC 桌機',x:5200,y:3600});
    normalize(S);I=idx();renderCanvas();const expanded=sz();
    /* 刪掉遠處設備 → 邊界立刻縮回原本大小，不留白 */
    S.devices=S.devices.filter(x=>x.id!==far.id);I=idx();renderCanvas();const shrunk=sz();
    /* 把全部可見設備整體平移到很右下角 (x+3000, y+2400) → 左上也不會留 3000px 空白，sizer 寬高維持一致 */
    S.devices.forEach(d=>{d.x+=3000;d.y+=2400});S.cables.forEach(c=>(c.wps||[]).forEach(w=>{w.x+=3000;w.y+=2400}));
    renderCanvas();const shifted=sz();
    const ok1=expanded.w>base.w+2000&&expanded.h>base.h+1500;
    const ok2=Math.abs(shrunk.w-base.w)<40&&Math.abs(shrunk.h-base.h)<40;
    const ok3=Math.abs(shifted.w-base.w)<40&&Math.abs(shifted.h-base.h)<40;
    S=JSON.parse(keep);I=idx();ui.zoom=z0;renderAll();return ok1&&ok2&&ok3}),'拓樸畫布邊界依目前可見物件自動伸縮，移除遠處設備或整體偏移後不留大片空白');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    const sw=addDev('sw',{name:'SW-Test',x:120,y:120});
    const wrong=addDev('end',{name:'WrongPC',kind:'PC 桌機',x:380,y:120});
    const right=addDev('end',{name:'RightPC',kind:'PC 桌機',x:380,y:260});
    normalize(S);I=idx();
    const sp=sw.ports[0].id,wp=wrong.ports[0].id,rp=right.ports[0].id;
    connect(sp,wp);I=idx();const cid=I.cab[sp].id;I.cab[sp].label='L-99';
    ui.sel={port:sp};ui.detail=sp;prefs.ctxOn=true;renderAll();
    const ctxHas=!!document.querySelector('#ctx [data-cx="relink"]')&&!!document.querySelector('#ctx [data-cx="unplugp"]');
    const inspHas=!!document.querySelector('#inspBody [data-ia="relink"]')&&!!document.querySelector('#inspBody [data-ia="unplug"]');
    /* 點「改接到…」換成 RightPC，保留同條線號並斷開 WrongPC */
    openConnPick(sp);
    const modHas=!!$('cpUnplug')&&!!$('cpPeer');
    cpConnect(sp,rp);I=idx();
    const relinkOk=!!I.cab[sp]&&I.cab[sp].id===cid&&I.cab[sp].label==='L-99'&&(I.cab[sp].a===rp||I.cab[sp].b===rp)&&!I.cab[wp];
    /* 點取消連線（拔線） */
    openConnPick(sp);$('cpUnplug').click();I=idx();
    const unplugOk=!I.cab[sp]&&!I.cab[rp];
    S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return ctxHas&&inspHas&&modHas&&relinkOk&&unplugOk}),'點擊已接線埠位可直接「改接到其他設備（保留線號）」或「取消連線」');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),z0=ui.zoom;setZoom(1);ui.sel=null;ui.detail=null;renderAll();
    const wClosed=parseFloat($('sizer').style.width);
    const rightMost=[...document.querySelectorAll('#devs .dev')].sort((a,b)=>(b.offsetLeft+b.offsetWidth)-(a.offsetLeft+a.offsetWidth))[0];
    const id=rightMost.dataset.dev;
    /* 先滾到最右側，點最右邊設備 → #sizer 應加上右側面板緩衝寬度，讓最右設備可以完全滑到 #insp 左側不被擋 */
    stage.scrollLeft=stage.scrollWidth;
    ui.sel={dev:id};ui.detail=id;renderAll();
    const wOpen=parseFloat($('sizer').style.width);
    stage.scrollLeft=stage.scrollWidth;
    const dr=document.querySelector(`#devs .dev[data-dev="${id}"]`).getBoundingClientRect();
    const ir=$('insp').getBoundingClientRect();
    const cleared=wOpen>wClosed+300&&dr.right<=ir.left;
    ui.sel=null;ui.detail=null;renderAll();
    const shrunkBack=Math.abs(parseFloat($('sizer').style.width)-wClosed)<10;
    S=JSON.parse(keep);I=idx();ui.zoom=z0;renderAll();return cleared&&shrunkBack}),'點選靠右設備展開屬性面板時自動補上右側捲動緩衝並可完全露在面板左側，關閉後恢復緊湊');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    const u=addDev('end',{name:'3514',kind:'PC 桌機',x:520,y:200});u.unzOut=true;
    const otherOut=addDev('end',{name:'KeepOut',kind:'PC 桌機',x:720,y:200});otherOut.unzOut=true;
    normalize(S);I=idx();renderAll();
    const el=document.querySelector(`#devs .dev[data-dev="${u.id}"]`);
    const r=el.getBoundingClientRect();
    openDevMenu({clientX:r.left+10,clientY:r.top+10,target:el},u);
    const btn=$('devmenu').querySelector('[data-dm="tounz"]');
    const hasBtn=!!btn&&btn.textContent.includes('放入未配對框');
    if(btn)btn.click();
    const inBox=!!u.unz&&!!$('unzBox')&&!otherOut.unz;
    openDevMenu({clientX:r.left+10,clientY:r.top+10,target:el},u);
    const outBtn=$('devmenu').querySelector('[data-dm="outunz"]');
    const hasOut=!!outBtn;
    if(outBtn)outBtn.click();
    const outOk=!u.unz&&!!u.unzOut;
    S=JSON.parse(keep);I=idx();renderAll();return hasBtn&&inBox&&hasOut&&outOk}),'設備右鍵選單「放入未配對框」與「移出未配對框」（不動到其他框外設備）');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    if(!S.plans.length)S.plans=[{id:'pl_j',name:'1F',w:1200,h:800,shapes:[]}];
    const sw=addDev('sw',{name:'GS1900',x:120,y:120});
    /* 情境 1：C42（預設 2 孔）第 1 孔已有未接線 PJ33，再接上已連交換器（S-044）的 PJ33 → 取代第 1 孔、保留 C42 並把拓樸 S-044 改為 C42（不佔第 2 孔） */
    const s1=addDev('seat',{name:'C42',x:0,y:0});s1.plan={id:curPlan().id,x:200,y:200};
    const oldPc=addDev('end',{name:'PJ33',kind:'PC 桌機',x:300,y:200});
    const realPc=addDev('end',{name:'PJ33',kind:'PC 桌機',ip:'192.168.3.35',x:420,y:200});
    normalize(S);I=idx();
    seatJacks(s1)[0].wire='C42';seatJacks(s1)[0].dev=oldPc.id;
    const c1={id:uid('c'),a:sw.ports[0].id,b:realPc.ports[0].id,label:'S-044',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]};
    S.cables.push(c1);I=idx();
    planSeatLink(s1,realPc);I=idx();
    const r1=jackResolve(s1,seatJacks(s1)[0]);
    const r1b=jackResolve(s1,seatJacks(s1)[1]);
    const case1Ok=seatJacks(s1)[0].wire==='C42'&&c1.label==='C42'&&r1.dev===realPc&&r1.up&&r1.up.d===sw&&!r1b.dev&&!r1b.label;
    /* 情境 2：已有空孔 C16 與未命名第 2 孔接 PJ50（無線號），把第 2 孔改成 C16 → 同步拓樸線號不斷線且自動合併重複空孔 */
    const s2=addDev('seat',{name:'PJ50',x:0,y:0});s2.plan={id:curPlan().id,x:400,y:200};
    const pc2=addDev('end',{name:'PJ50',kind:'PC 桌機',ip:'192.168.3.170',x:520,y:200});
    normalize(S);I=idx();
    const c2={id:uid('c'),a:sw.ports[1].id,b:pc2.ports[0].id,label:'',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]};
    S.cables.push(c2);I=idx();
    const j2=seatJacks(s2);j2[0].wire='C16';j2[1].dev=pc2.id;
    seatJackSetWire(j2[1].id,'C16');I=idx();
    const r2=jackResolve(s2,seatJacks(s2)[0]);
    const case2Ok=seatJacks(s2).length===1&&seatJacks(s2)[0].wire==='C16'&&c2.label==='C16'&&r2.dev===pc2&&r2.up&&r2.up.d===sw;
    /* 情境 3：多出來的空白未命名孔可顯示「刪除孔」並直接刪除 */
    s2.ports.push(...pairPorts(s2.ports.filter(p=>p.side===0).length));normalize(S);I=idx();
    ui.sel={dev:s2.id};ui.detail=s2.id;setView('plan');renderAll();
    const extraJack=seatJacks(s2)[1];
    const delBtn=document.querySelector(`[data-pjoff="${extraJack.id}"]`);
    const hasDelBtn=!!delBtn&&delBtn.textContent.includes('刪除孔');
    if(delBtn)delBtn.click();I=idx();
    const deletedOk=seatJacks(s2).length===1;
    S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;setView('map');renderAll();
    return case1Ok&&case2Ok&&hasDelBtn&&deletedOk}),'座位線號與拓樸自動線號同步（保留牆上線號、同名未接線取代、改線號不斷線與刪除多餘未命名孔）');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),lb0=prefs.layers.label,bd0=prefs.bundle;
    const sw1=addDev('sw',{name:'SW-A',x:120,y:120});
    const sw2=addDev('sw',{name:'SW-B',x:480,y:120});
    normalize(S);I=idx();
    const c1={id:uid('c'),a:sw1.ports[0].id,b:sw2.ports[0].id,label:'',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]};
    S.cables.push(c1);I=idx();prefs.layers.label=0;prefs.ctxOn=true;
    /* 1. 點線後在 #ctx 輸入線號（不按 Enter）直接點空白處，線號須完整保留且自訂主幹線號可見 */
    ui.sel={cable:c1.id};ui.detail=null;renderAll();
    const ci=$('ctx').querySelector('[data-cxc="label"]');
    const hasPh=!!ci&&!!ci.placeholder;
    ci.value='TRUNK-01';ci.dispatchEvent(new Event('input',{bubbles:true}));
    ui.sel=null;renderAll();
    const kept1=c1.label==='TRUNK-01';
    const visLbl=[...document.querySelectorAll('#deco .lbl text')].some(t=>t.textContent.includes('TRUNK-01'));
    /* 2. 點已接線的交換器埠，#ctx 與右側埠位詳情皆可直接改線號 */
    ui.sel={port:sw1.ports[0].id};ui.detail=sw1.ports[0].id;renderAll();
    const pi=$('ctx').querySelector('[data-cxp="clabel"]');
    const inspPw=document.querySelector(`#insp [data-pwj="${sw1.ports[0].id}"]`);
    const portEditHas=!!pi&&!!inspPw;
    if(pi){pi.value='TRUNK-02';pi.dispatchEvent(new Event('input',{bubbles:true}))}
    const kept2=c1.label==='TRUNK-02';
    /* 3. 兩台交換器多條平行線收成粗線時，openBundle 列表可直接修改線號 */
    const c2={id:uid('c'),a:sw1.ports[1].id,b:sw2.ports[1].id,label:'',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]};
    S.cables.push(c2);prefs.bundle=true;I=idx();ui.sel=null;ui.detail=null;renderAll();
    openBundle(bundleKey(c1));
    const bi=document.querySelector(`#mod [data-blab="${c2.id}"]`);
    if(bi){bi.value='TRUNK-03';bi.dispatchEvent(new Event('input',{bubbles:true}))}
    closeModal();
    const kept3=c2.label==='TRUNK-03';
    prefs.layers.label=lb0;prefs.bundle=bd0;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return hasPh&&kept1&&visLbl&&portEditHas&&kept2&&kept3}),'拓樸交換器間線路可從浮動屬性列、已接線埠位與平行線視窗直接新增／修改線號並保留顯示');
  const layoutCheck=await p.evaluate(()=>{const keep=JSON.stringify(S),ua0=prefs.unzAuto;prefs.unzAuto=true;
    // 使用獨立樓層，避免沿用其他測試留下的座位而觸發鄰近配對。
    const previous=ui.planId,pl={id:uid('pl'),name:'匯入測試',w:1600,h:1000,shapes:[]};
    S.plans.push(pl);ui.planId=pl.id;
    const tokOk=planFixTok('-1')==='1'&&!planLooksLikePcName('-1')&&!planLooksLikePcName('01')&&!planLooksLikePcName('3514')&&planLooksLikePcName('PJ20')&&planLooksLikePcName('PC-01');
    /* 平面圖匯入含 01、02 與真實主機名 PJ99：不該幫 01/02 建空殼 PC，且新未配對設備自動收進未配對框 */
    const beforeEnds=S.devices.filter(d=>d.type==='end').length;
    const layout={W:1000,H:800,walls:[],boxes:[{x:100,y:100,w:80,h:60,tokens:['01']},{x:220,y:100,w:80,h:60,tokens:['C91','PJ99']}]};
    const options={walls:false,parts:false,matched:true,mkNew:true,users:false,keep:true};
    planLayoutApply(pl,layout,options);
    const pj99=S.devices.find(d=>d.type==='end'&&d.name==='PJ99');
    const noJunkPc=!S.devices.some(d=>d.type==='end'&&d.name==='01')&&S.devices.filter(d=>d.type==='end').length===beforeEnds+1&&!!pj99&&!!pj99.unz;
    // 同一位置再次辨識到不同文字時，保留原座位和電腦。
    const placed=()=>JSON.stringify(S.devices.map(d=>[d.id,d.plan]));
    const original=placed();
    const repeat={...layout,boxes:[{...layout.boxes[1],tokens:['PJ9999']}]};
    const near=planNear(pl,repeat,repeat.boxes[0]);
    planLayoutApply(pl,repeat,options);
    const reused=!!near&&planInfo(near).pcs.includes(pj99)&&placed()===original;
    /* 模擬既有遺留的 -1、01、01、02 空殼電腦：#unzChip/#unzBox 顯示「清理空殼」，openDupClean 不把 01 與 01 互併且預設全勾一鍵刪除 */
    setView('map');
    const j1=addDev('end',{name:'-1',kind:'PC 桌機',x:80,y:500});j1.fromPlan=true;
    const j2=addDev('end',{name:'01',kind:'PC 桌機',x:260,y:500});j2.fromPlan=true;
    const j3=addDev('end',{name:'01',kind:'PC 桌機',x:440,y:500});j3.fromPlan=true;
    const j4=addDev('end',{name:'02',kind:'PC 桌機',x:620,y:500});j4.fromPlan=true;
    normalize(S);I=idx();renderAll();
    const hasCleanBtn=!!document.querySelector('[data-unz="clean"]');
    openDupClean();
    const checkedIds=new Set([...document.querySelectorAll('#mod [data-dc="d"]:checked')].map(x=>x.value));
    const preCheckedAll=[j1,j2,j3,j4].every(x=>checkedIds.has(x.id));
    $('dcGo').click();
    const cleanedAll=[j1,j2,j3,j4].every(x=>!S.devices.some(d=>d.id===x.id));
    /* 合併掃描後 placeIfNeeded 自動將新未配對設備收進未配對框 */
    const sc1=addDev('end',{name:'business22',ip:'192.168.3.183',x:800,y:500});
    normalize(S);I=idx();
    sessionStorage.setItem('rtRelayout',JSON.stringify({how:'merge',had:true}));
    placeIfNeeded();
    const mergeGathered=!!sc1.unz;
    prefs.unzAuto=ua0;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;setView('map');renderAll();
    ui.planId=previous;
    return {tokOk,noJunkPc,reused,hasCleanBtn,preCheckedAll,cleanedAll,mergeGathered}
  });
  ok(layoutCheck.tokOk&&layoutCheck.noJunkPc,'平面圖辨識不誤建純數字空殼電腦，匯入的新設備進入未配對框');
  ok(layoutCheck.hasCleanBtn&&layoutCheck.preCheckedAll&&layoutCheck.cleanedAll,'未配對框列出空殼電腦，預設勾選並一鍵清理');
  ok(layoutCheck.mergeGathered,'合併後自動收進未配對框');
  ok(layoutCheck.reused,'相同位置重複匯入時保留既有座位與設備');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),ua0=prefs.unzAuto;prefs.unzAuto=true;
    /* 1. 已有 1 台在未配對框內，再框選 14 台散布在遠處的設備批量「放入未配對框」→ 15 台全部成功收進且互不重疊 */
    const u0=addDev('end',{name:'U-INIT',ip:'192.168.9.1',x:120,y:620});
    normalize(S);I=idx();putIntoUnz([u0.id]);
    const far=[];
    for(let i=0;i<14;i++){const d=addDev('end',{name:'FAR-PC-'+String(i+1).padStart(2,'0'),ip:'192.168.9.'+(i+10),x:900+(i%5)*220,y:120+Math.floor(i/5)*180});d.unzOut=true;far.push(d)}
    normalize(S);I=idx();
    putIntoUnz(far.map(d=>d.id));
    const all15=[u0,...far];
    const allIn=all15.every(d=>d.unz&&!d.unzOut);
    const noOverlap=list=>{for(let i=0;i<list.length;i++)for(let j=i+1;j<list.length;j++){const a=list[i],b=list[j],sa=devVisSize(a),sb=devVisSize(b);if(a.x<b.x+sb.w-2&&a.x+sa.w>b.x+2&&a.y<b.y+sb.h-2&&a.y+sa.h>b.y+2)return false}return true};
    const packClean=noOverlap(all15);
    /* 2. 在未配對框內全選按「整理排列」→ 不被 drawUnz 反蓋、全部留在框內且互不重疊 */
    ui.grp=new Set(all15.map(d=>d.id));ui.grpRoot=null;grpTidy();
    const tidyInUnzOk=all15.every(d=>d.unz)&&noOverlap(all15);
    /* 3. 即使圖上有隱藏平面圖座位放在 y=5000，重整／再集中時未配對框維持在原位不彈飛，且 putIntoUnz 不會強制跳轉視角 */
    const hidSeat=addDev('seat',{name:'座位 H99',x:60,y:5200});
    normalize(S);I=idx();
    const bxBefore=Math.min(...all15.map(d=>d.x)),byBefore=Math.min(...all15.map(d=>d.y));
    ui.unzSig=null;gatherUnpaired(true);
    const stayInPlace=Math.abs(Math.min(...all15.map(d=>d.x))-bxBefore)<=10&&Math.abs(Math.min(...all15.map(d=>d.y))-byBefore)<=10;
    const extra=addDev('end',{name:'EXTRA-PC',ip:'192.168.9.99',x:260,y:120});extra.unzOut=true;
    normalize(S);I=idx();renderAll();
    const sl0=stage.scrollLeft,st0=stage.scrollTop;
    putIntoUnz([extra.id]);
    const noJump=Math.abs(stage.scrollLeft-sl0)<40&&Math.abs(stage.scrollTop-st0)<40&&!!extra.unz;
    prefs.unzAuto=ua0;S=JSON.parse(keep);I=idx();ui.grp.clear();ui.sel=null;ui.detail=null;renderAll();
    return allIn&&packClean&&tidyInUnzOk&&stayInPlace&&noJump}),'未配對框可不限距離一次收入大量設備、重整／再集中固定原地不因隱藏座位彈飛，且放入未配對框視角不跳動');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),sg0=prefs.swGroup,lod0=prefs.lod,z0=ui.zoom;
    /* 1. 交換器分組虛線框預設顯示，並可切換隱藏 */
    prefs.swGroup='show';renderAll();
    const swBoxes=document.querySelectorAll('#swgrp .swgrp').length;
    prefs.swGroup='hide';renderAll();
    const swHidden=document.querySelectorAll('#swgrp .swgrp').length===0;
    prefs.swGroup='show';renderAll();
    /* 2. 即使頁面上 >= 90 台設備且縮放到 0.4（50% 以下），預設不隱藏任何設備 */
    delete prefs.lod;
    const sw=S.devices.find(d=>d.type==='sw');
    for(let i=0;i<85;i++)addDev('end',{name:'PC-LOD-'+i,kind:'其他',x:100+(i%10)*180,y:600+Math.floor(i/10)*140});
    normalize(S);I=idx();setZoom(0.4);renderAll();
    const noLodHide=!lodOn()&&!ui.lod&&document.querySelectorAll('#devs .lodchip').length===0;
    /* 3. 自動辨識設備種類（inferEndKind + openKindDetect） */
    const d1=addDev('end',{name:'BUSINESS3',kind:'其他',ip:'192.168.3.131',x:100,y:200});
    const d2=addDev('end',{name:'andylin',kind:'其他',ip:'192.168.3.144',x:260,y:200});
    const d3=addDev('end',{name:'HP-A1B2C3',kind:'其他',ip:'192.168.3.200',x:420,y:200});
    const d4=addDev('end',{name:'LAPTOP-XYZ',kind:'其他',ip:'192.168.3.175',x:580,y:200});
    const d5=addDev('end',{name:'SRV-DC01',kind:'其他',ip:'192.168.3.10',x:740,y:200});
    const swp=sw&&sw.ports.find(p=>!I.cab[p.id]);
    if(swp&&d2.ports[0])S.cables.push({id:uid('c'),a:swp.id,b:d2.ports[0].id,label:'C30',color:'#22c55e',type:'Cat6',wps:[]});
    normalize(S);I=idx();
    const kOk=inferEndKind(d1).kind==='PC 桌機'&&inferEndKind(d2).kind==='PC 桌機'&&inferEndKind(d3).kind==='印表機'&&inferEndKind(d4).kind==='筆電'&&inferEndKind(d5).kind==='伺服器';
    openKindDetect([d1.id,d2.id,d3.id,d4.id,d5.id]);
    const applyBtn=$('kdApply');if(applyBtn)applyBtn.click();
    const modalOk=d1.kind==='PC 桌機'&&d2.kind==='PC 桌機'&&d3.kind==='印表機'&&d4.kind==='筆電'&&d5.kind==='伺服器';
    prefs.swGroup=sg0;if(lod0===undefined)delete prefs.lod;else prefs.lod=lod0;
    S=JSON.parse(keep);I=idx();setZoom(z0||1);renderAll();
    return swBoxes>0&&swHidden&&noLodHide&&kOk&&modalOk}),'交換器分組虛線框可顯示與切換、縮放 50% 以下預設不隱藏設備，且終端設備種類自動辨識與批次套用正確');
  ok(await p.evaluate(()=>{const pos0=prefs.ctxPos,c=S.cables[0],hd=document.querySelector('header.top').getBoundingClientRect();
    ui.sel={cable:c.id};prefs.ctxOn=true;prefs.ctxPos={x:300,y:4};renderAll();
    const rPin=$('ctx').getBoundingClientRect();
    const pinOk=!$('ctx').hidden&&rPin.top>=hd.bottom-1;
    prefs.ctxPos=null;renderAll();
    const sr=stage.getBoundingClientRect();
    positionCtx(toCanvas({clientX:sr.left+400,clientY:sr.top+10}));
    const rTop=$('ctx').getBoundingClientRect();
    const topOk=rTop.top>=hd.bottom-1;
    prefs.ctxPos=pos0;ui.sel=null;renderAll();
    return pinOk&&topOk}),'線路／埠位浮動屬性框固定或跟隨上方錨點時皆保留頂部安全邊界不卡進頂部列');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    /* 1. 左側面板有 Hub，且配線架可轉換成 Hub 並保留接線與清理前後配對埠 */
    const hasHubPal=!!document.querySelector('#types [data-type="hub"]');
    const sw=S.devices.find(d=>d.type==='sw');
    const pp=addDev('patch',{name:'測試hub',x:120,y:120});
    const swp=sw&&sw.ports.find(p=>!I.cab[p.id]);
    const pp0=pp.ports.find(p=>p.side===0);
    if(swp&&pp0)S.cables.push({id:uid('c'),a:swp.id,b:pp0.id,label:'H-1',color:'#22c55e',type:'Cat6',wps:[]});
    normalize(S);I=idx();ui.sel={dev:pp.id};ui.detail=pp.id;renderAll();
    const hasChType=!!$('chType');
    changeDevType(pp,'hub');
    const convOk=pp.type==='hub'&&pp.ports.length===5&&pp.ports.every(p=>p.side===undefined&&p.pair===undefined)&&S.cables.some(c=>c.label==='H-1'&&pp.ports.some(p=>p.id===c.a||p.id===c.b));
    /* 2. 主圖紅字異常徽章可點擊並彈出沒有回應的設備清單 */
    const d0=S.devices.find(d=>d.type==='end'&&!quietDown(d));
    const prevLive=ui.live;
    ui.live=Object.assign({demoOnly:true,devices:{},ports:{},ping:{}},ui.live||{});
    ui.live.devices=Object.assign({},ui.live.devices,{[d0.id]:{up:false,err:'測試無回應'}});
    d0.demo=true;renderPages();
    const badEl=document.querySelector('#pagebar [data-pgbad]');
    let badModalOk=false;
    if(badEl){badEl.click();badModalOk=!!document.querySelector('#mod [data-pdd="'+d0.id+'"]');closeModal()}
    ui.live=prevLive;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return hasHubPal&&hasChType&&convOk&&badModalOk}),'左側設備列含 Hub、配線架可直接轉為 Hub 並保留接線，且分頁列紅字異常徽章可點擊檢視');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    /* 1. 16 埠 Hub 預設單排一字排開，且可切換雙排／單排 */
    const hb=addDev('hub',{name:'單排HUB',n:16,sfp:0,x:120,y:120});hb.view='ports';
    normalize(S);I=idx();renderAll();
    const hbEl=document.querySelector(`#devs .dev[data-dev="${hb.id}"] .ports`);
    const singleDef=!!hbEl&&!hbEl.classList.contains('two');
    hb.pord='odd-top';renderAll();
    const twoOk=document.querySelector(`#devs .dev[data-dev="${hb.id}"] .ports`).classList.contains('two');
    hb.pord='single';renderAll();
    const backSingle=!document.querySelector(`#devs .dev[data-dev="${hb.id}"] .ports`).classList.contains('two');
    /* 2. 伺服器 5 埠可直接在設備屬性點「套用 NIC＋iLO」與「編輯埠名稱」，且畫布保留 NIC1／iLO */
    const srv=addDev('end',{name:'DL380p',kind:'伺服器',n:5,x:400,y:120});srv.view='ports';
    normalize(S);I=idx();ui.sel={dev:srv.id};ui.detail=srv.id;ui.portRen=null;renderAll();
    document.querySelector('#insp [data-ia="srvports"]').click();
    const srvLabsOk=srv.ports.map(p=>p.label).join(',')==='NIC1,NIC2,NIC3,NIC4,iLO'&&plabel('NIC1')==='NIC1'&&plabel('iLO')==='iLO';
    document.querySelector('#insp [data-ia="portren"]').click();
    const inp0=document.querySelector('#insp [data-pren]');
    let renOk=false;
    if(inp0){inp0.value='MGMT';inp0.dispatchEvent(new Event('input',{bubbles:true}));renOk=srv.ports[0].label==='MGMT'}
    ui.portRen=null;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return singleDef&&twoOk&&backSingle&&srvLabsOk&&renOk}),'Hub 預設單排且可切換單／雙排，伺服器網路埠可直接原地改名與一鍵套用 NIC＋iLO');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),prevLive=ui.live;
    const sw=addDev('sw',{name:'Edgecore ECS4150',ip:'192.168.2.10',n:24,sfp:4,x:240,y:240});
    sw.demo=true;normalize(S);I=idx();
    ui.live=Object.assign({demoOnly:true,devices:{},ports:{},ping:{}},ui.live||{});
    ui.live.devices=Object.assign({},ui.live.devices,{[sw.id]:{up:false,err:'沒有回應'}});
    ui.live.ping=Object.assign({},ui.live.ping,{[sw.id]:{st:'up',rtt:2}});
    ui.sel={dev:sw.id};ui.detail=sw.id;renderAll();
    const inspTxt=$('insp').textContent||'';
    const inspOk=inspTxt.includes('SNMP 無回應（Ping 正常')&&!!document.querySelector('#insp [data-ia="nosnmp"]');
    const badEl=document.querySelector('#pagebar [data-pgbad]');
    let modOk=false,clearOk=false,reOnOk=false;
    if(badEl){
      badEl.click();
      const modTxt=$('mod').textContent||'';
      const nsBtn=document.querySelector('#mod [data-pdact="nosnmp"]');
      modOk=modTxt.includes('SNMP 無回應（但 Ping 正常')&&!!nsBtn;
      if(nsBtn){
        nsBtn.click();
        clearOk=sw.monitor===false&&!document.querySelector('#pagebar [data-pgbad]')&&devState(sw)==='ok'&&!!document.querySelector('#insp [data-ia="onsnmp"]');
      }
      closeModal();
      const onBtn=document.querySelector('#insp [data-ia="onsnmp"]');
      if(onBtn){onBtn.click();reOnOk=sw.monitor===undefined&&!!document.querySelector('#pagebar [data-pgbad]')}
    }
    ui.live=prevLive;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return inspOk&&modOk&&clearOk&&reOnOk}),'Ping 正常但 SNMP 無回應時清楚區分原因，並可一鍵「只留 Ping（停用 SNMP）」立即消除紅字與重新啟用');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    /* 1. 製造遠處離群設備、L 形遠處未配對框與跑偏的走線錨點，測一鍵收緊留白 */
    const dFar=addDev('end',{name:'遠處PC',x:4600,y:2900});dFar.unzOut=true;
    const u1=addDev('end',{name:'未配對A',x:3600,y:1900});u1.unz=true;
    const u2=addDev('end',{name:'未配對B',x:3850,y:1900});u2.unz=true;
    const c0=S.cables[0];if(c0)c0.wps=[{x:5800,y:4200}];
    normalize(S);I=idx();renderCanvas();
    const b0=canvasBounds();const w0=b0.r-b0.l,h0=b0.b-b0.t;
    const unzDx0=u2.x-u1.x,unzDy0=u2.y-u1.y;
    const sw=S.devices.find(d=>d.type==='sw'),fw=S.devices.find(d=>d.type==='fw');
    const relBefore=sw&&fw?Math.sign(sw.x-fw.x):0;
    $('zCompact').click();
    const b1=canvasBounds();const w1=b1.r-b1.l,h1=b1.b-b1.t;
    const relAfter=sw&&fw?Math.sign(sw.x-fw.x):0;
    const shrunk=w1<w0*0.6&&h1<h0*0.7;
    const wpCleaned=!c0||!(c0.wps&&c0.wps.length);
    const unzIntact=Math.abs((u2.x-u1.x)-unzDx0)<15&&Math.abs((u2.y-u1.y)-unzDy0)<15;
    const relOk=relBefore===relAfter;
    S=JSON.parse(keep);I=idx();renderAll();
    return shrunk&&wpCleaned&&unzIntact&&relOk}),'一鍵「收緊留白」壓縮過大空隙、拉回遠處離群設備與未配對框並清除跑偏走線錨點，同時保留原相對順序');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),ua0=prefs.unzAuto;prefs.unzAuto=true;
    /* 1. 調整某台設備埠數（setCounts）絕不推動畫布上其他已整理好的設備 */
    const sw1=addDev('sw',{name:'ST-SW1',n:8,x:160,y:160}),sw2=addDev('sw',{name:'ST-SW2',n:8,x:420,y:160});
    const pcKeep=addDev('end',{name:'ST-KEEP',kind:'PC 桌機',x:700,y:210});
    S.cables.push({id:uid('c'),a:sw2.ports[0].id,b:pcKeep.ports[0].id,label:'ST-1',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]});
    normalize(S);I=idx();renderAll();
    const p2Before={x:sw2.x,y:sw2.y},pkBefore={x:pcKeep.x,y:pcKeep.y};
    setCounts(sw1,24,4,null,'擴充埠數');
    const setCountsOk=sw2.x===p2Before.x&&sw2.y===p2Before.y&&pcKeep.x===pkBefore.x&&pcKeep.y===pkBefore.y;
    /* 2. 未配對框內排好的設備，處理其他設備（接線／刪除／新增）時絕不被整框重排覆蓋 */
    const uA=addDev('end',{name:'ST-UA',kind:'PC 桌機',x:200,y:760});uA.unz=true;
    const uB=addDev('end',{name:'ST-UB',kind:'PC 桌機',x:520,y:760});uB.unz=true;
    const uC=addDev('end',{name:'ST-UC',kind:'PC 桌機',x:840,y:760});uC.unz=true;
    normalize(S);I=idx();unzRect([uA,uB,uC]);renderAll();
    const ua0Pos={x:uA.x,y:uA.y},ub0Pos={x:uB.x,y:uB.y};
    const unzSaved=!!(projData().unzR&&projData().unzR[curPage()]);
    delDev(uC.id);
    const delLeaveOk=uA.x===ua0Pos.x&&uA.y===ua0Pos.y&&uB.x===ub0Pos.x&&uB.y===ub0Pos.y;
    const uNew=addDev('end',{name:'ST-UNEW',kind:'PC 桌機',x:1200,y:120});
    normalize(S);I=idx();autoGatherUnz();renderAll();
    const addAppendOk=uA.x===ua0Pos.x&&uA.y===ua0Pos.y&&uB.x===ub0Pos.x&&uB.y===ub0Pos.y&&!!uNew.unz;
    /* 3. 刪除上游交換器或拔除配線架上游線時，下游已排好的設備保持原位（標為 unzOut），不被吸進未配對框 */
    const pp=addDev('patch',{name:'ST-PP',n:4,x:900,y:160});
    const pcDown=addDev('end',{name:'ST-DOWN',kind:'PC 桌機',x:920,y:340});
    S.cables.push({id:uid('c'),a:sw2.ports[1].id,b:pp.ports[0].id,label:'ST-2',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]});
    S.cables.push({id:uid('c'),a:pp.ports[1].id,b:pcDown.ports[0].id,label:'ST-3',color:'#2C6FB7',type:'Cat6',len:'',speed:'',dir:'none',wps:[]});
    normalize(S);I=idx();renderAll();
    const downBefore={x:pcDown.x,y:pcDown.y};
    delDev(sw2.id);
    const downKeptOk=pcDown.x===downBefore.x&&pcDown.y===downBefore.y&&!!pcDown.unzOut&&!pcDown.unz;
    /* 4. 緊密／縮小排版重整時 placeIfNeeded 不得觸發全圖 autoLayout 打亂已放好的設備 */
    [sw1,pp,pcKeep,pcDown].forEach(d=>{d.scale=0.6});
    normalize(S);I=idx();renderAll();
    const snapPos=S.devices.map(d=>[d.id,d.x,d.y]);
    const relayoutRan=placeIfNeeded();
    const noNukeOk=!relayoutRan&&snapPos.every(([id,x,y])=>{const d=S.devices.find(k=>k.id===id);return d&&d.x===x&&d.y===y});
    prefs.unzAuto=ua0;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;ui.grp.clear();renderAll();
    return setCountsOk&&unzSaved&&delLeaveOk&&addAppendOk&&downKeptOk&&noNukeOk}),'整理好設備後編輯埠數、增刪其他設備、拔線或重整皆不打亂既有排版');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    const srv=addDev('end',{name:'WEB-IIS-01',kind:'伺服器',ip:'10.99.1.10',rack:'R1',u:12,x:220,y:220});
    const pc2=addDev('end',{name:'APP-02',kind:'PC 桌機',ip:'10.99.1.20',x:480,y:220});
    if(!S.racks.some(r=>r.name==='R1'))S.racks.push({name:'R1',size:42});
    if(!S.plans.length)S.plans=[{id:'pl_adv',name:'1F',w:1200,h:800,shapes:[]}];
    pc2.plan={id:S.plans[0].id,x:240,y:200};
    normalize(S);I=idx();renderAll();
    openAdvisory('__new');
    $('advTitle').value='IIS 修補測試清單';
    $('advText').value='IP,Hostname,Severity,CVE,Note\n10.99.1.10,WEB-IIS-01,Critical,CVE-2026-0001,IIS 10 待更新\n10.99.1.20,APP-02,High,CVE-2026-0001,待確認\n10.99.1.99,UNKNOWN-SRV,Medium,CVE-2026-0002,不在圖上';
    $('advText').oninput();
    const prevOk=$('advPrev').textContent.includes('已對應圖上 2 台')&&$('advPrev').textContent.includes('不在圖上 1 台');
    $('advGo').click();
    const adv=S.advisories&&S.advisories[0];
    const barOk=!!adv&&!$('advBar').hidden&&$('advBar').textContent.includes('IIS 修補測試清單');
    const topoOk=!!document.querySelector(`#devs .dev[data-dev="${srv.id}"].adv-crit`)&&!!document.querySelector(`[data-advbadge="${srv.id}"]`);
    const savedOk=Array.isArray(projData().advisories)&&projData().advisories.length===1;
    setView('rack');
    const rackOk=!!document.querySelector(`#rackView .rdev[data-rdev="${srv.id}"].adv-hit .advpill`);
    ui.planId=S.plans[0].id;setView('plan');
    const planOk=!!document.querySelector(`#planView .plcard[data-pdev="${pc2.id}"].adv-hit .pladv`);
    /* 待複驗時仍須亮顯，通過後才移除徽章 */
    setView('map');ui.sel={dev:srv.id};ui.detail=srv.id;renderAll();
    const stSel=document.querySelector('#insp [data-advst]');
    const inspOk=!!stSel;
    const update=el=>el.dispatchEvent(new Event('change',{bubbles:true}));
    stSel.value='verify';update(stSel);$('secCommit').click();
    const pending=!!document.querySelector(`[data-advbadge="${srv.id}"]`);
    const nextSel=document.querySelector('#insp [data-advst]');
    nextSel.value='done';update(nextSel);$('secActor').value='Test';$('secReason').value='確認通過';$('secCommit').click();
    const patchedOk=pending&&!!adv.items[0].verifiedAt&&!document.querySelector(`#devs .dev[data-dev="${srv.id}"].adv-crit`)&&advCSV(adv).includes('已修補');
    ui.advFocus=null;S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;setView('map');renderAll();
    return prevOk&&barOk&&topoOk&&savedOk&&rackOk&&planOk&&inspOk&&patchedOk}),'弱掃／修補清單匯入對應 IP、同步亮顯拓樸／機櫃／平面圖、屬性卡更新修補進度與匯出 CSV');
  ok(await p.evaluate(()=>{
    const d=S.devices[0],pb=$('pagebar');
    const pr=pb.getBoundingClientRect();
    openDevMenu({clientX:Math.max(100,pr.left+20),clientY:innerHeight-80,target:null},d);
    const m=$('devmenu'),mr=m.getBoundingClientRect(),cs=getComputedStyle(m);
    const topMost=cs.position==='fixed'&&(+cs.zIndex)>=100;
    const inView=mr.top>=4&&mr.bottom<=innerHeight-4&&mr.left>=4&&mr.right<=innerWidth-4;
    const hit=document.elementFromPoint(mr.left+mr.width/2,mr.bottom-14);
    const notCovered=!!(hit&&(hit===m||m.contains(hit)));
    m.hidden=true;
    return topMost&&inView&&notCovered}),'右鍵選單固定位於最上層（不被分頁列／工具列遮住）且在畫面底部時自動往上展開完整顯示');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);
    /* 1. 平面圖座位填入使用人 → 拓樸對應電腦自動顯示 👤 使用人，且可直接搜尋到 */
    const sw=S.devices.find(d=>d.type==='sw')||addDev('sw',{name:'SW-U',n:8,x:100,y:100});
    const pc=addDev('end',{name:'PJ13',kind:'PC 桌機',ip:'192.168.3.58',x:300,y:260});
    const st=addDev('seat',{name:'座位 PJ13',x:500,y:260});st.user='王小明';
    if(!S.plans.length)S.plans=[{id:'pl_u',name:'1F',w:1200,h:800,shapes:[]}];
    st.plan={id:S.plans[0].id,x:200,y:200};
    const fp=sw.ports.find(p=>!I.cab[p.id])||sw.ports[0];
    S.cables.push({id:uid('c'),a:fp.id,b:pc.ports[0].id,label:'C24',color:'#2C6FB7',type:'Cat6',wps:[]});
    const sb=st.ports.find(p=>p.side===1);if(sb)sb.wire='C24';
    normalize(S);I=idx();renderAll();
    const cardTxt=(document.querySelector(`#devs .dev[data-dev="${pc.id}"] .duser`)||{}).textContent||'';
    const fromSeatOk=cardTxt.includes('王小明');
    ui.q='王小明';const m=computeMatches();const searchOk=!!(m&&m.devs.has(pc.id));ui.q='';
    /* 2. 拓樸設備屬性可直接填寫使用人，並覆寫卡片顯示與反向帶入無使用人的座位 */
    ui.sel={dev:pc.id};ui.detail=pc.id;renderInsp();
    const uIn=document.querySelector('#insp [data-f="d.user"]');
    let editOk=false,revPlanOk=false;
    if(uIn){
      uIn.value='林小美';uIn.dispatchEvent(new Event('input',{bubbles:true}));
      renderCanvas();
      editOk=pc.user==='林小美'&&((document.querySelector(`#devs .dev[data-dev="${pc.id}"] .duser`)||{}).textContent||'').includes('林小美');
      st.user='';
      revPlanOk=planCardHTML(st,'').includes('林小美');
    }
    S=JSON.parse(keep);I=idx();ui.sel=null;ui.detail=null;renderAll();
    return fromSeatOk&&searchOk&&editOk&&revPlanOk}),'拓樸自動帶入平面圖座位使用人、支援於拓樸屬性直接編輯與搜尋，並雙向同步回平面圖');
  ok(await p.evaluate(()=>{
    const keep=JSON.stringify(S);
    if(!S.plans||!S.plans.length)S.plans=[{id:'pl_pc',name:'1F',w:1200,h:800,shapes:[]}];
    const pl=S.plans[0];
    const sw=S.devices.find(d=>d.type==='sw')||addDev('sw',{name:'D-LINK02',n:16,x:100,y:100});
    const existPc=addDev('end',{name:'PJ50',kind:'PC 桌機',ip:'192.168.3.50',x:300,y:260});
    const swP1=sw.ports.find(p=>!I.cab[p.id]);
    S.cables.push({id:uid('c'),a:swP1.id,b:existPc.ports[0].id,label:'C16',color:'#2563eb',type:'Cat6',dir:'none',wps:[]});
    const newPc=addDev('end',{name:'PC-171',kind:'PC 桌機',user:'張三',x:500,y:260});
    newPc.plan={id:pl.id,x:420,y:320};
    normalize(S);I=idx();setView('plan');ui.plEdit=true;ui.plSel=newPc.id;ui.sel={dev:newPc.id};ui.detail=newPc.id;renderAll();
    /* 1. 網路埠狀態提供「＋ 連線到交換器／設備…」與「＋ 新增網路埠」 */
    const hasLinkBtn=!!document.querySelector('#insp [data-pllink]');
    const hasAddPortBtn=!!document.querySelector('#insp [data-pladdport]');
    const pCnt0=newPc.ports.length;
    document.querySelector('#insp [data-pladdport]').click();
    const addPortOk=newPc.ports.length===pCnt0+1;
    /* 2. 線號衝突時顯示「改放既有的 PJ50」與「轉成資訊座」並能一鍵轉成資訊座且自動對上 PJ50 */
    const wIn=document.querySelector('#insp [data-pwj]');
    let conflictBtnsOk=false,toSeatOk=false,useExistOk=false,autoPairOk=false;
    if(wIn){
      wIn.value='C16';wIn.dispatchEvent(new Event('input',{bubbles:true}));
      conflictBtnsOk=!!document.querySelector('#insp [data-pjuse]')&&!!document.querySelector('#insp [data-pjseat]');
      /* 先測改放既有 PJ50 */
      const snapBefore=JSON.stringify(S),origX=newPc.plan.x,origY=newPc.plan.y;
      document.querySelector('#insp [data-pjuse]').click();
      useExistOk=!!(existPc.plan&&existPc.plan.x===origX&&existPc.plan.y===origY&&existPc.user==='張三'&&!S.devices.some(x=>x.id===newPc.id));
      /* 還原後測轉成資訊座 */
      S=JSON.parse(snapBefore);I=idx();ui.plSel=newPc.id;ui.sel={dev:newPc.id};ui.detail=newPc.id;renderAll();
      const wIn2=document.querySelector('#insp [data-pwj]');
      wIn2.value='C16';wIn2.dispatchEvent(new Event('input',{bubbles:true}));
      document.querySelector('#insp [data-pjseat]').click();
      const conv=S.devices.find(x=>x.id===newPc.id);
      toSeatOk=!!(conv&&conv.type==='seat'&&planInfo(conv).pcs.some(x=>x.name==='PJ50'));
    }
    /* 3. 非座位電腦輸入交換器預留線號可透過 wireAutoPair 自動接上，且兩台電腦不互接 */
    const sw2=S.devices.find(d=>d.id===sw.id);
    const swFree=sw2.ports.find(p=>!I.cab[p.id]);
    const pcAuto=addDev('end',{name:'PC-172',kind:'PC 桌機',x:560,y:260});
    pcAuto.plan={id:pl.id,x:520,y:320};
    swFree.wire='C88';pcAuto.ports[0].wire='C88';
    const paired=wireAutoPair();I=idx();
    autoPairOk=paired>=1&&!!I.cab[pcAuto.ports[0].id]&&I.cab[pcAuto.ports[0].id].label==='C88';
    S=JSON.parse(keep);I=idx();ui.plEdit=false;ui.sel=null;ui.detail=null;setView('map');renderAll();
    return hasLinkBtn&&hasAddPortBtn&&addPortOk&&conflictBtnsOk&&useExistOk&&toSeatOk&&autoPairOk}),'平面圖電腦可直接連線交換器、新增網路埠、一鍵解決線號衝突（改放既有設備／轉成資訊座），並支援非座位自動線號配對');
  ok(await p.evaluate(()=>{
    const keep=JSON.stringify(S),prevAud=ui.audit,prevLoc=audIgnLocalLoad();
    const k='moved|d_test|p_12';
    ui.audit={findings:[{key:k,kind:'moved',level:'warn',dev:S.devices[0].id,port:'',cable:'',text:'test',status:'open',first:1}],verify:{},last:{ts:1}};
    audIgnMutate(k,true);
    const hiddenBySet=auditOpenFor(()=>true).length===0&&audIgnSet().has(k)&&Array.isArray(S.auditIgnore)&&S.auditIgnore.includes(k)&&projData().auditIgnore.includes(k);
    /* 模擬重開瀏覽器後 S.auditIgnore 尚未由舊版後端帶回，但 localStorage 鏡像仍記得 */
    S.auditIgnore=[];
    const hiddenByLocal=auditOpenFor(()=>true).length===0&&audIgnSet().has(k);
    /* 改回待處理後應立即恢復 */
    audIgnMutate(k,false);
    const reopened=auditOpenFor(()=>true).length===1&&!audIgnSet().has(k);
    audIgnLocalSave(prevLoc);S=JSON.parse(keep);ui.audit=prevAud;I=idx();renderAll();
    return hiddenBySet&&hiddenByLocal&&reopened}),'「圖面不符」已略過項目具備專案檔與本機鏡像持久化，重開瀏覽器不重複出現且可改回待處理');
  ok(await p.evaluate(async()=>{
    const keep=JSON.stringify(S);
    const sw=S.devices.find(d=>d.type==='sw'||d.type==='hub');
    const pc=addDev('end',{name:'LW-TEST-PC',kind:'PC 桌機',ip:'192.168.99.51',user:'測試員',x:600,y:300});
    normalize(S);I=idx();
    openLinkWatch(sw.id);
    const stepDefault=lwState&&lwState.mode==='step'&&lwState.step==='idle'&&!!$('lwSnapBase')&&!!$('lwPort');
    /* 等狀態真的變了再檢查（不要用固定秒數，慢的機器會來不及） */
    const wait=async(f,ms=5000)=>{const t0=performance.now();while(!f()){if(performance.now()-t0>ms)return false;await new Promise(r=>setTimeout(r,25))}return true};
    $('lwSnapBase').click();
    await wait(()=>lwState&&lwState.step==='baseline');
    const baseOk=lwState&&lwState.step==='baseline'&&lwState.baseUp.length>=1&&!!$('lwSnapDrop');
    $('lwSnapDrop').click();
    await wait(()=>lwState&&lwState.step==='detected');
    const dropOk=lwState&&lwState.step==='detected'&&lwState.droppedIds.length===1&&!!$('lwQuickBind')&&!!$('lwSnapVerify');
    $('lwSnapVerify').click();
    await wait(()=>lwState&&lwState.step==='verified');
    const verOk=lwState&&lwState.step==='verified'&&lwState.verifiedIds.length===1;
    const prevBound=lwState.bound.length;
    $('lwQuickBind').click();
    const bindOk=lwState&&lwState.bound.length===prevBound+1&&lwState.justBound.includes('已綁定');
    closeModal();
    S=JSON.parse(keep);I=idx();renderAll();
    return stepDefault&&baseOk&&dropOk&&verOk&&bindOk}),'拔插認線「步驟對孔」流程（拍基準 → 已拔線立即偵測 → 插回複驗 → 綁定並準備下一孔）正常運作');
  ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  console.log('手機');section='手機';
  p=await page(b,{...devices['iPhone 13']});await openDemo(p);
  const tabs=await p.evaluate(()=>{const bs=[...document.querySelectorAll('.views button')].map(e=>e.getBoundingClientRect());return bs.every((r,i)=>i===0||r.left>=bs[i-1].right-1)&&bs.every(r=>r.right<=innerWidth)});ok(tabs,'頁籤不重疊');
  await p.click('#topFold');ok(await until(p,()=>document.querySelector('header.top').classList.contains('folded'),null,'收合工具列',5000).then(()=>true,()=>false),'收合工具列');
  ok(await p.evaluate(()=>{ui.grp=new Set(S.devices.slice(0,3).map(d=>d.id));ui.grpPos=null;ui.grpMin=false;renderAll();
    const pb=$('pagebar').getBoundingClientRect(),gb=$('grpbar').getBoundingClientRect(),hd=document.querySelector('header.top').getBoundingClientRect();
    const noOverlap=pb.top>=hd.bottom-1&&gb.top>=pb.bottom-1&&!!document.querySelector('#grpbar [data-ggrip]')&&getComputedStyle($('dock').querySelector('.dhd')).display!=='none';
    document.querySelector('#grpbar [data-g="min"]').click();
    const minOk=$('grpbar').querySelector('.gbbody').hidden;
    ui.grpPos={x:20,y:240};positionGrpBar();
    const movedOk=Math.abs(parseFloat($('grpbar').style.top)-240)<2;
    ui.grp.clear();ui.grpPos=null;ui.grpMin=false;renderAll();
    return noOverlap&&minOk&&movedOk}),'手機版分頁列與已選批量工具框不重疊、可收合與自由拖曳，且畫布工具列保留拖曳把手');
  ok(await p.evaluate(()=>{const c=S.cables[0];ui.sel={cable:c.id};prefs.ctxOn=true;renderAll();const t=document.querySelector('header.top').getBoundingClientRect().bottom,r=$('ctx').getBoundingClientRect();return !$('ctx').hidden&&r.top>=t-1&&r.height>40}),'屬性列在工具列下方');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S);const prevSwap=prefs.plSwap;prefs.plSwap=false;if(!S.plans.length)S.plans=[{id:'pl_m',name:'1F',w:1200,h:800,shapes:[]}];normalize(S);I=idx();setView('plan');ui.plEdit=true;ui.plSideCol=false;renderPlan();const st1=document.querySelector('#planView .plstage').getBoundingClientRect(),sd1=document.querySelector('#planView .plside').getBoundingClientRect(),sp1=$('plSplit').getBoundingClientRect(),fl1=document.querySelector('#planView .plfloat').getBoundingClientRect();const topOk=st1.top<sd1.top&&sp1.height>=10&&fl1.bottom<=st1.bottom+2&&fl1.top>=st1.top-2;document.querySelector('#planView [data-pl="swap"]').click();const st2=document.querySelector('#planView .plstage').getBoundingClientRect(),sd2=document.querySelector('#planView .plside').getBoundingClientRect();const swapOk=sd2.top<st2.top;document.querySelector('#planView [data-pl="swap"]').click();document.querySelector('#planView [data-pl="sidetog"]').click();const colOk=document.querySelector('#planView .plside').classList.contains('plmcol');ui.plSideCol=false;ui.plEdit=false;prefs.plSwap=prevSwap;savePrefs();S=JSON.parse(keep);I=idx();setView('map');renderAll();return topOk&&swapOk&&colOk}),'手機版平面圖畫布在上、待放清單在下、分割條可調且可對調與收合');
  ok(await p.evaluate(()=>{setIsoMode(true);const top=document.querySelector('.isotop');const ex=$('isoExit').getBoundingClientRect();const hb=$('isoHotbar').getBoundingClientRect();const ok1=top.scrollWidth<=innerWidth+2&&ex.right<=innerWidth+1&&hb.width<=innerWidth&&$('isoInsp').hidden&&$('isoQuest').classList.contains('col')&&!!$('isoQuest').querySelector('.iqhd .iqgrip');const rk=ISO.scene.nodes.find(n=>n.isRackCab)||ISO.scene.nodes[0];ISO.selId=rk.id;ISO.inspCol=false;isoRenderInsp();const ir=$('isoInsp').getBoundingClientRect();const ok2=!$('isoInsp').hidden&&ir.right<=innerWidth+1&&ir.height<=innerHeight*0.6&&!!$('isoInspCol')&&!!$('isoInsp').querySelector('.iihd .iigrip');$('isoInspCol').click();const ok3=$('isoInsp').classList.contains('col')&&$('isoInsp').getBoundingClientRect().height<70;setIsoMode(false);return ok1&&ok2&&ok3}),'手機版 2.5D 預設收合任務、不自動遮擋、卡片可收合與拖曳');
  ok(await p.evaluate(()=>{const keep=prefs.isoFlow;delete prefs.isoFlow;setIsoMode(true);const off=ISO.showFlow===false;ISO.lastAct=0;ISO.lastT=0;const t=performance.now()+5000;isoDrawFrame(t);const a=ISO.lastT;isoDrawFrame(t+100);const idle=ISO.lastT===a;setIsoMode(false);if(keep!==undefined)prefs.isoFlow=keep;return off&&idle}),'手機 2.5D 流量動畫預設關閉，閒置時降低重畫');
  ok(await p.evaluate(()=>{const keep=JSON.stringify(S),th=prefs.plTheme;prefs.plTheme='smart';if(!S.plans.length)S.plans=[{id:'pl_ms',name:'1F',w:1200,h:800,shapes:[]}];normalize(S);I=idx();setView('plan');renderPlan();const bar=document.querySelector('#planView .plcats');const ok1=$('planView').classList.contains('pl-smart')&&!!bar&&bar.getBoundingClientRect().right<=innerWidth+1&&document.documentElement.scrollWidth<=innerWidth+1;ui.plEdit=true;renderPlan();const ok2=!!$('plSplit')&&document.documentElement.scrollWidth<=innerWidth+1;ui.plEdit=false;prefs.plTheme=th;savePrefs();S=JSON.parse(keep);I=idx();setView('map');renderAll();return ok1&&ok2}),'手機暗色智慧平面：分類列可橫向捲動、編輯分割條仍在、無水平溢位');
  ok(await p.evaluate(()=>{
    const vp=document.querySelector('meta[name="viewport"]')?.content||'';
    const lockOk=vp.includes('maximum-scale=1')&&vp.includes('user-scalable=no')&&getComputedStyle(document.querySelector('.stage')).touchAction.includes('pan-x');
    const mr=$('mobReset');const r0=mr&&mr.getBoundingClientRect();
    const visOk=!!(mr&&r0.width>40&&r0.left>=0&&r0.bottom<=innerHeight+1);
    setZoom(1.45);
    const zOk=$('mobResetZ').textContent==='145%'&&mr.classList.contains('zoomed');
    mr.click();
    const resetOk=Math.abs(ui.zoom-(ui.homeZoom||1))<0.02&&!mr.classList.contains('zoomed');
    return lockOk&&visOk&&zOk&&resetOk}),'手機版鎖定上方工具列不隨縮放放大，並提供左下角「恢復視角」按鈕一鍵還原');
  ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  console.log('監控服務');section='監控服務';
  p=await page(b,{viewport:{width:1440,height:900}});
  try{await p.goto(SRV);
    ok(await until(p,()=>typeof SRV!=='undefined'&&!!SRV&&S.devices.length>0,null,'從服務載入圖').then(()=>true,()=>false),'從服務載入圖');
    await p.click('#bHome');
    await p.waitForSelector('#wLocal [data-wl="map"]');
    ok(await p.isVisible('#wLocal .wstat')&&!await p.isVisible('#wDetGo'),'監控服務首頁顯示實際統計');
    await p.click('#wLocal [data-wl="rack"]');
    ok(await p.evaluate(()=>ui.view==='rack'),'服務首頁進入機櫃');
    await p.click('#vMap');
    const r0=await p.evaluate(()=>ui.srvRev);await p.evaluate(()=>{snap();S.devices[0].note='ci-'+Date.now();save()});
    ok(await until(p,r0=>ui.srvRev>r0,r0,'修改存回服務').then(()=>true,()=>false),'修改會存回服務');
    ok(await p.evaluate(async()=>{const j=await api('/api/projects');return Array.isArray(j.list)}),'專案清單 API');
    ok(await p.evaluate(async()=>{const j=await api('/api/cooutage');return Array.isArray(j.groups)}),'同斷同復推斷 API');
    ok(await p.evaluate(()=>{viewOpenNudge();return !document.querySelector('.bkbar')&&SRV.view_open===false}),'全新服務預設要檢視連結，不出現開放提醒');
    await p.evaluate(async()=>{await api('/api/settings',{method:'PUT',body:{view_required:false}});SRV.view_open=true;S.devices.length>=3||S.devices.push(S.devices[0]);viewOpenNudge()});
    ok(await p.isVisible('.bkbar [data-vo="on"]'),'開放給內網任何人看時提醒管理員');
    await p.click('.bkbar [data-vo="on"]');await p.waitForSelector('#okHosts');
    ok(await p.evaluate(async()=>$('viewReq').checked&&!!document.querySelector('#vLinks [data-vcopy*="?t="]')&&(await api('/api/settings')).auth.view_required),'一鍵改成要連結才能看，並顯示檢視連結');
    await p.fill('#okHosts','racktrace.corp.example');await p.click('#setSave');
    ok(await until(p,async()=>(await api('/api/settings')).auth.allowed_hosts.join()==='racktrace.corp.example').then(()=>true,()=>false),'可以設定其他允許的網址名稱');
    await p.evaluate(()=>closeModal());
    await require("./incidents")(p);
    await require("./triage").service(p);
    ok(!p.errs.length,'沒有 JavaScript 錯誤'+(p.errs.length?'：'+p.errs.slice(0,3).join(' | '):''));
  }catch(e){ok(false,'連不到服務：'+e.message)}
  clearTimeout(WATCHDOG);await b.close();console.log(fails?`\n${fails} 項失敗`:'\n全部通過');process.exit(fails?1:0)})().catch(e=>{console.log(`  ✗ 「${section}」中斷：${e.stack}`);process.exit(1)});

const assert=require('node:assert/strict');
const path=require('path');
module.exports=async browser=>{
  const ctx=await browser.newContext({viewport:{width:1363,height:936}});
  const p=await ctx.newPage(),errors=[];
  p.setDefaultTimeout(7000);
  p.on('pageerror',e=>errors.push(e.message));
  p.on('dialog',d=>d.accept(d.type()==='prompt'?'3F 辦公室':undefined));
  const checkCards=async count=>{
    const data=await p.evaluate(()=>{
      const w=$('plWrap').getBoundingClientRect(),cards=[...document.querySelectorAll('#plCv .plcard')];
      const bad=[],seen=[];
      for(const el of cards){
        const b=el.getBoundingClientRect(),name=el.querySelector('.pn').textContent;
        if(!b.width||!b.height||b.left<w.left-1||b.right>w.right+1||b.top<w.top-1||b.bottom>w.bottom+1)bad.push([name,'outside',b.toJSON(),w.toJSON()]);
        if(seen.some(a=>a.right>b.left&&a.left<b.right&&a.bottom>b.top&&a.top<b.bottom))bad.push([name,'overlap']);
        seen.push(b)
      }
      return {bad,n:cards.length}
    });
    assert.deepEqual(data,{bad:[],n:count});
  };
  try{
    await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
    await p.click('[data-tpl="office"]');await p.waitForFunction(()=>S.devices.length>10);
    await p.evaluate(()=>{closeModal();ui.ro=false;demoTick();ui.sel=null;setView('map');fitTo(devBoxR(),1,'instant')});
    for(const [zoom,mode] of [[.55,'overview'],[.60,'compact'],[.75,'compact'],[.90,'normal'],[1,'normal'],[1.2,'normal'],[1.30,'full'],[1.4,'full']]){
      const data=await p.evaluate(z=>{
        setZoom(z);
        const blocks=[...document.querySelectorAll('#devs .plate,#devs .ico,#devs .dlabel,#swgrp .swgl,#pgreg .pgl')]
          .map(el=>[el.className,el.getBoundingClientRect()]).filter(([,b])=>b.width&&b.height);
        const tags=[],bad=[];
        for(const n of document.querySelectorAll('#deco .wire-tag rect')){
          const b=n.getBoundingClientRect(),label=n.parentElement.querySelector('text').textContent;
          for(const [key,a] of blocks)if(a.right>b.left&&a.left<b.right&&a.bottom>b.top&&a.top<b.bottom)bad.push([z,label,key]);
          blocks.push([label,b]);tags.push(label)
        }
        return {mode:$('canvas').dataset.detail,tags,bad}
      },zoom);
      assert.equal(data.mode,mode);
      assert.deepEqual(data.bad,[]);
      if(zoom>=.75)for(const label of ['WAN-01','UP-01','POE-24'])assert.ok(data.tags.some(t=>t.includes(label)),JSON.stringify({zoom,label,data}));
    }
    await p.mouse.move(1,1);
    const fields=await p.evaluate(()=>{
      const d=S.devices.find(x=>x.name==='王小明');
      const old={user:d.user,ip:d.ip},wire=prefs.wireMode,z=ui.zoom;
      d.user='測試人員';d.ip='192.0.2.10';prefs.wireMode='main';
      renderCanvas();setZoom(.56);renderViewPop();
      const visible=()=>{
        const node=document.querySelector('#devs [data-dev="'+d.id+'"]');
        return ['.dlabel>b','.duser','.foot','.ctags .ctag'].map(k=>{
          const el=node.querySelector(k);
          return el&&getComputedStyle(el).visibility==='visible'?el.textContent:''
        })
      };
      const shown=visible();
      $('mapSimplify').click();
      const simple=visible(),saved=JSON.parse(localStorage.getItem(PREFKEY)).mapSimplify;
      $('mapSimplify').click();
      const back=visible();
      const layers=prefs.layers;
      prefs.layers={...layers,user:0,ip:0,loc:0};renderCanvas();
      const hidden=visible();
      prefs.layers=layers;Object.assign(d,old);prefs.wireMode=wire;renderCanvas();setZoom(z);
      return {shown,simple,saved,back,hidden}
    });
    assert.equal(fields.shown[0],'王小明');assert.match(fields.shown[1],/測試人員/);
    assert.match(fields.shown[2],/192[.]0[.]2[.]10/);assert.ok(fields.shown[3]);
    assert.deepEqual(fields.simple,['王小明','','','']);assert.ok(fields.saved);
    assert.deepEqual(fields.back,fields.shown);assert.deepEqual(fields.hidden.slice(1,3),['','']);
    console.log('  ✓ 56% 拓樸設備欄位與終端線號常駐、精簡偏好及圖層開關');
    const match=await p.evaluate(()=>{
      ui.q='p-01';renderCanvas();
      const c=S.cables.find(c=>c.label==='P-01');
      const n=document.querySelector('#deco .wire-tag[data-cable="'+c.id+'"] rect');
      const results=[ui.match.count,ui.match.exact,document.querySelectorAll('.cab.exact-wire').length];
      n?.dispatchEvent(new MouseEvent('click',{bubbles:true}));
      return [...results,ui.sel?.cable===c.id]
    });
    assert.deepEqual(match,[1,true,1,true]);
    const camera=await p.evaluate(()=>{
      ui.q='';ui.sel=null;renderAll();fitTo(devBoxR(),1,'instant');
      const before=ui.zoom,origin=mapCamera(),d=S.devices.find(d=>d.name==='王小明');
      const open=()=>{ui.sel={dev:d.id};ui.detail=d.id;renderAll()};
      const wasFull=mapWasInFrame();open();
      const fits=stageX(devBoxR().r)-stage.scrollLeft<=stage.clientWidth-inspClearance().r+1;
      const adjusted=ui.zoom<=before&&!!ui.drawerCamera;
      ui.sel=null;renderAll();const reset=mapCamera(),restored=Math.abs(ui.zoom-before)<.005&&Math.abs(reset.x-origin.x)<2&&Math.abs(reset.y-origin.y)<2;
      open();stage.scrollLeft-=50;const pan=mapCamera();ui.sel=null;renderAll();
      const preserved=Math.abs(mapCamera().x-pan.x)<2&&ui.zoom===pan.zoom;
      fitTo(devBoxR(),1,'instant');open();setZoom(1.15);ui.sel=null;renderAll();
      const userZoom=ui.zoom;
      setZoom(1.35);open();const local=ui.zoom;ui.sel=null;renderAll();
      return {wasFull,fits,adjusted,restored,preserved,userZoom,local,diagnostic:restored?null:[origin.zoom,reset.zoom,origin.x,reset.x,origin.y,reset.y]}
    });
    assert.deepEqual(camera,{wasFull:true,fits:true,adjusted:true,restored:true,preserved:true,userZoom:1.15,local:1.35,diagnostic:null});
    console.log('  ✓ 拓樸八種倍率標籤避讓、線號點選與搜尋、側欄讓位和還原');
    await p.evaluate(()=>setView('plan'));
    await p.click('[data-pl="new"]');
    await p.click('[data-plty="seat"]');
    await p.click('[data-pl="grid"]');
    await checkCards(3);
    const seats=()=>p.evaluate(()=>S.devices.filter(d=>d.type==='seat').map(d=>d.plan));
    const initial=await seats();
    await p.click('[data-plpane="pending"]');await p.click('[data-plty=""]');
    await p.click('[data-pl="grid"]');
    assert.deepEqual(await seats(),initial);
    await p.click('.plzval');
    await checkCards(6);
    const search=await p.evaluate(()=>{
      const n=[...document.querySelectorAll('#plCv .plcard')].find(e=>e.querySelectorAll('.pjr').length>1);
      const label=JSON.parse(n.dataset.jacks)[0];
      planApplySearch(label.toLowerCase());
      return [n.classList.contains('hit'),$('qn').textContent,document.querySelectorAll('#plCv .plcard.hit').length]
    });
    assert.deepEqual(search,[true,'線號 1 筆',1]);
    await p.evaluate(()=>{undo();undo()});
    assert.equal(await p.locator('#plCv .plcard').count(),0);
    await p.setViewportSize({width:375,height:812});
    await p.click('[data-plpane="pending"]');
    await p.click('[data-plty=""]');
    await p.click('[data-pl="grid"]');
    await checkCards(6);
    await p.click('[data-plpane="pending"]');
    assert.equal(await p.locator('.plside [data-pl="grid"]').count(),0);
    assert.deepEqual(errors,[]);
    console.log('  ✓ 平面圖篩選與分批排列、保留原位、線號、復原及手機對焦')
    await p.click('[data-pl="edit"]');
    await p.click('[data-pl="theme"]');
    const summary=await p.evaluate(()=>{
      const pl=curPlan(),id=pl.id;
      const seat=S.devices.find(d=>d.type==='seat'&&planInfo(d).pcs.length>=2);
      const [one,two]=planInfo(seat).pcs;
      for(const d of S.devices)delete d.plan;
      seat.plan={id,x:510,y:540};
      const ap=addDev('ap',{name:'設備名稱較長的會議室 AP'});
      ap.plan={id,x:575,y:540};
      const sw=addDev('sw',{name:'R-SW',n:8,rack:'R-360',u:2});
      const off=addDev('end',{name:'停用'});off.off=true;off.plan={id,x:580,y:650};
      S.racks.push({name:'R-360',size:12});
      pl.shapes=[{id:'floor',k:'rect',t:'研發部',x:360,y:360,w:740,h:430},
                 {id:'rack360',k:'rack',rack:'R-360',x:820,y:510}];
      ui.live={demoOnly:true,devices:{},ports:{},ping:{}};
      for(const d of [one,two,ap,sw]){d.demo=true;d.ping=true}
      ui.live.ping[one.id]={st:'up'};ui.live.ping[two.id]={st:'down'};
      ui.live.ping[sw.id]={st:'down'};
      I=idx();ui.plZoom=1;ui.plSel=ui.sel=null;renderAll();
      const totals=plMonitor.totals,room=plMonitor.rooms.get('floor');
      const row=seatRows(seat).find(r=>r.dev===two);
      const narrow=!!document.querySelector('#plCv .plcard.pmtiny');
      const original=JSON.stringify(S.devices.map(d=>d.plan));
      const next=()=>document.querySelector('.pmhead [data-pl="offline"]').click();
      next();
      const rack=!!document.querySelector('.rackm.pmcurrent .pmrow')&&$('planView').querySelector('.pmfocus').textContent.includes(sw.name);
      next();
      const detail=document.querySelector('.pmfocus').textContent;
      const linked=!!row.label&&detail.includes(row.label)&&detail.includes(two.name)&&!!row.up&&detail.includes(row.up.d.name)&&detail.includes('埠 '+row.up.p.label);
      const current=monitorTarget()?.dataset.pdev===seat.id;
      ui.live.ping[two.id]={st:'up'};monitorRefresh();
      const recovered=plMonitor.totals.ok===2&&plMonitor.totals.bad===1&&document.querySelector('.pmfocus').textContent.includes('在線');
      document.querySelector('[data-pl="unfocus"]').click();
      planZoomAt(.5);
      const tiny=[...document.querySelectorAll('.plcard:not(.bad)')].every(n=>n.classList.contains('pmtiny'));
      const same=JSON.stringify(S.devices.map(d=>d.plan))===original;
      return {totals,room,narrow,rack,linked,current,recovered,tiny,same}
    });
    const counts={ok:1,bad:2,none:1};
    assert.deepEqual(summary,{totals:counts,room:counts,narrow:true,rack:true,linked:true,current:true,recovered:true,tiny:true,same:true});
    await p.click('[data-pl="screen"]');
    await p.waitForSelector('#planView.pmwide');
    assert.equal(await p.locator('.pltb').isVisible(),false);
    assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth&&$('plWrap').clientHeight>100));
    await p.click('[data-pl="screen"]');
    await p.waitForSelector('#planView:not(.pmwide) .pltb');
    await p.setViewportSize({width:1363,height:936});
    await p.click('[data-pl="theme"]');
    assert.equal(await p.locator('#planView .pmhead').count(),0);
    assert.deepEqual(errors,[]);
    console.log('  ✓ 監控模式逐台計數、機櫃和多孔座位定位、恢復更新、密集標籤、手機滿版與標準模式切換')
    const cards=await p.evaluate(()=>{
      const pl=curPlan(),id=pl.id;
      const seat=S.devices.find(d=>d.type==='seat'&&planInfo(d).pcs.length>=2);
      const [one,two]=planInfo(seat).pcs;
      const ap=S.devices.find(d=>d.type==='ap'&&d.plan);
      for(const d of S.devices)delete d.plan;
      seat.plan={id,x:30,y:30,s:1.6};
      ap.plan={id,x:390,y:30};
      pl.shapes=[{id:'partition',k:'wall',wk:'part',x:431,y:0,x2:431,y2:130}];
      two.user='Demo User';two.ip='192.0.2.8';ui.live.ping[two.id]={st:'down'};
      const snapshot=()=>JSON.stringify([pl.shapes,S.devices.map(d=>d.plan)]);
      const original=snapshot();
      ui.plZoom=1;ui.plSel=ui.sel=ui.detail=null;I=idx();renderAll();$('plWrap').scrollTo(0,0);
      const tile=d=>document.querySelector(`#plCv [data-pdev="${d.id}"]`);
      const mode=k=>document.querySelector(`[data-pl="density"][data-mode="${k}"]`).click();
      const visible=selector=>!!tile(seat).querySelector(selector)?.getClientRects().length;
      mode('compact');
      const compact=tile(seat).dataset.density==='compact'&&visible('.pvdevice')&&!visible('.pvip')&&
        tile(seat).querySelector('.pvdevice').textContent===two.name&&visible('.pvsignal.bad');
      const wall=tile(ap).dataset.density==='code'&&tile(ap).getBoundingClientRect().right<document.querySelector('#plCv .wall').getBoundingClientRect().left+7;
      mode('standard');
      const standard=visible('.pvuser')&&visible('.pvip')&&!visible('.pvpath');
      mode('detail');
      const detail=visible('.pvpath')&&tile(seat).querySelector('.pvip').textContent===two.ip;
      // Test an unselected, healthy card too. The old zoom rules exempted alarms.
      const prior={ip:ap.ip,user:ap.user,x:ap.plan.x};
      ap.user='AP Owner';ap.ip='192.0.2.88';ui.live.ping[ap.id]={st:'up'};
      const shown=(node,selector)=>node.querySelector(selector)?.getBoundingClientRect().height>0;
      const theme=()=>document.querySelector('[data-pl="theme"]').click();
      for(const smart of [false,true]){
        if(plSmart()!==smart)theme();
        for(const k of ['standard','detail']){
          mode(k);
          for(const z of [.25,.44,.5,.56,.74,.75,1,3]){
            planZoomAt(z);
            for(const d of [seat,ap]){
              const n=tile(d);
              if(n.dataset.density!==k||!shown(n,'.pvuser')||!shown(n,'.pvip')||n.classList.contains('pmtiny'))
                throw Error('missing fields '+[smart,k,z,d.id,n.dataset.density]);
              if(d===seat&&shown(n,'.pvpath')!==(k==='detail'))throw Error('upstream visibility');
              if(n.querySelector('.pvface').scrollHeight>n.offsetHeight+1)throw Error('card clipped');
              if(z===.56&&d===ap&&n.querySelector('.pvip').getBoundingClientRect().height<11)
                throw Error('unnecessarily small IP')
            }
          }
          planZoomAt(.56);
          ap.plan.x=seat.plan.x+110;renderPlan();
          if(tile(seat).getBoundingClientRect().right>tile(ap).getBoundingClientRect().left||
             !shown(tile(ap),'.pvip')||!shown(tile(seat),'.pvuser'))throw Error('dense cards');
          ap.plan.x=prior.x;renderPlan()
        }
        if(smart){
          document.querySelector('[data-pl="noip"]').click();
          if(visible('.pvip')||visible('.pvuser')||!visible('.pvpath'))throw Error('privacy setting');
          document.querySelector('[data-pl="noip"]').click();
          if(!visible('.pvip')||!visible('.pvuser'))throw Error('restore fields')
        }
      }
      ap.ip=prior.ip;ap.user=prior.user;delete ui.live.ping[ap.id];theme();
      mode('compact');mode('detail');

      planZoomAt(3);
      const expanded=tile(ap).dataset.density==='detail';
      planZoomAt(1);
      tile(seat).click();
      const pop=$('plPop'),b=pop.getBoundingClientRect(),a=tile(seat).getBoundingClientRect(),w=$('plWrap').getBoundingClientRect();
      const clear=b.left>=a.right||b.right<=a.left||b.bottom<=a.top||b.top>=a.bottom;
      const row=planInfo(seat).rows.find(r=>r.dev===two);
      const summary=[one.name,two.name,two.user,two.ip,row.label,row.up.d.name,row.up.p.label].every(x=>pop.innerText.includes(x));
      const inside=a.left>=w.left&&a.top>=w.top&&b.left>=w.left&&b.right<=w.right+1;
      const same=snapshot()===original;
      pop.querySelector('[data-pl="totopo"]').click();
      return {compact,wall,standard,detail,expanded,clear,summary,inside,same,topology:ui.view==='map'&&ui.sel?.dev===two.id}
    });
    assert.deepEqual(cards,{compact:true,wall:true,standard:true,detail:true,expanded:true,clear:true,summary:true,inside:true,same:true,topology:true});
    assert.deepEqual(errors,[]);
    console.log('  ✓ 三種座位卡、隔板避讓、雙主題八種倍率固定欄位、隱私切換、詳情位置、多孔接線、座標保留與拓樸定位')
    const iso=await p.evaluate(()=>{
      const pl=curPlan(),id=pl.id;
      const seat=S.devices.find(d=>d.type==='seat'&&planInfo(d).pcs.length>=2);
      const [one,two]=planInfo(seat).pcs;
      const rack=S.devices.find(d=>d.name==='R-SW');
      const other=addDev('end',{name:'Other floor'});
      const off=addDev('end',{name:'Disabled'});off.off=true;
      for(const d of S.devices)delete d.plan;
      S.plans.push({id:'outside',name:'2F',shapes:[]},{id:'walls',name:'3F',shapes:[{id:'wall',k:'wall',x:0,y:0,x2:220,y2:0}]});
      seat.ports.push(...pairPorts(seatJacks(seat).length));
      seatJacks(seat).at(-1).wire='VAC-999';
      seat.plan={id,x:350,y:300};off.plan={id,x:50,y:100};other.plan={id:'outside',x:60,y:70};
      pl.shapes=[{id:'rack',k:'rack',rack:rack.rack,x:80,y:100}];
      I=idx();ui.live={demoOnly:true,devices:{},ports:{},ping:{}};
      /* 範例資料每 5 秒會重新產生燈號（demoTick）；固定成這裡設定的狀態，後面的點擊才不會碰巧被蓋掉 */
      const pinned=ui.live;window.__demoLive=demoLive;demoLive=()=>pinned;
      for(const d of [one,two,rack,other,off]){d.demo=true;d.ping=true;ui.live.ping[d.id]={st:d===one?'up':'down'}}
      ui.live.ports[other.ports[0].id]={in:9999,out:99};
      ui.live.ports[rack.ports[0].id]={in:50,out:20};
      const coords=()=>JSON.stringify(S.devices.map(d=>[d.plan,d.iso]));
      const saved=coords();
      ISO.sceneId='plan:'+id;setIsoMode(true);
      const s=ISO.scene,stats=s.stats,n=s.nodeMap.get(seat.id);
      const scoped=stats.total===3&&stats.badN===2&&stats.okN===1&&stats.totalBps===70&&stats.emptyN===1;
      const partial=n.st==='bad'&&!n.empty&&n.hasEmpty&&s.devToNode.get(two.id)===n;
      const press=k=>$('isoPills').querySelector('[data-ip="'+k+'"]').click();
      const seen=new Set();
      for(let j=0;j<2;j++){
        press('bad');
        if($('isoInsp').dataset.dev===ISO.selId&&!$('isoInsp').hidden)seen.add(ISO.selId)
      }
      const cycle=seen.has(two.id)&&seen.has(rack.id);
      press('empty');
      const rows=ISO.selId===seat.id&&$('isoInsp').querySelectorAll('[data-seat-member]').length===2;
      $('isoInsp').querySelector('[data-seat-member="'+two.id+'"]')?.click();
      const member=ISO.selId===two.id&&$('isoInsp').innerText.includes(two.name);
      ui.live.ping[two.id]={st:'up'};isoRefreshLive();
      const recovered=n.st==='ok'&&s.stats.badN===1&&s.offline[0]===rack;
      press('all');
      const change=k=>{$('isoScene').value='plan:'+k;$('isoScene').dispatchEvent(new Event('change'))};
      change('walls');
      const blank=ISO.scene.stats.total===0&&!ISO.scene.nodes.length&&!$('isoMeters').textContent.includes('100%');
      change(id);
      const stable=coords()===saved;
      const ctx=$('isoCanvas').getContext('2d');
      const savedHits=ISO.hits;
      ISO.hits=[];ISO.zoneLabels=[];ISO.labels=[];
      for(let i=0;i<60;i++)ISO.labels.push({x:500+i%6*12,y:310+(i%5)*8,id:'node'+i,text:'Demo '+i,rank:i===59?6:1,bg:'#000',ink:'#fff',border:'#ccc'});
      isoPaintLabels(ctx,920,650);
      const boxes=ISO.labelBoxes;
      const clear=boxes.length>1&&boxes.length<60&&boxes[0].id==='node59'&&boxes.every((a,i)=>boxes.slice(i+1).every(b=>a.r<=b.l||b.r<=a.l||a.b<=b.t||b.b<=a.t));
      ISO.hits=savedHits;
      return {scoped,partial,cycle,rows,member,recovered,blank,stable,clear}
    });
    assert.deepEqual(iso,{scoped:true,partial:true,cycle:true,rows:true,member:true,recovered:true,blank:true,stable:true,clear:true});
    await p.setViewportSize({width:375,height:812});
    await p.click('#isoPills [data-ip="bad"]');
    assert.ok(await p.evaluate(()=>{
      const node=ISO.scene.devToNode.get(ISO.selId),bar=$('isoPills'),r=$('isoInsp').getBoundingClientRect();
      const pt=isoToScreen(node.gx,node.gy,1),stage=$('isoStage').getBoundingClientRect();
      return node.isRackCab&&pt.y+stage.top<r.top&&bar.offsetWidth>0&&bar.scrollWidth<=bar.clientWidth+1&&r.right<=innerWidth+1
    }));
    await p.click('#isoExit');
    await p.evaluate(()=>{if(window.__demoLive){demoLive=window.__demoLive;delete window.__demoLive}});
    assert.deepEqual(errors,[]);
    console.log('  ✓ 2.5D 場景統計、多孔座位、逐台定位、恢復更新、標籤優先順序、手機與空樓層')
    const visuals=await p.evaluate(()=>{
      const original=JSON.stringify(S);
      const devs=Array.from({length:9},(_,i)=>({id:'test'+i,type:'sw',u:i+1,uh:i===8?2:1,ping:false,ports:[]}));
      devs.push({u:0},{u:12,uh:2});
      const cab={id:'rk',kind:'rack_cab',gx:3,gy:3,isRackCab:true,rackObj:{size:12},devs,label:'12U'};
      const {slots,pitch,height}=isoCabinetModel(cab);
      const units=slots.length===9&&slots[0].base<slots[8].base&&Math.abs(slots[8].top-slots[8].base-2*pitch)<1e-6&&
        height<isoCabinetModel({rackObj:{size:42}}).height;
      const g=document.createElement('canvas').getContext('2d');
      ISO.cam={x:140,y:20,z:1};ISO.iconScale=1;ISO.labels=[];
      let hits=true;
      for(let rot=0;rot<4;rot++){
        ISO.hits=[];cab.rackObj.isoRot=rot;
        isoDrawNode(g,cab,0,true,false,false);
        for(const v of [0,height]){
          const pt=isoToScreen(3,3,v);
          hits=hits&&isoHitTest(pt.x,pt.y)===cab.id
        }
      }
      const ap={kind:'ap',gx:4,gy:3,dev:{isoSc:1}};
      const small=isoNodeScale(ap)<isoNodeScale({kind:'desk'});
      ap.dev.isoSc=1.5;
      const scale=small&&Math.abs(isoNodeScale(ap)-1.2)<.001;
      isoDrawNode(g,ap,0,false,false,false);
      const wall={x1:1,y1:4,x2:6,y2:4,glass:true};
      const covers=isoWallCovers(wall,cab)&&!isoWallCovers({...wall,y1:1,y2:1},cab);
      const a={gx:1,gy:3},b={gx:6,gy:3},e={a,b,kind:'wire'},wifi={a,b,kind:'wifi'};
      const scene={nodes:[a,b,cab],walls:[wall],gridW:8,gridH:6,edges:[e,wifi]};
      isoPrepareRoutes(scene);
      const path=e.route;
      const detour=wall.covers&&!wifi.route&&path.length===4&&path[1][1]!==3&&
        path.every(([x,y],i)=>!i||x===path[i-1][0]||y===path[i-1][1]);
      const spread=JSON.stringify(isoRoute(e,scene,scene.tracks))!==JSON.stringify(path);
      isoPrepareRoutes(scene);
      const cached=e.route===path;
      b.gx=7;
      const pts=isoWirePoints(e),end=isoToScreen(7,3,.04);
      isoPrepareRoutes(scene);
      const moved=pts.at(-1).x===end.x&&pts.at(-1).y===end.y&&e.route!==path&&e.route.at(-1)[0]===7;
      return {units,hits,scale,covers,detour,spread,cached,moved,unchanged:JSON.stringify(S)===original}
    });
    assert.deepEqual(visuals,{units:true,hits:true,scale:true,covers:true,detour:true,spread:true,cached:true,moved:true,unchanged:true});
    assert.deepEqual(errors,[]);
    console.log('  ✓ 2.5D 機櫃 U 位、四向點選、比例、牆面遮擋、繞線、分流、快取與拖曳更新')
    await p.setViewportSize({width:1363,height:936});
    const storm=await p.evaluate(()=>{
      S={devices:[],cables:[],racks:[{name:'Rack-A',size:24}],plans:[{id:'office',name:'Office',w:1000,h:800,shapes:[]}]};
      const sw=addDev('sw',{name:'SW-Test',n:8,sfp:0,rack:'Rack-A',u:4,x:40,y:60});
      const b=addDev('sw',{name:'SW-B',n:8,sfp:0,x:570,y:60});
      const c=addDev('hub',{name:'Hub',n:5,x:300,y:460});
      const patch=addDev('patch',{name:'Panel',n:2,x:20,y:340});
      patch.ports=pairPorts(0);
      const seat=addDev('seat',{name:'Seat 18',x:650,y:400});
      seat.ports=pairPorts(0);seat.ports[1].wire='C18';seat.plan={id:'office',x:160,y:220};
      const link=(a,b,label)=>S.cables.push({id:uid('c'),a:a.id,b:b.id,label,type:'Cat6',dir:'none',wps:[]});
      link(sw.ports[0],patch.ports[0],'C18');link(patch.ports[1],sw.ports[1],'C19');
      link(sw.ports[2],b.ports[0],'AB');link(sw.ports[3],b.ports[1],'AB2');
      for(const p of [sw.ports[2],sw.ports[3],b.ports[0],b.ports[1]])p.lag='Po1';
      normalize(S);I=idx();ui.live=null;ui.liveErr=false;ui.sel=null;ui.detail=null;
      const simple=stormLoops(null);
      const self=simple.length===1&&simple[0].self&&simple[0].ids.includes(sw.ports[0].id);
      link(b.ports[2],c.ports[0],'BC');link(c.ports[1],sw.ports[4],'CA');
      I=idx();setView('map');openStorm();
      const multiple=stormLoops(null).length===2&&$('stormResults').innerText.includes('多條路徑');
      const offline=$('stormResults').innerText.includes('網頁版')&&!$('stormResults').innerText.includes('廣播風暴警報');
      const pid=sw.ports[0].id,prior=JSON.stringify(S.cables);
      const j={ts:Date.now()/1000,storm:{enabled:true,threshold:1000},devices:{[sw.id]:{up:true,storm:{changes:3,states:1,fdb:3,measured:1}}},
        ports:{[pid]:{up:true,storm:{pps:36500,risk:'storm',moves:4,peer:sw.ports[1].id,stp:5}},[c.ports[1].id]:{storm:{stp:2}}},ping:{}};
      ui.live=j;stormIndex(j);
      const live=$('stormResults').innerText.includes('廣播風暴警報')&&$('stormResults').innerText.includes('C18')&&
        stormLoops(j).filter(l=>l.stopped).length===1&&stormFlags().ports.has(pid);
      const go=where=>{openStorm();$('stormResults').querySelector('[data-st-go="'+where+'"]').click()};
      go('map');
      const topo=ui.sel.port===pid&&!!document.querySelector('#devs .storm-hit');
      go('rack');
      const rack=ui.view==='rack'&&!!document.querySelector('#rackView .rp.storm-hit');
      go('plan');
      const plan=ui.view==='plan'&&ui.planId==='office'&&ui.plSel===seat.id&&!!document.querySelector('#plCv .plcard.storm-hit');
      go('iso');
      const war=ISO.on&&ISO.selId===sw.id&&$('isoPills').innerText.includes('風暴風險');
      setIsoMode(false);j.ts-=600;stormIndex(j);openStorm();
      const stale=!stormFlags()&&!$('stormResults').innerText.includes('廣播風暴警報');
      return {self,multiple,offline,live,topo,rack,plan,war,stale,unchanged:JSON.stringify(S.cables)===prior}
    });
    assert.deepEqual(storm,{self:true,multiple:true,offline:true,live:true,topo:true,rack:true,plan:true,war:true,stale:true,unchanged:true});
    await p.setViewportSize({width:375,height:812});
    await p.click('#stScan');
    assert.ok(await p.evaluate(()=>$('stMsg').textContent.includes('圖面檢查完成')&&$('stormCenter').getBoundingClientRect().right<=innerWidth+1));
    assert.deepEqual(errors,[]);
    console.log('  ✓ 風暴中心、配線架誤接、多台環路、LAG、STP、告警、四視圖定位、過期資料與手機')
    const local=await p.evaluate(()=>{
      closeModal();
      const saved=ui.live,boot=window.NETMAP_SERVER;
      const id='20261213-0000-1111-2222-123456789abc',ts=Math.floor(Date.now()/1000);
      const l={supported:true,enabled:true,threshold:1000,ts,rows:[{name:'乙太網路 <b>test</b>',pps:3600,risk:'alert',counter:true}],
        detail:{ts,arp:235,repeat:580,ratio:83.5,top:'02:00:00:00:00:55',name:'乙太網路',arpRisk:'alert',repeatRisk:'watch',partial:true},
        config:{enabled:true,nic:id,pps:1000,arp:200,detail:true},choices:[{id,name:'乙太網路'}]};
      const j={pid:'test',ts:0,storm:{enabled:false},localStorm:l,admin:true,devices:{},ports:{},ping:{}};
      window.NETMAP_SERVER={local:true,pid:'test'};
      ui.live=j;ui.liveErr=false;stormIndex(j);openStorm();
      const txt=()=>$('stormResults').innerText;
      const noSnmp=localStormState(j).active&&!stormFlags()&&txt().includes('本機網卡')&&txt().includes('取樣不完整')&&
        txt().includes('83.5%')&&txt().includes('SNMP 風暴監控已關閉')&&!$('stormResults').querySelector('.ls-panel [data-st-go]')&&
        !!$('stormResults').querySelector('article.st-warn [data-st-go]')&&!ui.stormFlags.ports.size;
      ui.live={...saved,pid:'test',ts,localStorm:l};stormIndex(ui.live);
      const dual=localStormState(ui.live).active&&stormFlags().ports.size===1&&
        txt().includes('另有 SNMP 埠位告警')&&!!$('stormResults').querySelector('article.st-danger:not(.ls-panel) [data-st-go]');
      ui.live=j;stormIndex(j);
      const escaped=txt().includes('<b>test</b>')&&!$('stormResults').querySelector('.ls-metric b');
      const settings=$('lsDetail').checked&&!$('lsDetail').disabled&&$('lsNic').value===id&&$('stScan').textContent==='立即檢查';
      $('lsSettings').open=true;
      const mobile=$('stormCenter').scrollWidth<=$('stormCenter').clientWidth+1;
      $('lsNic').value='';$('lsNic').dispatchEvent(new Event('change',{bubbles:true}));
      const guard=$('lsDetail').disabled&&!$('lsDetail').checked;
      l.detail={error:'Npcap 不可用'};stormDraw();
      const fallback=txt().includes('Npcap 不可用')&&txt().includes('超標告警')&&!txt().includes('83.5%');
      l.ts=ts-120;stormDraw();
      const stale=!localStormState(j).active&&txt().includes('樣本逾時')&&!txt().includes('超標告警');
      l.ts=ts;ui.liveErr=true;stormDraw();
      const lost=!localStormState(j).active&&txt().includes('服務中斷');
      ui.liveErr=false;ui.live=saved;j.admin=false;delete l.config;ui.live=j;openStorm();
      const viewer=!$('lsSettings');
      closeModal();ui.live=saved;window.NETMAP_SERVER=boot;stormIndex(saved);
      return {noSnmp,dual,escaped,settings,mobile,guard,fallback,stale,lost,viewer}
    });
    assert.deepEqual(local,{noSnmp:true,dual:true,escaped:true,settings:true,mobile:true,guard:true,fallback:true,stale:true,lost:true,viewer:true});
    assert.deepEqual(errors,[]);
    console.log('  ✓ 本機網卡、停用 SNMP、ARP 與相似表頭、取樣遺失、管理員設定、資料逾時及手機版')
  }finally{await ctx.close()}
};

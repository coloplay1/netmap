// 用實際排障畫面與可重現的範例心跳，檢查排版與點擊目標。
const assert=require('node:assert/strict');
const path=require('path');
module.exports=async browser=>{
  for(const [width,height,scale] of [[1440,900,1],[1152,720,1.25],[960,600,1.5],[375,812,1],[338,740,1]]){
    const context=await browser.newContext({viewport:{width,height},deviceScaleFactor:scale,hasTouch:width<500});
    const p=await context.newPage(),errors=[];
    p.setDefaultTimeout(6000);
    p.on('pageerror',e=>errors.push(e.message));
    p.on('dialog',d=>d.accept());
    try{
      await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
      await p.click('[data-tpl="office"]');
      await p.waitForFunction(()=>S.devices.length>10);
      await p.evaluate(()=>{
        closeModal();
        const d=S.devices.find(x=>x.type==='end'&&x.ports.length),sw=S.devices.find(x=>x.type==='sw');
        Object.assign(d,{name:'LAPTOP-'+('測試-ABCDEF1234567890').repeat(4),kind:'電腦',ip:'192.0.2.165',demo:true,off:false,ping:true,wifi:{ap:sw.id}});
        Object.assign(sw,{demo:true,off:false,ping:true});
        const now=Date.now()/1000;
        demoLive=()=>({devices:{},ports:{},ping:{[d.id]:{st:'down',since:now-7200},[sw.id]:{st:'down',since:now-300}}});
        const rep={scope:'point',devs:[d.id],cables:[],created:new Date().toISOString()};
        S.repairs=[{...rep,id:'r1',status:'work',who:'小林',title:'進行中測試'},{...rep,id:'r2',status:'fixed',fixedAt:rep.created,title:'今日修復測試'}];
        ui.sel=null;ui.ro=false;demoTick();setView('triage')
      });
      const group='.tri-grp:not(.net)', row=group+' .tr-device';
      await p.waitForSelector(row);
      assert.match(await p.innerText(row),/小林/);
      for(const density of ['standard','compact','comfortable']){
        await p.evaluate(v=>{const sel=$('uiDensity');sel.value=v;sel.dispatchEvent(new Event('change'));},density);
        assert.equal(await p.evaluate(()=>JSON.parse(localStorage.getItem(PREFKEY)).density),density);
        const problem=await p.evaluate(()=>{
          const root=$('triageView');
          if(root.scrollWidth>root.clientWidth+1)return '橫向溢出 '+root.scrollWidth+'/'+root.clientWidth;
          const els=[...root.querySelectorAll('.tri-grp button,.tr-metrics button')];
          for(const [i,b] of els.entries()){
            b.scrollIntoView({block:'center',behavior:'instant'});
            const r=b.getBoundingClientRect(),css=getComputedStyle(b);
            if(css.position==='fixed'||css.pointerEvents==='none'||!b.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2)))return '點不到 '+b.outerHTML;
            for(const other of els.slice(i+1)){
              const t=other.getBoundingClientRect();
              if(Math.min(r.right,t.right)>Math.max(r.left,t.left)&&Math.min(r.bottom,t.bottom)>Math.max(r.top,t.top))return '重疊 '+b.innerText+'/'+other.innerText;
            }
          }
          return ''
        });
        assert.equal(problem,'',width+' '+density+' '+problem);
      }
      await p.click(row+' [data-tri="more"]');
      assert.equal(await p.locator('.tr-more [data-tri]').count(),5);
      await p.click('.tr-more [data-close]');
      if(width===1440){
        await p.click('[data-tri="collapse"]');
        assert.equal(await p.locator('.tri-grp[open]').count(),0);
        await p.click('[data-tri="expand"]');
        await p.fill('[data-tr-filter="q"]','192.0.2.165');
        assert.equal(await p.locator('.tr-device').count(),1);
        await p.click('[data-tri="reset"]');
        await p.selectOption('[data-tr-filter="order"]','old');
        assert.match(await p.locator('.tr-device').first().innerText(),/LAPTOP/);
        for(const k of ['checks','trace','repair','today','down']){
          await p.click('.tr-metrics [data-id="'+k+'"]');
          assert.equal(await p.locator('.tri-col').count(),1);
          if(k==='today')assert.equal(await p.locator('.tri-col .tri-item').count(),1);
        }
        await p.click('.tr-metrics [data-id=""]');
        assert.equal(await p.locator('.tri-col').count(),3);
        await p.evaluate(()=>{ui.ro=true;renderTriage()});
        assert.equal(await p.locator('.tri-grp [data-tri="trace"],.tri-grp [data-tri="noping"]').count(),0);
        await p.click(row+' [data-tri="more"]');
        await p.click('.tr-more [data-tri="info"]');
        assert.ok(await p.evaluate(()=>ui.view==='map'&&ui.detail===ui.sel.dev&&$('insp').classList.contains('open')));
      }
      assert.deepEqual(errors,[]);
      console.log('  ✓ 排障中心 '+width+'px × '+scale+' 三種密度、重疊與點擊檢查')
    }finally{await context.close()}
  }
}
// 在服務測試頁的最後模擬沒有新事件的狀態更新與歷史資料，不將測試資料寫回服務。
module.exports.service=async p=>{
  await p.evaluate(async()=>{
    /* 停掉服務輪詢：等進行中的那一輪結束，避免它回來時蓋掉下面手動設定的即時資料 */
    livePoll=async()=>{};
    for(let t=Date.now();lpBusy&&Date.now()-t<10000;)await new Promise(r=>setTimeout(r,20));
    clearTimeout(lpT);
    save=()=>{};
    const orig=api,now=Math.floor(Date.now()/1000);
    api=async (url,...args)=>{
      if(url.startsWith('/api/pinghist'))return {hist:[[now-200,8],[now-150,-1],[now-100,null]]};
      if(url.startsWith('/api/cooutage?'))return {groups:[{devices:[{id:'ci1'},{id:'ci2'}],count:4,paired:3}]};
      return orig(url,...args)
    };
    const dev=id=>({id,name:id,type:'end',kind:'電腦',ip:'192.0.2.'+id.slice(-1),ports:[],pending:true});
    S.devices.push(dev('ci1'),dev('ci2'));S.coIgnore=[];
    prefs.layers.live=1;ui.live={devices:{},ports:{},ping:{ci1:{since:now-100,st:'down'}},ev:0};
    ui.sel=null;ui.ro=false;setView('triage');
    window.expectedPing=new Date((now-200)*1000).toLocaleString('zh-TW',{hour12:false})
  });
  await p.click('[data-tri="last"][data-id="ci1"]',{timeout:5000});
  assert.ok(await p.evaluate(()=>$('trList').textContent.includes(window.expectedPing)));
  await p.fill('[data-tr-filter="q"]','ci1');
  assert.ok(await p.evaluate(async()=>{
    const input=document.activeElement;
    ui.live.ping.ci1.st='up';await evCheck(ui.live);
    return input===document.activeElement&&input.value==='ci1'&&!$('trList').querySelector('.tr-device')
  }));
  await p.evaluate(()=>openCoOutage());
  await p.click('[data-coign]',{timeout:5000});
  await p.click('[data-coresetign]',{timeout:5000});
  assert.ok(await p.isVisible('[data-coign]'));
  console.log('  ✓ 排障零事件刷新、搜尋焦點、成功 Ping、群組忽略與重設')
}

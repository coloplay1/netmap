const assert=require('node:assert/strict');
const path=require('path');
module.exports=async browser=>{
  const ctx=await browser.newContext({viewport:{width:375,height:812},hasTouch:true});
  const p=await ctx.newPage(),errors=[];
  p.setDefaultTimeout(6000);
  p.on('dialog',d=>d.accept());
  p.on('pageerror',e=>errors.push(e.message));
  try{
    await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
    await p.click('[data-tpl="office"]');
    await p.waitForFunction(()=>S.devices.length>10);
    const ids=await p.evaluate(()=>{
      closeModal();
      const a=addDev('end',{kind:'筆電',name:'TEST-LAPTOP-1',ip:'192.0.2.10'});
      const b=addDev('end',{kind:'筆電',name:'TEST-LAPTOP-2',ip:'192.0.2.11'});
      const c=addDev('end',{kind:'伺服器',name:'NAS-HOST',ip:'192.0.2.12'});
      delete b.monitorPolicy;
      a.demo=b.demo=c.demo=true;
      const down={st:'down',since:Date.now()/1000-100,lastOnline:Date.now()/1000-120};
      demoLive=()=>({devices:{},ports:{},ping:{[a.id]:down,[b.id]:down,[c.id]:down}});
      demoTick();ui.sel=null;ui.ro=false;setView('triage');
      return [a.id,b.id,c.id]
    });
    const count=async()=>Number(await p.innerText('.tr-metrics [data-id="down"] b'));
    const open=async id=>{
      await p.click('[data-manage-mp]');
      await p.fill('#mpSearch','TEST-LAPTOP');
      await p.click('#mpList [data-mp="'+id+'"]');
    };
    assert.equal(await count(),1);
    assert.deepEqual(await p.evaluate(()=>{
      const d={id:'legacy',type:'end',kind:'PC 桌機',demo:true};
      const clock=mpClock;
      try{
        const result=[];
        ui.live.ping[d.id]={st:'down'};
        for(const [day,h,m] of [[7,8,23],[7,9,0],[7,17,59],[7,18,0],[12,11,0]]){
          mpClock=()=>+new Date(2026,11,day,h,m)/1000;
          result.push([mpAlert(d),devState(d)])
        }
        d.monitorPolicy={mode:'always'};
        result.push([mpAlert(d),devState(d)]);
        return result
      }finally{mpClock=clock;delete ui.live.ping[d.id]}
    }),[[false,'none'],[true,'bad'],[true,'bad'],[false,'none'],[false,'none'],[true,'bad']]);
    assert.deepEqual(await p.evaluate(()=>{
      const d={id:'printer-test',type:'end',kind:'印表機',demo:true};
      const clock=mpClock;
      try{
        const values=[];
        ui.live.ping[d.id]={st:'down',firstFail:100,since:130};
        for(const policy of [undefined,{mode:'auto'},{mode:'delay',minutes:30},{mode:'always'}]){
          d.monitorPolicy=policy;
          mpClock=()=>399;
          values.push([mpLabel(d),mpAlert(d),devState(d)]);
          mpClock=()=>400;
          values.push(mpAlert(d))
        }
        return values
      }finally{mpClock=clock;delete ui.live.ping[d.id]}
    }),[['延遲告警 · 5 分鐘',false,'none'],true,['延遲告警 · 5 分鐘',false,'none'],true,
        ['延遲告警 · 30 分鐘',false,'none'],false,['持續監控',true,'bad'],true]);
    assert.equal(await p.locator('.mp-quiet[open]').count(),0);
    await p.click('.mp-quiet summary');
    assert.match(await p.innerText('.mp-quiet'),/TEST-LAPTOP-1/);
    await open(ids[1]);
    assert.ok(await p.isChecked('[name=mpMode][value=record]'));
    await p.check('[name=mpMode][value=always]');
    await p.click('#mpSave');
    assert.equal(await count(),2);
    await open(ids[1]);
    assert.ok(await p.isChecked('[name=mpMode][value=always]'));
    await p.check('[name=mpMode][value=record]');
    assert.ok(await p.evaluate(()=>{const el=document.querySelector('#mod .mcard');return el.scrollWidth<=el.clientWidth+1}));
    await p.click('#mpBatch');
    assert.equal(await count(),1);
    assert.ok(await p.evaluate(ids=>ids.slice(0,2).every(id=>devState(S.devices.find(d=>d.id===id))==='none'),ids));
    await open(ids[0]);
    await p.check('[name=mpMode][value=delay]');
    await p.fill('#mpMinutes','1');
    await p.click('#mpSave');
    assert.equal(await count(),2);
    for(const mode of ['1','8','tomorrow','maintenance','resume']){
      await open(ids[0]);
      await p.click('[data-mute="'+mode+'"]');
      assert.equal(await count(),mode==='resume'?2:1);
    }
    await open(ids[0]);
    await p.check('[name=mpMode][value=schedule]');
    await p.fill('#mpStart','22:00');await p.fill('#mpEnd','06:00');
    await p.click('#mpSave');
    assert.equal(await p.evaluate(id=>projData().devices.find(x=>x.id===id).monitorPolicy.start,ids[0]),1320);
    await open(ids[0]);await p.check('[name=mpMode][value=disabled]');await p.click('#mpSave');
    assert.ok(await p.evaluate(id=>S.devices.find(x=>x.id===id).ping===false,ids[0]));
    await p.evaluate(()=>{ui.ro=true;renderTriage()});
    assert.equal(await p.locator('#triageView [data-mp],#triageView [data-manage-mp]').count(),0);
    assert.deepEqual(errors,[]);
    console.log('  ✓ 設備監控策略、一般離線、舊版相容、批次設定、維護及唯讀模式');
  }finally{await ctx.close()}
}

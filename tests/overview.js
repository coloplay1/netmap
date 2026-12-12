const assert=require('node:assert/strict');
const path=require('path');
module.exports=async browser=>{
  const ctx=await browser.newContext({viewport:{width:375,height:812},hasTouch:true});
  const p=await ctx.newPage(),errors=[];
  p.setDefaultTimeout(7000);
  p.on('pageerror',e=>errors.push(e.message));p.on('dialog',d=>d.accept());
  const click=k=>p.click('#mod [data-sec="'+k+'"]');
  const layout=async selector=>assert.deepEqual(await p.evaluate(s=>[...document.querySelectorAll(s)].filter(e=>e.clientWidth&&e.scrollWidth>e.clientWidth+2).map(e=>[e.className,e.clientWidth,e.scrollWidth]),selector),[]);
  try{
    await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
    await p.click('[data-tpl="office"]');await p.waitForFunction(()=>S.devices.length>10);
    const result=await p.evaluate(()=>{
      closeModal();
      const date=n=>new Date(Date.parse(advToday())+n*86400000).toISOString().slice(0,10);
      const a=addDev('end',{kind:'筆電',name:'N'.repeat(100),ip:'192.0.2.61'}),b=addDev('end',{kind:'伺服器',name:'測試主機',ip:'192.0.2.62'});
      a.demo=b.demo=true;
      const down={st:'down',since:Date.now()/1000-180};
      demoLive=()=>({devices:{},ports:{},ping:{[a.id]:down,[b.id]:down}});demoTick();
      a.secInventory={os:'Test',owner:'甲',checked:date(-90)};prefs.stockDays=90;
      b.secInventory={os:'Test',owner:'乙',checked:date(-89)};
      const item=(id,cve,days,status='open')=>({id,devId:a.id,raw:a.name,cve,due:date(days),status,sev:'high',history:[]});
      S.advisories=[
        {id:'new',title:'本期',period:date(0),items:[item('n1','NOTICE-1',3),item('n2','NOTICE-2',4),{...item('n3','NOTICE-3',-1,'done'),verifiedAt:'2026-01-01'}]},
        {id:'old',title:'前期',period:date(-10),items:[item('o1','NOTICE-1',-2)]}
      ];
      S.repairs=[{id:'ticket',scope:'point',status:'open',title:'測試維修',devs:[a.id],cables:[],due:date(-1),created:new Date().toISOString()}];
      normalize(S);I=idx();ui.sel=null;ui.ro=false;setView('map');
      const raw=secAll(),grouped=secGroups(raw),ambiguous=raw.map(r=>({...r,a:{...r.a,period:date(0)}}));
      return [stockState(a),stockState(b),overviewState(a),overviewState(b),advOpenCount(),advOverdueCount(),advDevMap().get(a.id).count,
        grouped.primary.length,secGroups(ambiguous).primary.length,advStats(grouped.primary.map(r=>r.x)).rate,
        [-1,0,3,4,7,8].map(n=>secDeadline(item('d','d',n)))]
    });
    assert.deepEqual(result,['stale','fresh','offline','down',2,1,2,3,4,'33%',['late','soon','soon','week','week','']]);
    await p.click('#vOverview');
    await layout('#overviewView,.ov-content,.ov-card,.ov-tiles,.ov-task');
    assert.equal(await p.textContent('[data-over="rp-late"] b'),'1');
    await p.click('[data-over="inv-stale"]');
    assert.equal(await p.inputValue('#stockFilter'),'stale');
    await p.selectOption('#stockCycle','180');assert.equal(await p.locator('#secList [data-did]').count(),0);
    await p.click('#mod [data-close]');
    await p.click('[data-over="sec-late"]');assert.equal(await p.locator('#secRows article').count(),1);
    await click('related');assert.equal(await p.locator('#mod [data-sec=detail]').count(),2);await click('back');
    await click('report');assert.match(await p.textContent('#secPrint'),/整體複驗修補率\s*33%/);
    assert.match(await p.textContent('#secPrint'),/篩選複驗修補率\s*0%/);await click('back');
    await p.selectOption('#secFilter','all');
    await p.uncheck('#secGrouped');assert.equal(await p.locator('#secRows article').count(),4);
    await click('pick');assert.equal(await p.locator('[data-pick]:checked').count(),3);await click('batch');
    assert.equal(await p.locator('#batchState option[value="done"]').count(),0);
    await p.fill('#batchOwner','小李');await p.fill('#batchTeam','系統組');await p.fill('#batchDue','2030-12-31');
    await p.selectOption('#batchState','work');await p.fill('#batchActor','主管');await click('apply');
    assert.ok(await p.evaluate(()=>{
      const raw=secAll(),valid=raw.filter(r=>advActive(r.x)).every(({x})=>x.owner==='小李'&&x.due==='2030-12-31'&&x.team==='系統組'&&x.status==='work'&&x.history.at(-1).who==='主管');
      const unchanged=S.advisories[0].items[2].status==='done'&&!S.advisories[0].items[2].owner;
      closeModal();undo();return valid&&unchanged&&secAll().every(r=>!r.x.owner)&&advOverdueCount()===1
    }));
    await p.evaluate(()=>{const d=advDevice(S.advisories[0].items[0]);ovDevice(d.id);document.querySelector('[data-itabbtn="security"]').click()});
    assert.equal(await p.locator('#insp .dev-tabs button').count(),4);
    await layout('#insp .dev-tabs,#insp .sec-record');
    await p.evaluate(()=>document.querySelector('[data-itabbtn="repairs"]').click());
    assert.match(await p.textContent('#insp [data-itab=repairs]'),/測試維修/);
    assert.ok(await p.evaluate(()=>{
      const x=S.advisories[0].items[2],r={...S.repairs[0],noticeId:'new',findingId:x.id};
      secSyncRepair(r,{...r,status:'fixed'});
      const valid=x.status==='work'&&!x.verifiedAt&&x.history.at(-1).reason.includes('再次複驗');
      ui.ro=true;openAdvisory();return valid&&!document.querySelector('#mod [data-pick],#mod [data-sec=batch],#mod [data-sec=pick]')
    }));
    await p.setViewportSize({width:1440,height:900});await p.evaluate(()=>{closeModal();setView('overview')});
    await layout('#overviewView,.ov-content,.ov-tiles,.ov-task');
    assert.deepEqual(errors,[]);console.log('  ✓ 管理總覽、離線策略、跨期計數與報表、期限分界、盤點、批次復原、設備分頁、唯讀及重新複驗')
  }finally{await ctx.close()}
}

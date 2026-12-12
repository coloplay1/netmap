const assert=require('node:assert/strict');
const path=require('path');
module.exports=async browser=>{
  const ctx=await browser.newContext({viewport:{width:375,height:812}}),p=await ctx.newPage(),errors=[];
  p.setDefaultTimeout(8000);
  p.on('dialog',d=>d.accept());p.on('pageerror',e=>errors.push(e.message));
  const click=k=>p.click('#mod [data-sec="'+k+'"]');
  const layout=async()=>assert.ok(await p.evaluate(()=>[...document.querySelectorAll('.mcard,.sec-center,.sec-form,.sec-metrics,.advrow')].every(el=>el.scrollWidth<=el.clientWidth+2)),'375px 視窗無水平溢出');
  try{
    await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
    await p.click('[data-tpl="office"]');await p.waitForFunction(()=>S.devices.length>10);
    const data=await p.evaluate(()=>{
      closeModal();const d=addDev('end',{name:'A-01',ip:'192.0.2.10',mac:'02:00:00:00:00:01'});
      addDev('end',{name:'A-02',ip:'192.0.2.11'});addDev('end',{name:'A-03',ip:'192.0.2.11'});
      normalize(S);I=idx();renderAll();
      const dup=parseAdvInput('IP,Hostname\n192.0.2.11,\n192.0.2.10,A-02');
      const items=parseAdvInput('Host,CVE,Port,CVSS,Description\n192.0.2.10,"CVE-2024-0001,CVE-2024-0002",10,4.0,"first,\nsecond"\n192.0.2.10,CVE-2024-0001,11,9.8,extra');
      const list=parseAdvInput('IP,CVE\n'+Array.from({length:20},(_,i)=>'192.0.2.10,CVE-2024-'+(1000+i)).join('\n'));
      const cmp=advCompare({items},{items:items.slice(0,1)}).map(r=>r.label);
      const stats=advStats([{status:'done',verifiedAt:'ok'},{status:'fp'},{status:'na'},{status:'done'},{status:'accept',until:'2099-01-01'},{status:'accept',until:'2000-01-01'}]);
      openAdvisory();
      return [dup.every(x=>x.conflict&&!x.devId),items.length,items.every(x=>x.devId===d.id),items[0].detail,list.length,cmp,items.every(x=>x.status==='open'),stats.rate,stats.verify,stats.active,
        parseAdvInput('10.9.7.4')[0].sev,[0,3.9,4,7,9,10,11].map(n=>advNormSev(n)),secCSV([['=1+1']]).includes("'=1+1")]
    });
    assert.deepEqual(data,[true,3,true,'first,\nsecond',20,['持續列出','本期未列出','本期未列出'],true,'25%',1,2,'unknown',['info','low','med','high','crit','crit','unknown'],true]);
    await layout();await click('inventory');await click('import');
    await p.fill('#secRaw','IP,軟體,版本,部門,管理人員\n192.0.2.10,IIS,10,資訊,小林\n192.0.2.10,App,10,資訊,小林\n192.0.2.11,Other,3,測試,王');
    assert.match(await p.textContent('#secAssetPrev'),/可更新 1 台 · 略過 1 筆/);
    await click('save');await p.fill('#secFind','192.0.2.10');
    assert.equal(await p.locator('#secList [data-did]').count(),1);
    await click('edit');assert.match(await p.textContent('#mod h2'),/192\.0\.2\.10/);
    assert.equal(await p.inputValue('#sec_version'),'10\n10');
    await click('save');await click('back');await click('manual');await layout();
    await p.fill('#advTitle','網站公告');await p.fill('#advCode','NOTICE-1');await p.fill('#advDue','2020-01-01');
    await p.fill('#secQuery','IIS');await p.check('#secTargets input');await click('save');await layout();
    assert.deepEqual(await p.evaluate(()=>{const x=S.advisories[0].items[0];return [x.status,x.owner,x.team,advLate(x),advDevMap().get(x.devId).status]}),['review','小林','資訊',true,'review']);
    await click('repair');await p.selectOption('#rpSt','fixed');await p.click('#rpSave');
    assert.ok(await p.evaluate(()=>{const x=S.advisories[0].items[0];openAdvisory();return x.repair===S.repairs[0].id&&advState(x)==='verify'&&advOpenCount()===1}));
    await click('edit');await p.selectOption('#secState','done');await click('save');
    assert.match(await p.textContent('#secErr'),/依據/);await p.fill('#secActor','小王');await p.fill('#secReason','複驗確認');await click('save');
    await click('report');await layout();assert.match(await p.textContent('#secPrint'),/100%/);
    const [dl]=await Promise.all([p.waitForEvent('download'),click('excel')]);assert.match(dl.suggestedFilename(),/\.xlsx$/);assert.equal(await dl.failure(),null);
    await p.emulateMedia({media:'print'});
    assert.ok(await p.evaluate(()=>$('secPrint').getClientRects().length>0&&!document.querySelector('.sec-head').getClientRects().length));
    await p.emulateMedia({media:'screen'});
    assert.ok(await p.evaluate(()=>{
      closeModal();loadProject(JSON.parse(projectJSON()),'還原');
      const x=S.advisories[0].items[0],redacted=deidCopy(S,{user:true});
      const valid=advDevice(x).secInventory.software==='IIS\nApp'&&x.verifier==='小王'&&x.history.length===2&&advOpenCount()===0&&!redacted.advisories.length&&!redacted.devices.some(d=>d.secInventory);
      ui.ro=true;openAdvisory();return valid&&!document.querySelector('#mod [data-sec="manual"],#mod [data-sec="repair"]')
    }));
    assert.deepEqual(errors,[]);console.log('  ✓ 資安通報、清冊、CSV 分級與衝突、跨期比對、維修複驗、報表、專案還原、去識別與手機排版')
  }finally{await ctx.close()}
}

const assert=require('node:assert/strict');

module.exports=async p=>{
  const before=p.viewportSize();
  const data=await p.evaluate(async()=>{
    const r=await api('/api/incidents?days=7&pid='+encodeURIComponent(SRV.pid));
    const x=r.items.find(i=>i.info.ports.includes('p1'));
    if(!x)throw Error('missing port case '+JSON.stringify(r.stats));
    ui.ro=false;ui.sel=null;
    setView('triage');
    return {id:x.id,duration:x.duration}
  });
  assert.equal(data.duration,153);
  const open=async()=>{
    await p.click('#triageView [data-inc-open]',{timeout:5000});
    await p.click('[data-case="'+data.id+'"]',{timeout:5000});
    await p.waitForSelector('.inc-events',{timeout:5000})
  };
  await open();
  assert.match(await p.innerText('.inc-center'),/2 分 33 秒/);
  await p.click('#incClose');
  assert.match(await p.innerText('#incErr'),/處理人/);
  await p.fill('#inc-who','IT');
  await p.fill('#inc-cause','測試 <b>線材</b>');
  await p.fill('#inc-action','接回並確認');
  await p.click('#incSave');
  await p.waitForFunction(()=>document.querySelector('.inc-events')?.textContent.includes('更新處理紀錄'));
  await p.click('#incRepair');
  assert.equal(await p.inputValue('#rpCause'),'測試 <b>線材</b>');
  assert.equal(await p.inputValue('#rpC1'),'c1');
  await p.click('#rpSave');
  await p.waitForFunction(()=>S.repairs.some(r=>r.incidentId));
  await open();
  assert.equal(await p.innerText('#incRepair'),'開啟維修單');
  await p.click('#incLocate');
  assert.ok(await p.evaluate(()=>ui.sel?.cable==='c1'&&ui.view==='map'));
  assert.ok(await p.locator('#deco [data-inc-id="'+data.id+'"]').count());
  await p.evaluate(()=>{ui.sel=null;ui.detail=null;ui.ro=true;setView('triage')});
  await open();
  assert.equal(await p.locator('#incClose,#incSave,#incRepair').count(),0);
  assert.ok((await p.innerText('.inc-center')).includes('<b>線材</b>'));
  await p.click('#incBack');
  await p.setViewportSize({width:375,height:812});
  await p.fill('#incSearch','線材');
  assert.ok(await p.evaluate(()=>{const el=document.querySelector('.inc-center');return el.scrollWidth<=el.clientWidth+1}));
  await p.click('.inc-center [data-close]');
  await p.setViewportSize(before);
  await p.evaluate(()=>{ui.ro=false;renderTriage()});
  await open();
  await p.click('#incClose');
  await p.waitForSelector('.inc-pill.closed',{timeout:5000});
  assert.equal(await p.locator('#incSave').count(),0);
  assert.ok(await p.evaluate(async()=>{
    closeModal();
    const j=await api('/api/status');
    return !j.incidents.wires.c1&&S.repairs.some(r=>r.incidentId)
  }));
  console.log('  ✓ 網路事故實際 API、時間軸、編輯與唯讀、線路定位、手機搜尋、維修單及確認結案')
};

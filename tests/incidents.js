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
  // Independent fixtures exercise the view without writing test cases to the service.
  assert.deepEqual(await p.evaluate(async()=>{
    const original=api, saveDownload=download;
    let csvText='';
    try{
      const r=await api('/api/incidents?days=7&pid='+encodeURIComponent(SRV.pid));
      const example=r.items.find(x=>x.info.ports.includes('p1'));
      const make=(id,start,dev='printer',source='ping',duration=36)=>({
        id,start,finish:start+duration,duration,inPeriod:true,notes:{},
        info:{dev,source,title:'Test <printer>',infra:false,lines:[],ports:[]},
        signals:[{dev,source,label:'printer',start,finish:start+duration}]
      });
      const rows=[make(31,9000),make(30,8800),make(29,7000)];
      const checks=[make(28,5399),make(28,6800,'other'),make(28,6800,'printer','snmp'),
        make(28,6700,'printer','ping',121),{...make(28,6800),closed:6999},
        {...make(28,6800),finish:null,duration:null},{...make(28,6800),approx:1},
        {...make(28,6800),info:{...rows[0].info,infra:true}}];
      const separate=checks.every(x=>incGroups([...rows,x]).length===2);
      const trunk={...example,id:40,coincidentCount:1,coincident:[{id:31,...rows[0].info}]};
      rows[0].coincident=[{id:40,...trunk.info}];rows[0].coincidentCount=1;
      const items=[trunk,...rows];
      api=async(path,opt)=>{
        if(!path.startsWith('/api/incidents?'))return original(path,opt);
        const id=Number(new URL(path,location.href).searchParams.get('id'));
        return {...r,items:id?items.filter(x=>x.id===id):items}
      };
      await openIncidents();
      const summary=document.querySelector('.inc-group summary');
      const collapsed=!summary.parentNode.open&&summary.textContent.includes('短暫離線 3 次')&&
        summary.textContent.includes('1 分 48 秒')&&!summary.querySelector('printer');
      summary.click();
      const expanded=summary.parentNode.open&&summary.parentNode.querySelectorAll('[data-case]').length===3;
      download=(name,type,content)=>{csvText=content};
      $('incCsv').click();
      $('incSearch').value='INC-000031';$('incSearch').dispatchEvent(new Event('input'));
      const filtered=$('incList').querySelectorAll('[data-case]').length===1&&!$('incList').querySelector('.inc-group');
      $('incList').querySelector('[data-case]').click();
      await new Promise(resolve=>setTimeout(resolve,0));
      const related=document.querySelector('[data-coincident="40"]');
      related.click();
      await new Promise(resolve=>setTimeout(resolve,0));
      const reverse=!!document.querySelector('[data-coincident="31"]')&&!document.querySelector('.inc-center printer');
      return [separate,collapsed,expanded,(csvText.match(/INC-/g)||[]).length,filtered,reverse]
    }finally{api=original;download=saveDownload;closeModal()}
  }),[true,true,true,4,true,true]);

  assert.deepEqual(await p.evaluate(async()=>{
    const original=api, oldConfirm=window.confirm, saveDownload=download;
    let csvText='';
    try{
      const r=await api('/api/incidents?days=7&pid='+encodeURIComponent(SRV.pid));
      const reviews={testpc:{id:79,count:2}};
      const x={id:80,start:10000,finish:70000,duration:60000,inPeriod:true,notes:{},rev:0,routine:true,canClassify:true,
        info:{dev:'testpc',source:'ping',title:'Office PC',lines:[],ports:[]},
        signals:[{dev:'testpc',source:'ping',label:'Office PC',start:10000,finish:70000}]};
      api=async(path,opt)=>{
        if(path==='/api/incidents'&&opt?.body){
          if(opt.body.id!==80||opt.body.rev!==x.rev||opt.body.pid!==SRV.pid)throw Error('invalid classification');
          x.routine=opt.body.routine;x.notes.routine=x.routine;x.rev++;return {ok:true}
        }
        if(!path.startsWith('/api/incidents?'))return original(path,opt);
        return {...r,summary:{...r.summary,reviews},items:[structuredClone(x)],stats:{...r.stats,routine:+x.routine,short:+!!x.short}}
      };
      window.confirm=()=>true;
      download=(name,type,data)=>{csvText=data};
      await openIncidents();
      const hidden=!$('incList').querySelector('[data-case]');
      $('incRoutines').click();$('incCsv').click();
      const listed=$('incList').innerText.includes('疑似例行關機')&&csvText.includes('疑似例行關機');
      await openIncidents({id:80});
      const clear=!$('incClose')&&!$('incRepair');
      await $('incClassify').onclick({currentTarget:$('incClassify')});
      const reviewed=!x.routine&&!!$('incClose')&&!!document.querySelector('.inc-pill.review');
      await $('incClassify').onclick({currentTarget:$('incClassify')});
      const reclassified=x.routine&&x.rev===2&&!!document.querySelector('.inc-pill.routine');
      if(!document.querySelector('[data-coincident="79"]')||!$('mod').innerText.includes('另有 2 筆'))throw Error('remaining device reviews');
      delete reviews.testpc;
      Object.assign(x,{routine:false,short:true,duration:36,finish:x.start+36,notes:{}});
      await openIncidents();
      if($('incList').querySelector('[data-case]'))throw Error('short case in default list');
      $('incShort').click();$('incCsv').click();
      if(!csvText.includes('短暫離線')||!$('incList').querySelector('[data-case="80"]'))throw Error('short history');
      await openIncidents({id:80});
      if($('incRepair')||$('incClose')||!$('mod').innerText.includes('已無待確認')||$('incClassify').innerText!=='改列異常事故')throw Error('short review state');
      ui.ro=true;await openIncidents({id:80});
      return [hidden,listed,clear,reviewed,reclassified,!$('incClassify')]
    }finally{api=original;download=saveDownload;window.confirm=oldConfirm;ui.ro=false;closeModal();renderTriage()}
  }),[true,true,true,true,true,true]);
  console.log('  ✓ 桌機短斷與例行關機篩選、剩餘待確認、匯出、唯讀與人工分類復原')
  await p.evaluate(async()=>{
    const original=api,saveDownload=download;
    let csvText='',writes=0;
    try{
      const r=await api('/api/incidents?days=7&pid='+encodeURIComponent(SRV.pid));
      const x={id:81,start:10000,finish:10400,duration:400,inPeriod:true,notes:{},rev:0,
        info:{dev:'testprinter',source:'ping',title:'Demo Printer',lines:[],ports:[]},
        archiveRule:{canArchive:true,hours:24,seconds:3600},
        signals:[{dev:'testprinter',source:'ping',label:'Demo Printer',start:10000,finish:10400}]};
      api=async(path,opt)=>{
        if(path==='/api/incidents'&&opt?.body){
          const b=opt.body;
          if(b.pid!==SRV.pid)throw Error('wrong project');
          if(b.op==='archive'&&b.verified&&b.items.length===1&&b.items[0].id===81&&b.items[0].rev===0){
            x.notes.archive={mode:'manual',at:200000};x.archiveRule=null
          }else if(b.op==='reopen'&&b.id===81&&b.rev===1){
            x.notes={priorArchive:x.notes.archive,reopened:300000}
          }else throw Error('invalid archive request');
          writes++;x.rev++;return {ok:true}
        }
        if(!path.startsWith('/api/incidents?'))return original(path,opt);
        return {...r,items:[structuredClone(x)]}
      };
      download=(name,type,data)=>{csvText=data};
      await openIncidents();
      $('incBatch').click();
      if(!$('incCommit').disabled||writes)throw Error('archive preview');
      $('incSelect').click();await $('incCommit').onclick();
      if(writes!==1||$('incList').querySelector('[data-case]'))throw Error('archive still pending');
      $('incFilter').value='archived';$('incFilter').onchange();$('incCsv').click();
      if(!csvText.includes('已人工歸檔')||!$('incList').querySelector('[data-case="81"]'))throw Error('archive history');
      ui.ro=true;await openIncidents({id:81});
      if($('incReopen')||$('incRepair')||$('incSave'))throw Error('archive readonly');
      ui.ro=false;await openIncidents({id:81});
      await $('incReopen').onclick({currentTarget:$('incReopen')});
      if(writes!==2||!$('incSave')||$('incArchive')||!$('mod').innerText.includes('保留人工追蹤'))throw Error('reopen case')
    }finally{api=original;download=saveDownload;ui.ro=false;closeModal();renderTriage()}
  });
  console.log('  ✓ 歸檔預覽、勾選確認、歸檔查詢與匯出、唯讀及重新開啟')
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

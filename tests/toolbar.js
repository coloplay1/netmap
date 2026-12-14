const assert=require('node:assert/strict');
const path=require('node:path');

module.exports=async browser=>{
  const ctx=await browser.newContext({viewport:{width:1920,height:940}});
  const p=await ctx.newPage(),errors=[];
  p.on('pageerror',e=>errors.push(e.message));
  p.on('dialog',d=>d.accept());
  p.setDefaultTimeout(6000);
  try{
    await p.goto('file://'+path.resolve(__dirname,'..','index.html'));
    await p.click('[data-tpl="office"]');
    await p.waitForFunction(()=>S.devices.length>10);
    await p.evaluate(()=>{closeModal();ui.sel=null;setView('map');setZoom(.56)});
    const file=p.locator('[data-popbtn="popFile"]');
    for(const width of [1920,1921,1681,1536,1440,1366,1240,1121,1024,901,900,768,620,390,338]){
      const height=width===768?390:width<600?740:width===1920?940:720;
      await p.setViewportSize({width,height});
      await p.evaluate(w=>{
        for(const id of ['liveChip','bMrtg','bSettings'])$(id).hidden=false;
        $('bAuth').hidden=w===1920;
        $('projName').textContent=w===1920?'預設專案':'跨樓層辦公室網路設備監控專案';
        $('triBadge').textContent='99+';
        $('liveChip').innerHTML='<i></i>即時 <b>08:22:53</b> <span>57 台沒回應</span>';
        if(w!==1920)$('liveChip').innerHTML+='<span>含示範資料</span>';
      },width);
      await file.click();
      const {state,geometry}=await p.evaluate(()=>{
        const rect=el=>el.getBoundingClientRect();
        const h=rect(document.querySelector('header.top')),m=rect($('popFile'));
        const f=rect(document.querySelector('[data-popbtn="popFile"]')),q=rect($('q'));
        const within=(a,b)=>a.width>0&&a.height>0&&a.left>=b.left-1&&a.right<=b.right+1&&a.top>=b.top-1&&a.bottom<=b.bottom+1;
        const screen={left:0,right:innerWidth,top:0,bottom:innerHeight};
        const keys=[...document.querySelectorAll('header.top .tright>*')].filter(el=>el.offsetWidth);
        return {geometry:[h.bottom,m.x,m.y,m.right,m.bottom,innerWidth,innerHeight],state:{file:within(f,h)&&within(f,screen),menu:within(m,screen)&&m.top>=h.bottom-1,
          tools:keys.every(el=>within(rect(el),h)),search:within(q,h)&&q.width>=100,
          noScrollX:$('popFile').scrollWidth<=$('popFile').clientWidth+1,
          sameRow:innerWidth!==1920||Math.abs(f.top-q.top)<8}}
      });
      assert.ok(Object.values(state).every(Boolean),JSON.stringify({width,height,state,geometry}));
      const last=p.locator('#popFile button:visible').last();
      await last.scrollIntoViewIfNeeded();
      assert.ok(await last.evaluate(el=>{
        const r=el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))
      }),'檔案選單末項無法點選 '+width);
      await file.click();
      assert.equal(await file.getAttribute('aria-expanded'),'false');
      assert.equal(await p.locator('#popFile').isVisible(),false);
    }
    assert.deepEqual(errors,[]);
    console.log('  ✓ 工具列 15 種寬度、即時監控與長專案名、檔案按鈕可點擊、選單捲動及搜尋寬度');
  }finally{await ctx.close()}
};

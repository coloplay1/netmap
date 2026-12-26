// Exercise the real page in Chromium. No requests leave this context.
const path=require('path');
const assert=require('node:assert/strict');

module.exports=async function testWelcome(browser){
  const context=await browser.newContext({viewport:{width:1366,height:820}});
  const page=await context.newPage();
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.setDefaultTimeout(7000);
  const root='https://racktrace.test/';
  await page.route('**/*',route=>{
    const u=new URL(route.request().url());
    if(u.origin===new URL(root).origin&&u.pathname==='/')
      return route.fulfill({path:path.resolve(__dirname,'..','index.html'),contentType:'text/html'});
    if(u.hostname==='127.0.0.1'&&u.pathname==='/')return route.fulfill({body:'local service',contentType:'text/html'});
    return route.abort();
  });
  await page.addInitScript(()=>{
    window.fetch=async url=>{
      const u=new URL(url,location.href);
      if(u.pathname==='/netmap/version.json'&&sessionStorage.releaseVersion)
        return Response.json({exe:sessionStorage.releaseVersion});
      if(u.hostname!=='127.0.0.1'||u.pathname!=='/api/ping')return new Response('',{status:404});
      const ports=JSON.parse(sessionStorage.testPorts||'[]');
      if(!ports.includes(+u.port))return new Response('',{status:404});
      return Response.json({ok:true,detect:true,port:+u.port,mode:'service',devices:14,web:sessionStorage.testWeb||'3.52.0',version:'1.20.28'});
    };
  });
  const ports=values=>page.evaluate(v=>{sessionStorage.testPorts=JSON.stringify(v)},values);
  const shown=selector=>page.locator(selector).waitFor({state:'visible'});
  const fit=()=>page.evaluate(()=>{const el=document.querySelector('.modal.welcome');return el.scrollWidth<=el.clientWidth+1});
  try{
    await page.goto(root);
    await shown('[data-wimp="wire"]');
    await page.click('.wpick[data-wm="local"]');
    await shown('#wGuide .big');
    assert.match(await page.innerText('#wDet'),/未偵測/);
    const releaseLabel=page.locator('#wGuide [data-exe-version]');
    const current=require('../version.json').exe;
    const next=current.replace(/\d+$/,n=>String(Number(n)+1));
    assert.equal(await releaseLabel.innerText(), current);
    await page.evaluate(async v=>{sessionStorage.releaseVersion=v;await loadVer()},next);
    assert.equal(await releaseLabel.innerText(), next);
    await page.evaluate(async v=>{sessionStorage.releaseVersion=v;await loadVer();delete sessionStorage.releaseVersion},current);
    assert.equal(await releaseLabel.innerText(), next);
    console.log('  ✓ 首頁下載版本首次載入、即時更新及防止回退');
    await ports([8080]);
    await page.click('#wDetRe');
    await shown('#wDetGo');
    assert.equal(await page.isVisible('#wGuide .big'),false);
    assert.match(await page.innerText('#wDet'),/14 台設備/);
    assert.match(await page.innerText('#wDet'),/下載新版/);
    assert.equal(await page.locator('#wQuick a').count(),3);
    console.log('  ✓ 首次安裝、偵測與舊版快捷入口');
    await page.setViewportSize({width:375,height:812});
    await page.evaluate(()=>{sessionStorage.testWeb='3.53.0'});
    await page.click('#wDetRe');
    await shown('#wQuick [href$="view=rack"]');
    assert.equal(await page.locator('#wQuick a').count(),6);
    assert.ok(await fit(),'手機版監控入口不能橫向溢出');
    await page.click('#wPrefs summary');
    await page.selectOption('#wStart','monitor');
    await page.check('#wRead');
    await ports([8080,18080]);
    await page.reload();
    await shown('[data-wdgo="8080"]');
    assert.equal(await page.locator('[data-wdgo]').count(),2);
    assert.equal(await page.isVisible('#wDetGo'),false);
    await ports([]);
    await page.reload();
    await shown('#wDet.warn');
    assert.equal(await page.isVisible('#wGuide .big'),false);
    assert.ok(await fit(),'手機版偵測失敗不能橫向溢出');
    assert.equal(await page.evaluate(()=>ui.ro),true);
    console.log('  ✓ 手機、唯讀、服務停止與多服務保護');
    await ports([8080]);
    await page.goto(root+'?home');
    await shown('#wPrefs');
    await page.goto(root+'?linked#ro=1');
    assert.equal(await page.isVisible('.welcome'),false);
    await page.goto(root);
    await page.waitForURL('http://127.0.0.1:8080/#ro=1');
    console.log('  ✓ 保留既有連結與自動進入');
    await page.goto(root+'?home');
    await page.click('.wpick[data-wm="web"]');
    await page.click('#wPrefs summary');
    await page.selectOption('#wStart','resume');
    await page.uncheck('#wRead');
    await page.uncheck('#wRemember');
    await page.goto(root);
    await shown('[data-tpl="office"]');
    await page.click('[data-tpl="office"]');
    await page.waitForFunction(()=>S.devices.length>10&&!!localStorage.getItem(KEY));
    await page.reload();
    assert.equal(await page.evaluate(()=>S.devices.length>10&&!ui.ro),true);
    assert.equal(await page.isVisible('.welcome'),false);
    await page.click('#bHome');
    await shown('#wPrefs');
    /* 首頁統計範例時會暫時建出範例圖；關掉首頁直接縮放，線路索引仍要對應目前的圖 */
    await page.keyboard.press('Escape');
    await page.waitForSelector('#mod',{state:'detached'});
    await page.click('#zIn');
    assert.equal(await page.evaluate(()=>S.cables.every(c=>I.owner[c.a]&&I.owner[c.b])),true);
    assert.deepEqual(errors,[]);
    console.log('  ✓ 繼續專案、手動回首頁，關掉首頁後縮放');
  }finally{await context.close()}
};

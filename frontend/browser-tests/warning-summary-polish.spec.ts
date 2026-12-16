import {expect, test} from '@playwright/test';

for (const viewport of [{width:1920,height:1080},{width:1536,height:864},{width:1280,height:800},{width:1024,height:768}]) {
  for (const zoom of [100,125]) test(`warning interaction ${viewport.width} at root CSS zoom ${zoom}%`, async ({page}, info) => {
    const blocked: string[] = [];
    await page.setViewportSize(viewport);
    await page.routeWebSocket('**/*',ws=>ws.close());
    await page.route('**/*',route=>{
      const request=route.request(), url=new URL(request.url());
      if(url.origin!==new URL(info.project.use.baseURL as string).origin || url.pathname.startsWith('/api/') || request.method()!=='GET') {
        blocked.push(request.url());return route.abort();
      }
      return route.continue();
    });
    await page.goto('/browser-tests/fixtures/warning-fixture.html');
    await page.evaluate(z=>document.documentElement.style.zoom=`${z}%`,zoom);
    await expect(page.getByRole('button',{name:/None:/})).toHaveCount(0);
    const single=page.getByRole('button',{name:'Single: 1 warning'});
    await expect(single).toHaveText('');
    await single.hover();
    await expect(page.getByRole('region',{name:'Single: 1 warning'})).toContainText('not independently verified');
    await page.getByRole('region',{name:'Single: 1 warning'}).hover();
    await expect(page.getByRole('region',{name:'Single: 1 warning'})).toBeVisible();
    await page.mouse.move(0,0);
    await expect(page.getByRole('region',{name:'Single: 1 warning'})).toHaveCount(0);
    const trigger=page.getByRole('button',{name:'Long list: 40 warnings'});
    await trigger.click();
    const popup=page.getByRole('region',{name:'Long list: 40 warnings'});
    await expect(popup.getByRole('listitem')).toHaveCount(40);
    expect(await popup.evaluate(n=>n.scrollHeight>n.clientHeight)).toBe(true);
    await popup.evaluate(n=>n.scrollTop=n.scrollHeight);
    await expect(popup.getByRole('link',{name:'Reference 40',exact:true})).toBeInViewport();
    const bounds=await popup.boundingBox();
    expect(bounds!.x).toBeGreaterThanOrEqual(0);expect(bounds!.y).toBeGreaterThanOrEqual(0);
    expect(bounds!.x+bounds!.width).toBeLessThanOrEqual(viewport.width+1);
    expect(bounds!.y+bounds!.height).toBeLessThanOrEqual(viewport.height+1);
    await trigger.click();await expect(popup).toHaveCount(0);
    await page.keyboard.press('Space');await expect(popup).toBeVisible();
    await page.keyboard.press('Tab');await expect(popup).toBeFocused();
    await page.keyboard.press('Escape');await expect(trigger).toBeFocused();await expect(popup).toHaveCount(0);
    await page.keyboard.press('Enter');await expect(popup).toBeVisible();
    await page.getByRole('heading',{level:1}).click();await expect(popup).toHaveCount(0);
    const opener=page.getByRole('button',{name:'Open modal'});
    await opener.click();
    const modalTrigger=page.getByRole('button',{name:'Modal evidence: 40 warnings'});
    await modalTrigger.click();
    const modalPopup=page.getByRole('region',{name:'Modal evidence: 40 warnings'});
    const modalBounds=await modalPopup.boundingBox(), triggerBounds=await modalTrigger.boundingBox();
    expect(modalBounds!.y).toBeGreaterThanOrEqual(0);
    expect(modalBounds!.y+modalBounds!.height).toBeLessThanOrEqual(viewport.height+1);
    expect(Math.min(modalBounds!.y+modalBounds!.height,triggerBounds!.y+triggerBounds!.height)-Math.max(modalBounds!.y,triggerBounds!.y)).toBeLessThanOrEqual(0);
    expect(await modalPopup.evaluate(n=>!!n.closest('dialog[open]'))).toBe(true);
    expect(await modalPopup.evaluate(n=>{const r=n.getBoundingClientRect();return n.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));})).toBe(true);
    await page.keyboard.press('Tab');await expect(modalPopup).toBeFocused();
    await page.keyboard.press('Escape');await expect(modalTrigger).toBeFocused();await expect(page.getByRole('dialog')).toBeVisible();
    await page.keyboard.press('Escape');await expect(page.getByRole('dialog')).toHaveCount(0);await expect(opener).toBeFocused();
    await expect(page.getByRole('alert')).toBeVisible();
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
    await info.attach('warning-geometry.json',{body:JSON.stringify({viewport,rootCSSZoom:zoom,bounds,modalBounds,triggerBounds,blocked}),contentType:'application/json'});
    expect(blocked).toEqual([]);
  });
}

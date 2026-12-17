import {expect,test} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {health,overview,page as executionPage,execution} from '../src/test/fixtures';
import {detail} from '../src/test/detailFixtures';

test('downloads the selected execution from both list and detail without execution calls',async({page})=>{
 const requests:string[]=[];
 await page.route('**/api/**',route=>{
  const request=route.request(),path=new URL(request.url()).pathname;requests.push(path);
  expect(request.method()).toBe('GET');
  if(path==='/api/testing/generic-runs')return route.fulfill({json:{workflow_schema_version:'1.0.0',runs:[]}});
  if(path==='/api/reports/health')return route.fulfill({json:health});
  if(path==='/api/reports/overview')return route.fulfill({json:overview});
  if(path==='/api/reports/executions')return route.fulfill({json:executionPage});
  if(path.endsWith('/download')){
   expect(decodeURIComponent(path)).toBe(`/api/reports/executions/${execution.report_id}/download`);
   return route.fulfill({headers:{'Content-Type':'application/json','Content-Disposition':'attachment; filename="secagent-test-report.json"','X-SecAgent-Export-Schema':'1.0.0'},body:JSON.stringify({export_schema_version:'1.0.0',execution:detail.execution})});
  }
  if(decodeURIComponent(path)===`/api/reports/executions/${execution.report_id}`)return route.fulfill({json:detail});
  return route.abort();
 });
 await page.goto('/#executions');
 await page.getByRole('tab',{name:/Selected Dataset/i}).click();
 const first=page.getByRole('button',{name:'Download Report'}).first();await expect(first).toBeVisible();
 let pending=page.waitForEvent('download');await first.click();let download=await pending;
 expect(download.suggestedFilename()).toBe('secagent-test-report.json');
 expect(JSON.parse(await readFile((await download.path())!,'utf8')).export_schema_version).toBe('1.0.0');
 await page.goto(`/#execution/${execution.report_id}`);
 await expect(page.getByRole('link',{name:/Back to execution results/})).toBeVisible();
 pending=page.waitForEvent('download');await page.getByRole('button',{name:'Download Report'}).click();download=await pending;
 expect(download.suggestedFilename()).toBe('secagent-test-report.json');
 expect(JSON.parse(await readFile((await download.path())!,'utf8')).export_schema_version).toBe('1.0.0');
 expect(requests.every(path=>path.startsWith('/api/reports/')||path==='/api/testing/generic-runs')).toBe(true);
});

"""Verify the actual mandatory update dialog against offline local UI fixtures."""
import json,os,shutil,tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright
import app

with tempfile.TemporaryDirectory() as d:
    app.CONFIG=Path(d)
    s=app.State(offline=True)
    data=s.snapshot()
    data.update(offline=False,update={'required':True,'version':'1.4','preview':False,'size':20,'phase':'available','busy':False,'progress':0,'message':'','file':''},vpn={'state':'connected','locked':True})
    ui=Path(__file__).parent/'ui'
    doc=(ui/'index.html').read_text().replace('<link rel="stylesheet" href="style.css">','<style>'+(ui/'style.css').read_text()+'</style>').replace('<script src="app.js" defer></script>','')
    bridge='<script>const fixture='+json.dumps(data)+';window.calls=[];window.fetch=async(path,opt={})=>{if(opt.method==="POST"){calls.push(path);if(path==="api/update/start"){fixture.update.phase="downloading";fixture.update.busy=true;fixture.update.progress=42;}}return {ok:true,json:async()=>path==="api/state"?structuredClone(fixture):{ok:true}};};</script>'
    doc=doc.replace('</body>',bridge+'<script>'+(ui/'app.js').read_text()+'</script></body>')
    with sync_playwright() as p:
        chrome=shutil.which('google-chrome') or shutil.which('chromium') or shutil.which('chromium-browser')
        opts={'headless':True,'args':['--no-sandbox']}
        if chrome: opts['executable_path']=chrome
        browser=p.chromium.launch(**opts)
        for width,height in ((440,850),(440,560)):
            page=browser.new_page(viewport={'width':width,'height':height})
            errors=[]; page.on('pageerror',lambda e: errors.append(str(e)))
            page.set_content(doc)
            try:
                page.wait_for_selector('#update-dialog[open]',timeout=10000)
            except Exception:
                raise AssertionError('Update dialog did not open. Browser JavaScript errors: '+repr(errors))
            assert not errors,errors
            b=page.locator('#update-dialog').bounding_box()
            assert b and all(abs(x-y)<1 for x,y in zip((b['x'],b['y'],b['width'],b['height']),(0,0,width,height))),b
            assert page.locator('#update-current').inner_text()=='1.3'
            assert page.locator('#update-new').inner_text()=='1.4'
            assert page.locator('#update-start').inner_text()=='Disconnect & update'
            page.keyboard.press('Escape'); assert page.locator('#update-dialog').evaluate('(d)=>d.open')
            page.keyboard.press('Tab')
            assert page.evaluate("document.getElementById('update-dialog').contains(document.activeElement)")
            page.locator('#update-start').click()
            page.wait_for_function("calls.includes('api/update/start')")
            page.wait_for_function("document.getElementById('update-progress').value===42")
            assert page.locator('#update-start').is_disabled()
            assert not errors,errors
            page.close()
        browser.close()
print('Full-window update UI, non-dismissible Escape handling and update action passed.')

import os,tempfile,sys,threading,time
from pathlib import Path
from playwright.sync_api import sync_playwright
with tempfile.TemporaryDirectory() as d:
    os.environ['XDG_CONFIG_HOME']=d
    sys.path.insert(0,str(Path(__file__).parent))
    from app import State,Server
    s=State(offline=True)
    s.relays=[dict(country='Japan',code='JP',ip='192.0.2.18',score=100,ping=44,speed=184000000),dict(country='United States',code='US',ip='198.51.100.27',score=90,ping=78,speed=126000000),dict(country='Germany',code='DE',ip='203.0.113.42',score=80,ping=26,speed=98000000),dict(country='Poland',code='PL',ip='192.0.2.61',score=70,ping=19,speed=91000000)]
    s.feed='ready'
    server=Server(s); threading.Thread(target=server.serve_forever,daemon=True).start()
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
        page=browser.new_page(viewport={'width':440,'height':850},device_scale_factor=2)
        errors=[];page.on('pageerror',lambda e: errors.append(str(e)))
        import json,urllib.request
        req=urllib.request.Request(server.url+'api/state',headers={'X-FreeVPN':server.token})
        with urllib.request.urlopen(req) as r: fixture=json.loads(r.read())
        ui=Path(__file__).parent/'ui'
        doc=(ui/'index.html').read_text().replace('<link rel="stylesheet" href="style.css">','<style>'+(ui/'style.css').read_text()+'</style>').replace('<script src="app.js" defer></script>','')
        bridge='<script>const fixture='+json.dumps(fixture)+';window.fetch=async()=>({ok:true,json:async()=>structuredClone(fixture)});</script>'
        doc=doc.replace('</body>',bridge+'<script>'+(ui/'app.js').read_text()+'</script></body>')
        page.set_content(doc);page.wait_for_selector('.relay');page.wait_for_timeout(2000)
        page.screenshot(path='/mnt/data/freevpn-v2-vpn.png',full_page=True)
        assert page.locator('.relay').count()==4
        page.locator('#search').fill('Germany'); assert page.locator('.relay').count()==1
        page.locator('#search').fill(''); page.locator('[data-tab=watch]').click()
        page.screenshot(path='/mnt/data/freevpn-v2-password-watch.png',full_page=True)
        assert not errors,errors
        print('Browser UI smoke test passed; captured real HTML screens (offline fixture data).')
        print('body height:',page.locator('body').bounding_box()['height'])
        browser.close()
    server.shutdown()

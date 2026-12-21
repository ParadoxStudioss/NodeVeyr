"""Local synthetic NUI controller fixture; not production CEF or network qualification."""
from pathlib import Path
import json, os, re, statistics, time
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[1]
ui=root/'game/nodeveyr_admin/ui'; out=Path(os.environ.get('NV_NUI_EVIDENCE_DIR', root/'evidence/NodeVeyr/stage-17')); out.mkdir(parents=True,exist_ok=True)
html=(ui/'index.html').read_text(); html=re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]+>','',html); html=html.replace('<script src="app.js"></script>','').replace('<link rel="stylesheet" href="style.css">','').replace('src="mark.svg"','src="data:image/svg+xml;base64,'+__import__('base64').b64encode((ui/'mark.svg').read_bytes()).decode()+'"')
with sync_playwright() as pw:
    chromium=os.environ.get('NODEVEYR_BROWSER_EXECUTABLE', '/usr/bin/chromium')
    browser=pw.chromium.launch(executable_path=chromium,args=['--no-sandbox'])
    p=browser.new_page(viewport={'width':1440,'height':900},reduced_motion='reduce'); errors=[]; p.set_default_timeout(4000); p.on('pageerror',lambda e: errors.append(str(e)))
    p.set_content(html); p.add_style_tag(path=str(ui/'style.css'))
    p.evaluate('''() => {window.fixture={calls:[],timers:new Set(),delay:false,caps:{profiles:true,notes:true,moderate:true,cases:true,duty:true,gameplay:true,world:true,resources:true}};const f=fixture,si=window.setInterval,ci=window.clearInterval;window.setInterval=(...a)=>{const id=si(...a);f.timers.add(id);return id};window.clearInterval=id=>{f.timers.delete(id);ci(id)};window.fetch=async (url,opts)=>{const req=JSON.parse(opts.body);f.calls.push(req);let result={status:'observed'};if(req.op==='roster')result={status:'authorized',players:Array.from({length:2048},(_,i)=>({id:'fixture-'+i,name:'Synthetic player '+i,source:i+1})),capabilities:f.caps};if(req.op==='resources')result={status:'authorized',resources:[{name:'example',state:'started',serial:1}],operations:[],capabilities:f.caps};if(req.op==='profile'){if(f.delay)await new Promise(r=>f.resolve=r);result={status:'observed',secret:'fixture-private'}}return {json:async()=>result}}}''')
    p.add_script_tag(path=str(ui/'app.js'))
    assert p.locator('#shell').is_hidden(); assert p.evaluate('fixture.timers.size')==0
    p.evaluate("window.postMessage({type:'open',context:1},'*');window.postMessage({type:'status',data:{status:'authorized',capabilities:fixture.caps}},'*')")
    p.wait_for_function("document.querySelectorAll('#roster button').length===40")
    assert p.evaluate('fixture.timers.size')==2
    for w,h in [(360,640),(768,900),(1440,900)]:
        p.set_viewport_size({'width':w,'height':h}); p.wait_for_timeout(100)
        box=p.locator('#shell').bounding_box(); assert box['x']>=-1 and box['x']+box['width']<=w+1 and box['y']+box['height']<=h+1,box
        p.screenshot(path=str(out/f'nui-{w}.png')); print(f'{w}x{h}: shell {box}, roster rendered 40')
    # Accessible names and preferred target dimensions in the actual static NUI.
    audit=p.evaluate("""() => [...document.querySelectorAll('button,input,select')].filter(e=>e.getClientRects().length&&!e.disabled).map(e=>({tag:e.tagName,id:e.id,name:(e.getAttribute('aria-label')||e.innerText||[...(e.labels||[])].map(l=>l.innerText).join(' ')).trim(),height:e.getBoundingClientRect().height}))""")
    unnamed=[e for e in audit if not e['name']]; assert not unnamed,unnamed
    assert all(e['height']>=43.5 for e in audit if e['tag']=='BUTTON'),audit
    print(f'Visible named controls: {len(audit)}; enabled buttons meet 44px target height.')
    # 720 CSS px corresponds to a 1440px viewport at 200% page zoom; not browser zoom certification.
    p.set_viewport_size({'width':720,'height':450}); p.wait_for_timeout(100)
    box=p.locator('#shell').bounding_box(); assert box['x']>=-1 and box['x']+box['width']<=721 and box['y']+box['height']<=451,box
    assert p.evaluate("getComputedStyle(document.querySelector('#shell')).animationName")=='none'
    p.set_viewport_size({'width':1440,'height':900}); p.wait_for_timeout(100)
    print('720x450 CSS-pixel reflow and OS reduced-motion style passed.')
    samples=p.evaluate('''() => Array.from({length:30},(_,i)=>{const s=document.getElementById('search'),start=performance.now();s.value=String(i);s.dispatchEvent(new Event('input'));return performance.now()-start})'''); print(f'Fixture filter synchronous p95: {sorted(samples)[28]:.3f} ms (30 samples, not paint latency)')
    p.locator('#search').fill('2047'); p.locator('#roster button').first.click(); assert p.evaluate('document.activeElement.id')=='selection'
    p.evaluate('fixture.delay=true'); p.locator('#execute').click(); p.wait_for_function('typeof fixture.resolve==="function"')
    p.evaluate("window.postMessage({type:'capabilities',data:{...fixture.caps,profiles:false}},'*')")
    p.wait_for_function("document.getElementById('shell').hidden"); p.evaluate('fixture.resolve()'); p.wait_for_timeout(100)
    assert p.locator('#profile').inner_text()==''; assert p.evaluate('fixture.timers.size')==0
    p.evaluate("window.postMessage({type:'open',context:2},'*');window.postMessage({type:'status',data:{status:'authorized',capabilities:fixture.caps}},'*')")
    p.wait_for_function("document.querySelectorAll('#roster button').length===40")
    p.locator('#close').focus(); p.keyboard.press('Shift+Tab'); assert p.evaluate('document.activeElement.id')=='motion' or p.evaluate('document.activeElement.closest("#shell")!==null')
    p.keyboard.press('Escape'); p.wait_for_function("document.getElementById('shell').hidden"); assert p.evaluate('fixture.timers.size')==0
    assert not errors,errors
    print('PASS: closed/active timer lifecycle, 2048 roster / 40 rendered, safe-zone bounds, selection focus, delayed profile revocation, Escape, reduced motion fixture.')
    browser.close()

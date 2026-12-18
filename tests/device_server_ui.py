#!/usr/bin/env python3
"""Browser regression for a slow server assignment and out-of-order polling.

Run with CHROME_BIN=/path/to/chrome python3 tests/device_server_ui.py.
Uses a temporary isolated profile, production JS and mocked HTTP responses.
"""
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / 'panel.py').read_text()
page = source.split('const deviceServer =', 1)[1]
start = source.rfind('const pendingServers =', 0, source.index('const deviceServer ='))
selection = (source[start:source.index('const devDetail =', start)] if start >= 0 else
             'const deviceServer =' + page.split('const devDetail =', 1)[0])
loading = source.split('const load = m =>', 1)[1].split('const setName =', 1)[0]
loading = 'let loadSequence = 0;\nconst load = m =>' + loading
# Translations are fixed strings; avoid importing/running gateway code here.
translations = {
    'serverLabel': 'Server', 'serverAuto': 'Automatic', 'serverHint': 'Pinned',
    'serverAutoPool': 'Nodes in the automatic pool: {n}',
    'serverMissing': 'Unavailable', 'vpnBusy': 'Saving', 'vpnErrStart': 'Save failed',
}
setup = r'''
let S, month=null, csrf='', saved=null, finishSave, deferredRead=null;
const T=TRANSLATIONS;
const options=[{id:'p:a',profile:'p',node:'a',name:'A',provider:'Test'},
               {id:'p:b',profile:'p',node:'b',name:'B',provider:'Test'},
               {id:'auto:c',profile:'auto',node:'c',name:'<C>',provider:'АВТО "2"'},
               {id:'auto:c',profile:'auto',node:'c',name:'duplicate',provider:'АВТО "2"'}];
const assigned=id=>id?{profile:'p',node:id,name:id.toUpperCase()}:null;
const state=()=>({devices:[{ip:'192.168.1.50',server:saved}],servers:options});
const esc=s=>String(s||'').replace(/[<&">]/g,c=>({'<':'&lt;','&':'&amp;','"':'&quot;','>':'&gt;'}[c]));
const hideUndo=()=>{},stale=()=>{},alert=()=>{};
const draw=()=>{box.innerHTML=deviceServer(S.devices[0]);};
const fetch=()=>{
 const snapshot=state();
 if(deferredRead){const queue=deferredRead;deferredRead=null;return new Promise(resolve=>queue.resolve=()=>resolve({status:200,json:()=>Promise.resolve(snapshot)}));}
 return Promise.resolve({status:200,json:()=>Promise.resolve(snapshot)});
};
const mutate=(url,method,body)=>new Promise(resolve=>{
 finishSave=ok=>{if(ok)saved=assigned(body.server.split(':')[1]);resolve({ok,text:()=>Promise.resolve('failed')});};
});
const tick=()=>new Promise(resolve=>setTimeout(resolve,0));
const assert=(ok,message)=>{if(!ok)throw new Error(message);};
const value=()=>box.querySelector('select').value;
const choose=id=>{const el=box.querySelector('select');el.value=id;el.dispatchEvent(new Event('change'));};
'''.replace('TRANSLATIONS', json.dumps(translations))
tests = r'''
(async()=>{
 S=state();draw();
 assert(value()===''&&box.textContent.includes('automatic pool: 3'),'automatic group count is wrong');
 const groups=[...box.querySelectorAll('optgroup')];
 assert(groups.length===2&&groups[1].label==='АВТО "2"','group names were not separated');
 assert(groups[1].children.length===1&&groups[1].children[0].textContent==='<C>',
        'choices should be escaped and duplicate targets should be omitted');
 assert(!deviceServer({...S.devices[0],vpn:false}).includes('automatic pool'),'bypass claims to use the pool');
 choose('p:a');
 await load();
 assert(value()==='p:a','slow save reverted the picker to Automatic');
 assert(box.querySelector('select').disabled,'picker must stay disabled while saving');
 finishSave(true);await tick();await tick();
 assert(value()==='p:a'&&!box.querySelector('select').disabled,'successful save was not retained');
 choose('p:b');await load();
 assert(value()==='p:b','poll overwrote a pending replacement');
 finishSave(false);await tick();await tick();
 assert(value()==='p:a','failed save must restore the confirmed server');
 choose('');await load();
 assert(value()==='','pending Automatic selection was overwritten');
 finishSave(true);await tick();await tick();
 assert(value()===''&&!box.querySelector('select').disabled,'clearing assignment failed');
 const old={};deferredRead=old;const staleRequest=load();
 saved=assigned('b');await load();
 old.resolve();await staleRequest;
 assert(value()==='p:b','a late older response overwrote the newer state');
 result.textContent=JSON.stringify({ok:true,cases:5});
})().catch(e=>result.textContent=JSON.stringify({ok:false,error:e.message}));
'''
browser = os.environ.get('CHROME_BIN') or shutil.which('google-chrome') or shutil.which('chromium')
if not browser:
    candidate = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
    browser = candidate if Path(candidate).exists() else None
if not browser:
    raise SystemExit('Set CHROME_BIN to a Chrome/Chromium executable.')
with tempfile.TemporaryDirectory(prefix='gwacl-ui-test-') as td:
    fixture = Path(td, 'test.html')
    fixture.write_text('<div id=box></div><pre id=result>waiting</pre><script>' +
                       setup + selection + loading + tests + '</script>')
    run = subprocess.run([browser, '--headless', '--no-first-run', '--disable-gpu',
                          '--user-data-dir=' + str(Path(td, 'profile')), '--dump-dom',
                          '--virtual-time-budget=5000', fixture.as_uri()],
                         capture_output=True, text=True, timeout=30)
    match = re.search(r'<pre id="result">(.*?)</pre>', run.stdout, re.S)
    if not match:
        raise SystemExit('Browser did not return a test result: ' + run.stderr[-1000:])
    answer = json.loads(html.unescape(match.group(1)))
    if not answer.get('ok'):
        raise SystemExit('FAIL: ' + answer.get('error', 'no result'))
    print(f'device server browser regression ok ({answer["cases"]} cases)')

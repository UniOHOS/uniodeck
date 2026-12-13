// Run against the browser bundle with node tests/selection.mjs /path/to/app.mjs.
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { JSDOM } from 'jsdom';
const { window: w } = new JSDOM('<body/>', { url: 'http://127.0.0.1:1337/', pretendToBeVisual: true });
for (const k of ['window','document','HTMLElement','HTMLCanvasElement','HTMLVideoElement','Node','Event',
  'EventTarget','CustomEvent','localStorage','requestAnimationFrame','cancelAnimationFrame','getComputedStyle',
  'location','history','navigator']) Object.defineProperty(globalThis, k, {value:w[k], configurable:true});
w.HTMLCanvasElement.prototype.getContext = () => null;
globalThis.ResizeObserver = class { observe(){} disconnect(){} };
w.__UNIODECK_BOOTSTRAP__ = {baseUrl:'http://127.0.0.1:1337',token:'a'.repeat(64),callerSessionId:'test:ui',role:'control'};
let sockets;
globalThis.WebSocket = class extends w.EventTarget {
  constructor(url) { super(); this.url=url; sockets.push(this); }
  close() { this.closed=true; }
  send() { this.sent=true; }
  push(data) { this.dispatchEvent(new w.MessageEvent('message',{data:JSON.stringify(data)})); }
};
const { UnioDeckApp } = await import(pathToFileURL(process.argv[2]).href);
const gate = 'STANDALONE_IDLE';
const device = device_id => ({device_id, alias:device_id, adapter:'portable', substate:'HMOS_ONLINE',
  transport:'usb', lease_state:gate, simulated:true});
const auth = {type:'auth_ok',gate_state:gate};
const tick = async () => { for (let i=0; i<8; i++) await new Promise(r=>setImmediate(r)); };
const run = {
  "avc_delta": 0,
  "build_tag": "build-local-check",
  "capture": {
    "end": 1797056624488,
    "plan": [
      [
        "sleep",
        "settle",
        {
          "duration_ms": "25"
        }
      ],
      [
        "assert_telemetry",
        "check_battery",
        {
          "min_soc_pct": "1"
        }
      ]
    ],
    "samples": {
      "battery_mv": [
        4065000,
        1797056624462,
        361,
        0
      ],
      "soc_pct": [
        85000,
        1797056624462,
        361,
        0
      ]
    },
    "source": "battery-model-in-run-v1",
    "stage": [
      0,
      "REGRESSION_START",
      "REGRESSION_DONE",
      26
    ],
    "start": 1797056624462
  },
  "complete": true,
  "crash_delta": 0,
  "failed": 0,
  "metric_count": 2,
  "ok": true,
  "passed": 2,
  "recovery": "not_required",
  "simulated": true,
  "skipped": 0,
  "stage_count": 1,
  "status": "pass",
  "steps": [
    {
      "action": "sleep",
      "detail": "slept 25 ms",
      "elapsed_ms": 26,
      "index": 0,
      "name": "settle",
      "ok": true,
      "skipped": false
    },
    {
      "action": "assert_telemetry",
      "detail": "telemetry ok soc=85% mv=4065 bri=0 dpms=false selinux=Permissive",
      "elapsed_ms": 0,
      "index": 1,
      "name": "check_battery",
      "ok": true,
      "skipped": false
    }
  ],
  "suite_name": "sim/inline_suite.yaml/547e8ca0b9f890c1b675a9f110edffe871c33911713ddb58cf6511f19724233c3c0a713fbad047b80550504dbd5ee472b0024976819acb8400bf31aa6ce4c6d4"
};
import { createHash } from 'node:crypto';
function receipt(id, batch, patch={}) {
  const v = {...run, report_path:'sample.json', device_id:id, run_id:batch, ...patch};
  const keys = 'device_id build_tag suite_name run_id status complete recovery passed failed skipped crash_delta avc_delta simulated steps stage_count metric_count capture'.split(' ');
  // Fixture objects already use lexicographic field order.
  v.result_sha256 = createHash('sha256').update(JSON.stringify(keys.map(k => v[k]))).digest('hex');
  return v;
}
async function settled(button) {
  for (let i=0; i<100 && button.disabled; i++) await new Promise(r=>setTimeout(r,1));
  assert(!button.disabled);
}
const held = {state:'held_by_other',holder_id:'ALPHA'};
const evidence = {
  implicit: v => delete v.ok,
  explicitFailure: v => { v.ok = false; },
  noDigest: v => delete v.result_sha256,
  wrongBatch: v => { v.run_id = 'stale'; },
  pending: v => Object.assign(v, receipt('A','batch-0',{recovery:'pending'})),
  incomplete: v => Object.assign(v, receipt('A','batch-0',{metric_count:1})),
  reported: v => { v.reported_ok = true; },
};
const headers = ['open401','empty401','broken401','open400','back-open401'];
const errors=[];
for (const mode of ['match','missing','wrong','tag','error','reset','late','late-error','late-finally',
                    'denied','late-denied','back-denied','again','refresh','second','auth','parse','partial','switch','malformed','lost',...Object.keys(evidence),...headers]) {
  sockets=[];
  const requests=[];
  let release;
  const pending=new Promise(r=>{release=r;});
  globalThis.fetch=async (url,opt)=>{
    const id=url.includes('/B/')?'B':'A';
    if(url.endsWith('/health')) return Response.json({ok:true,profile:'offline-simulation-v2'});
    if(url.endsWith('/devices')) return Response.json({devices:[device('A'),device('B')]});
    if(url.endsWith('/status')) return Response.json({device:device(id),device_id:id,live_read:false,simulated:true});
    if(url.endsWith('/takeover')) {
      if(mode==='switch'&&id==='B') await pending;
      return Response.json({device_id:id,live_read:false,gate_state:gate,external_lease:{state:'unlocked'}});
    }
    if(url.endsWith('/regression')) return new Promise((resolve,reject)=>{
      assert.equal(opt.method,'POST');
      assert.equal(JSON.parse(opt.body).build_tag,'build-local-check');
      const n=requests.length;
      requests.push({id,respond:resolve,fail:()=>reject(new Error('late failure')),deny:()=>resolve(Response.json({}, {status:401})),finish:(patch={})=>
        {
          const v = receipt(id,'batch-'+n,patch);
          evidence[mode]?.(v);
          resolve(Response.json(v));
        }});
    });
    return Response.json({entries:[]});
  };
  const root=document.createElement('div');document.body.appendChild(root);
  const app=new UnioDeckApp(root);
  try {
    await app.start();app.activateTab('regression');
    const button=root.querySelector('[data-action="run-regression"]');
    if (mode === 'match') {
      for (const id of ['A\x80B','A\x9fB',' A']) {
        await assert.rejects(app.client.runRegression(id,{build_tag:'v'}),/target/);
      }
      assert.equal(requests.length,0);
      app.regressionLifecyclePanel.buildTagInputEl.value='\x85 build-local-check ';
    }
    const badge=()=>root.querySelector('.verdict-pass');
    const pill=()=>root.querySelector('.external-lease-pill')?.dataset.leaseState;
    const change=id=>{
      const select=root.querySelector('.device-select');
      select.value=id;select.dispatchEvent(new w.Event('change'));
    };
    if(['auth','parse','partial','switch','malformed'].includes(mode)){
      const lease=mode==='parse'?{state:'parse_error_fail_closed'}:mode==='malformed'?{state:'bad'}:held;
      sockets[0].push({...auth,external_lease:lease});
      if(mode==='malformed') {
        assert(!app.stream&&!app.activeDeviceId&&!root.children.length);
      } else if(mode==='parse') assert.equal(pill(),'PARSE_ERROR');
      else if(mode==='auth') assert.equal(pill(),'HELD_BY_OTHER');
      else {
        sockets[0].push({type:'lease_gate',external_lease:held});
        sockets[0].push({type:'takeover',gate_state:'AI_ACTIVE'});
        assert.equal(pill(),'HELD_BY_OTHER');assert.equal(app.takeoverBanner.state,'AI_ACTIVE');
        if(mode==='switch') {
          change('B');
          assert.equal(app.activeDeviceId,'B');assert(!app.stream);
          assert(!root.textContent.includes('ALPHA'));assert.equal(app.takeoverBanner.state,null);
          assert.equal(root.querySelector('.takeover-banner').dataset.gateState,'UNKNOWN');
          assert(button.disabled);assert(!app.takeoverBanner.inputAllowed);
          release();await tick();
          assert.equal(pill(),'UNCLAIMED');assert(app.stream);assert(!button.disabled);
        }
      }
    } else {
      sockets[0].push(auth);button.click();await tick();assert.equal(requests[0].id,'A');
      if (headers.includes(mode)) {
        const panel=app.regressionLifecyclePanel;
        const stale=mode==='back-open401';
        const badRequest=mode==='open400';
        let close;
        const stream=new ReadableStream({start(controller){close=()=>controller.close();}});
        const body=mode==='empty401'?null:mode==='broken401'?'{':stream;
        const response=new Response(body,{status:badRequest?400:401});
        if(stale){
          change('B');await tick();change('A');await tick();sockets.at(-1).push(auth);
          button.click();await tick();assert.equal(requests[1].id,'A');
        }
        requests[0].respond(response);
        await tick(); // Body remains open until after the state assertions.
        try {
          if(stale||badRequest){
            assert.equal(app.activeDeviceId,'A');
            assert(app.client&&app.config&&app.stream&&app.reconnectTimer);
            assert(app.takeoverBanner.inputAllowed&&root.children.length);
            assert(panel.regressionBusy&&button.disabled&&!badge());
          } else {
            assert(!app.client&&!app.config&&!app.activeDeviceId&&!app.stream&&!app.reconnectTimer);
            assert(!app.takeoverBanner.inputAllowed&&sockets[0].closed&&!root.children.length);
            assert(!panel.regressionBusy&&!panel.lastRegressionResult&&button.disabled);
          }
        } finally { close(); }
        await tick();
        if(stale){
          assert(panel.regressionBusy&&button.disabled);
          requests[1].finish();await settled(button);assert(badge());
        } else if(badRequest){
          assert(!panel.regressionBusy&&!button.disabled&&!badge()&&app.stream);
          assert.equal(panel.regStatusState.kind,'failed');
        } else {
          sockets[0].push(auth);await tick();button.click();await tick();
          assert(!app.client&&!app.stream&&!root.children.length&&requests.length===1);
        }
      } else if (mode in evidence) {
        requests[0].finish();await settled(button);
        assert.equal(!!badge(),mode==='implicit');
        const panel=app.regressionLifecyclePanel;
        const label=panel.regressionResultEl.querySelector('.verdict-badge').textContent;
        assert(panel.regressionStatusEl.textContent.includes('('+label+')'));
      } else if(['match','wrong','tag','missing','error'].includes(mode)) {
        requests[0].finish(({wrong:{device_id:'B'},tag:{build_tag:'other'},
          missing:{device_id:undefined},error:{error:'invalid'}})[mode]);
        await settled(button);assert.equal(!!badge(),mode==='match');
      } else if(mode==='denied') {
        requests[0].finish();await settled(button);assert(badge());button.click();await tick();
        requests[1].deny();await tick();assert(!app.client&&!root.children.length,"POST must revoke before late auth");sockets[0].push(auth);await tick();button.click();await tick();
        assert(!app.activeDeviceId&&!app.client&&!app.stream&&!app.reconnectTimer&&sockets[0].closed);
        assert(!app.takeoverBanner.inputAllowed&&button.disabled&&!root.children.length);
        assert(!app.regressionLifecyclePanel.lastRegressionResult&&requests.length===2);
      } else if(mode==='lost') {
        sockets[0].push({type:'auth_error'});requests[0].finish();await tick();
        assert(!app.stream&&!root.children.length);assert(!app.regressionLifecyclePanel.lastRegressionResult);
      } else if(mode==='second') {
        requests[0].finish();await settled(button);assert(badge());button.click();
        assert(!badge());requests[1].fail();await tick();assert(!badge());
      } else {
        if(mode==='reset'){requests[0].finish();await settled(button);assert(badge());}
        if(mode==='refresh') await app.refreshDevices();
        else {change('B');assert(!badge());await tick();}
        if(mode==='again'||mode==='back-denied'){change('A');await tick();}
        assert(!button.disabled);assert(!root.textContent.includes('batch-0'));
        if(mode!=='reset'){
          button.click();await tick();assert.equal(requests[1].id,app.activeDeviceId);
          if(mode!=='late-finally'){requests[1].finish();await settled(button);assert(badge());}
          if(mode.endsWith('-denied')) requests[0].deny();else if(mode==='late-error') requests[0].fail();else requests[0].finish();
          await tick();assert(!root.textContent.includes('late failure'));assert(!root.textContent.includes('batch-0'));
          if(mode==='late-finally'){assert(button.disabled);requests[1].finish();await settled(button);}
          assert(root.textContent.includes('batch-1'));assert(!button.disabled);
        }
      }
    }
    console.log(mode,'OK');
  } catch(e){errors.push(mode);console.log(mode,'FAIL',e.message);}
  finally{release();app.dispose();root.remove();}
}
w.close();assert.deepEqual(errors,[]);

// Run against the browser bundle with node tests/snapshot_isolation.mjs /path/to/app.mjs.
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
let failed=0;
for (const mode of ['missing','duplicate','bad-id','bad-state','list-error','list-live','nested-live','wrong-gate',
  'wrong-telemetry','wrong-inner','lease-copy','bad-lease','takeover-copy','late-refresh','late-selection',
  'late-frame','late-callback','switch-empty','explicit','late-invalid','partial','double-auth','auth-revoked','early-status','health-error',
  'same-telemetry','different-telemetry','late-status','late-takeover','explicit-change']) {
  sockets=[];
  let inject=false, release, entered;
  const waiting=new Promise(r=>{entered=r;});
  const block=new Promise(r=>{release=r;});
  globalThis.fetch=async url=>{
    const id=url.includes('/B/')?'B':'A';
    if(inject && mode==='health-error' && url.endsWith('/health')) return Response.json({ok:true,error:'invalid',profile:'offline-simulation-v2'});
    if(url.endsWith('/health')) return Response.json({ok:true,profile:'offline-simulation-v2'});
    if(url.endsWith('/devices')) {
      const devices=[device('A'),device('B')];
      if(inject) {
        if(mode==='missing') devices.shift();
        if(mode==='duplicate') devices.push(device('A'));
        if(mode==='bad-id') devices[1].device_id=' ';
        if(mode==='bad-state') devices[1].lease_state='BAD';
        if(mode==='list-error') return Response.json({devices,error:'denied'});
        if(mode==='list-live') return Response.json({devices,live_read:true});
        if(mode==='late-refresh'||mode==='late-selection') {entered();await block;}
        if(mode==='late-invalid') return Response.json({devices:[]});
      }
      return Response.json({devices});
    }
    if(inject && ((mode==='late-status' && url.endsWith('/A/status')) ||
       (mode==='late-takeover' && url.endsWith('/A/takeover')))) {entered();await block;}
    if(url.endsWith('/status')) return Response.json({device:device(id),device_id:id,live_read:false,simulated:true});
    if(url.endsWith('/takeover')) return Response.json({device_id:id,live_read:false,gate_state:gate,external_lease:{state:'unlocked'}});
    return Response.json({entries:[]});
  };
  const root=document.createElement('div');document.body.appendChild(root);
  const app=new UnioDeckApp(root);
  try {
    await app.start();
    const first=app.stream;
    if(mode==='switch-empty') app.telemetryPanel.update({soc_pct:88,temp_decidegc:320,battery_mv:4300,primary_dpms_on:true,current_ua:0,fps_x10_primary:600,fps_x10_secondary:0,dropped_frames_total:0});
    assert.equal(app.activeDeviceId,'A');
    if(mode!=='early-status') sockets[0].push(auth);
    inject=true;
    const frame={type:'device_status',device:device('A')};
    const telemetry={soc_pct:88,temp_decidegc:320,battery_mv:4300,primary_dpms_on:true,current_ua:0,
      fps_x10_primary:600,fps_x10_secondary:0,dropped_frames_total:0};
    if(mode==='explicit-change') {
      const select=root.querySelector('.device-select');
      select.value='B';select.dispatchEvent(new w.Event('change'));
      for(let i=0;i<10&&!app.stream;i++) await new Promise(r=>setImmediate(r));
      assert.equal(app.activeDeviceId,'B');assert(sockets[0].closed);assert(sockets[1].url.endsWith('/B'));
    } else if(mode==='late-status'||mode==='late-takeover') {
      const old=app.refreshDevices();await waiting;
      await app.selectDevice('B',device('B'));release();await old;
      assert.equal(app.activeDeviceId,'B');assert.equal(sockets.length,2);
    } else if(mode==='same-telemetry') {
      sockets[0].push({...frame,telemetry,device:{...device('A'),telemetry:{...telemetry}}});
      assert(app.stream);assert.equal(app.telemetryPanel.latest.soc_pct,88);
    } else if(mode==='late-refresh'||mode==='late-selection') {
      const old=app.refreshDevices();
      await waiting;inject=false;
      if(mode==='late-selection') await app.selectDevice('B',device('B'));
      else await app.refreshDevices();
      release();await old;
      assert.equal(sockets.length,2);
      assert.equal(app.activeDeviceId,mode==='late-selection'?'B':'A');
    } else if(['switch-empty','explicit','late-callback','late-frame'].includes(mode)) {
      await app.selectDevice('B',device('B'));
      const current=app.stream;
      if(mode==='late-callback') first.callbacks.onTakeoverChange({gate_state:'HUMAN_OWNED'});
      if(mode==='late-frame') {
        sockets[0].dispatchEvent(new w.Event('open'));
        sockets[0].push({...frame,device:device('OTHER')});
        assert(!sockets[0].sent);
      }
      assert.equal(app.activeDeviceId,'B');assert.equal(app.stream,current);
      assert.equal(app.takeoverBanner.state,gate);assert(sockets[0].closed);
      assert(sockets[1].url.endsWith('/B'));
      if(mode==='switch-empty') assert.equal(app.telemetryPanel.latest,null);
    } else if(mode==='partial') {
      sockets[0].push({type:'lease_gate',gate_state:'AI_ACTIVE'});
      assert.equal(app.takeoverBanner.state,'AI_ACTIVE');assert(app.stream);
    } else {
      const frames={
        'double-auth':auth,
        'auth-revoked':{type:'auth_error',code:'401'},
        'early-status':frame,
        'different-telemetry':{...frame,telemetry,device:{...device('A'),telemetry:{...telemetry,soc_pct:44}}},
        'nested-live':{...frame,device:{...device('A'),live_read:true}},
        'wrong-gate':{...frame,gate_state:'HUMAN_OWNED'},
        'wrong-telemetry':{type:'telemetry',device_id:'B',telemetry:{soc_pct:88}},
        'wrong-inner':{...frame,telemetry:{device_id:'B',soc_pct:88}},
        'lease-copy':{...frame,lease_state:'AI_ACTIVE'},
        'bad-lease':{...frame,external_lease:{}},
        'takeover-copy':{type:'takeover',device:device('A'),gate_state:'AI_ACTIVE'},
      };
      if(mode in frames) sockets[0].push(frames[mode]);
      else await app.refreshDevices();
      if(mode==='late-invalid') {
        inject=false;await app.refreshDevices();sockets[0].push(auth);
        first.callbacks.onDeviceStatus(device('A'));
      }
      assert(!app.client&&!app.stream&&!app.activeDeviceId&&!app.reconnectTimer);
      assert(sockets[0].closed&&sockets.length===1);
      assert.equal(root.childElementCount,0);assert.equal(app.deviceBar.devices.length,0);
    }
    console.log(mode,'OK');
  } catch(err) { failed++;console.log(mode,'FAIL',String(err).slice(0,110)); }
  finally {release();app.dispose();root.remove();}
}
w.close();
assert.equal(failed,0);

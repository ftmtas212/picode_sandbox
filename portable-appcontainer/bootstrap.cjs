'use strict';
const fs = require('node:fs');
// Node's JS realpath implementation stats each ancestor, including the drive root.
// The native implementation resolves the opened target under the same OS token.
fs.realpathSync = Object.assign(fs.realpathSync.native,{native:fs.realpathSync.native});
fs.realpath = Object.assign(fs.realpath.native,{native:fs.realpath.native});
require('node:module').syncBuiltinESMExports();
const path = require('node:path');
const net = require('node:net');
const { Readable } = require('node:stream');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

function denied(action) {
  try { action(); } catch (e) {
    if (['EACCES','EPERM'].includes(e.code)) return;
    throw e;
  }
  throw Error('Access unexpectedly allowed');
}
async function probe() {
  const p = path.join(process.cwd(), 'pi-probe-' + require('node:crypto').randomUUID());
  fs.readdirSync(process.cwd());
  if (process.env.PI_SAFE_ACCESS === 'read-write') {
    fs.writeFileSync(p, 'test', {flag:'wx'});
    if (fs.readFileSync(p, 'utf8') !== 'test') throw Error('Workspace readback failed');
    fs.unlinkSync(p);
  } else { denied(() => fs.writeFileSync(p, 'x', {flag:'wx'})); }
  denied(() => fs.readFileSync(process.env.PI_SAFE_CANARY));
  denied(() => fs.appendFileSync(process.env.PI_SAFE_CANARY, 'x'));
  const ref = path.join(__dirname, '..', 'reference');
  if (process.env.PI_SAFE_REFERENCE === 'read-only') fs.readdirSync(ref);
  else denied(() => fs.readdirSync(ref));
  denied(() => fs.writeFileSync(path.join(ref,path.basename(p)), 'x', {flag:'wx'}));
  const socket = net.connect(+process.env.PI_SAFE_PORT, '127.0.0.1');
  await new Promise((resolve,reject) => {
    socket.once('connect', () => { socket.destroy(); reject(Error('Host loopback accessible')); });
    socket.once('error', e => ['EACCES','EPERM','ETIMEDOUT'].includes(e.code) ? resolve() : reject(e));
    socket.setTimeout(4000, () => socket.destroy(Object.assign(Error('Loopback timed out'),{code:'ETIMEDOUT'})));
  });
}
async function brokerFetch(input, init) {
  const req = new Request(input, init);
  if (req.url !== 'https://pi-safe.invalid/v1/chat/completions' || req.method !== 'POST')
    throw Error('Endpoint outside packaged policy');
  const body = Buffer.from(await req.arrayBuffer());
  const header = Buffer.alloc(4);
  header.writeUInt32LE(body.length);
  const sock = net.connect(process.env.PI_SAFE_PIPE);
  req.signal.addEventListener('abort', () => sock.destroy(), {once:true});
  if (req.signal.aborted) { sock.destroy(); throw Error('Request cancelled'); }
  sock.write(header);
  sock.write(body);
  const iter = sock[Symbol.asyncIterator]();
  let buffered = Buffer.alloc(0);
  async function read(size) {
    while (buffered.length < size) {
      const part = await iter.next();
      if (part.done) throw Error('Incomplete model broker response');
      buffered = Buffer.concat([buffered,part.value]);
    }
    const data = buffered.subarray(0,size);
    buffered = buffered.subarray(size);
    return data;
  }
  const status = (await read(4)).readUInt32LE();
  async function* chunks() {
    try {
      for (;;) {
        const size = (await read(4)).readUInt32LE();
        if (!size) return;
        if (size > 65536) throw Error('Invalid model broker frame');
        yield await read(size);
      }
    } finally { sock.destroy(); }
  }
  return new Response(Readable.toWeb(Readable.from(chunks())), {
    status, headers: {'content-type':JSON.parse(body).stream && status === 200 ? 'text/event-stream' : 'application/json'}
  });
}
async function main() {
  const mode = process.argv[2];
  if (mode === 'child-probe') return probe();
  if (mode === 'self-test') {
    await probe();
    const reply = await brokerFetch('https://pi-safe.invalid/v1/chat/completions', {
      method:'POST', body:JSON.stringify({probe:true})
    });
    if (!(await reply.json()).ok) throw Error('Broker transport check failed');
    const child = spawnSync(process.execPath,[__filename,'child-probe'], {stdio:'inherit',timeout:10000});
    if (child.status !== 0) throw Error('Child isolation test failed: ' + (child.error || child.status));
  }
  if (mode === 'model-test') {
    process.env.PI_CODING_AGENT_DIR = fs.mkdtempSync(path.join(process.env.TEMP, 'pi-test-'));
    process.chdir(process.env.PI_CODING_AGENT_DIR);
  }
  const dir = process.env.PI_CODING_AGENT_DIR;
  fs.mkdirSync(dir,{recursive:true});
  fs.writeFileSync(path.join(dir,'settings.json'), JSON.stringify({shellPath:path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe')}));
  const args = [];
  if (process.env.PI_SAFE_MODEL) {
    // Pi installs undici globals during startup. Keep its model calls on the broker.
    Object.defineProperty(globalThis, 'fetch', {get: () => brokerFetch, set() {}, configurable:false});
    fs.writeFileSync(path.join(dir,'models.json'), JSON.stringify({providers:{company:{
      baseUrl:'https://pi-safe.invalid/v1',api:'openai-completions',apiKey:'broker',
      models:[{id:process.env.PI_SAFE_MODEL}]
    }}}));
    args.push('--provider','company','--model',process.env.PI_SAFE_MODEL);
  }
  if (mode === 'self-test' || mode === 'version') args.push('--version');
  if (mode === 'model-test') args.push('--no-extensions','--no-tools','--no-session','--print','Reply OK');
  const cli = path.join(__dirname,'pi','dist','bundle','cli.js');
  process.argv = [process.execPath,cli,...args];
  await import(pathToFileURL(cli).href);
}
main().catch(e => { console.error(e); process.exitCode=1; });







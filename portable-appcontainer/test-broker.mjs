import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const temp = fs.mkdtempSync(path.join(os.tmpdir(),'pi-broker-test-'));
const raw = '{"model":"test", "messages":[],"number":123456789012345678901234567890,"text":"\\u4e2d"}';
const bodies = [];
let requestStarted, upstreamClosed;
const pending = new Promise(resolve => { requestStarted = resolve; });
const cancelled = new Promise(resolve => { upstreamClosed = resolve; });
const upstream = http.createServer(async (req,res) => {
  const bytes = [];
  for await (const chunk of req) bytes.push(chunk);
  const body = Buffer.concat(bytes).toString('utf8');
  bodies.push(body);
  if (body.includes('"stall":true')) {
    res.once('close',upstreamClosed);
    requestStarted();
    return;
  }
  res.writeHead(429,{'Content-Type':'application/json','Retry-After':'7','x-request-id':'fixture'});
  res.end('{"message":"fixture"}');
});
let host;
function send(address,body) {
  const sock = net.connect(address);
  const bytes = Buffer.from(body);
  const length = Buffer.alloc(4);
  length.writeUInt32LE(bytes.length);
  sock.write(Buffer.concat([length,bytes]));
  return sock;
}
async function receive(sock) {
  let data = Buffer.alloc(0);
  try {
    for await (const chunk of sock) {
      data = Buffer.concat([data,chunk]);
      if (data.length<8) continue;
      const end = 8 + data.readUInt32LE(4);
      if (data.length<end) continue;
      const parts=[];
      let offset=end;
      while (offset+4<=data.length) {
        const size=data.readUInt32LE(offset); offset+=4;
        if (size===0) return {
          status:data.readUInt32LE(),headers:JSON.parse(data.subarray(8,end)),body:Buffer.concat(parts).toString()
        };
        if (offset+size>data.length) break;
        parts.push(data.subarray(offset,offset+size)); offset+=size;
      }
    }
    throw Error('Incomplete broker response');
  } finally { sock.destroy(); }
}
async function within(promise,ms,label) {
  let timer;
  try {
    return await Promise.race([promise,new Promise((_,reject) => {
      timer=setTimeout(() => reject(Error(label+' timed out')),ms);
    })]);
  } finally {clearTimeout(timer);}
}
try {
  const source=path.join(temp,'Host.cs'), exe=path.join(temp,'Host.exe');
  fs.writeFileSync(source,[
    'using System; using System.Security.Principal;',
    'class Host { static void Main(string[] a) {',
    'using(var b=new Broker(WindowsIdentity.GetCurrent().User,a[0],"test",null)) {',
    'Console.WriteLine(b.Address); Console.ReadLine(); } } }'
  ].join('\n'));
  execFileSync(path.join(process.env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe'),
    ['/nologo','/r:System.Web.Extensions.dll','/out:'+exe,source,path.join(root,'Broker.cs'),path.join(root,'ModelJson.cs')]);
  upstream.listen(0,'127.0.0.1');
  await once(upstream,'listening');
  host=spawn(exe,['http://127.0.0.1:'+upstream.address().port+'/fixture'],{stdio:['pipe','pipe','inherit']});
  const lines=createInterface({input:host.stdout});
  const [address]=await within(once(lines,'line'),5000,'startup');
  const stalled=send(address,'{"model":"test","stall":true}');
  await within(pending,10000,'upstream request');
  const replies=await within(Promise.all([1,2,3].map(()=>receive(send(address,raw)))),10000,'parallel requests');
  for (const reply of replies) {
    assert.equal(reply.status,429); assert.equal(reply.headers['retry-after'],'7');
    assert.equal(reply.headers['x-request-id'],'fixture'); assert.equal(reply.headers['content-type'],'application/json');
    assert.equal(reply.body,'{"message":"fixture"}');
  }
  assert.equal(bodies.filter(b=>b===raw).length,3);
  stalled.destroy();
  await within(cancelled,5000,'upstream cancellation');
  for (const invalid of ['{"model":"other"}','{"model":"test","\\u006dodel":"test"}','{"model":"test"} trailing']) {
    assert.equal((await receive(send(address,invalid))).status,400);
  }
  assert.equal(bodies.length,4);
  console.log('PASS byte-preserving forwarding, model validation, concurrent traffic, cancellation and retry headers');
} finally {
  if(host && host.exitCode===null) {
    const done=once(host,'exit'); host.stdin.end('\n');
    try {await within(done,5000,'shutdown');} catch {host.kill(); await done;}
  }
  upstream.close(); upstream.closeAllConnections();
  if(path.dirname(temp)!==os.tmpdir() || !path.basename(temp).startsWith('pi-broker-test-')) throw Error('Unexpected test directory');
  fs.rmSync(temp,{recursive:true,force:true});
}

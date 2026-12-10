import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

export const operations = {
  async exec(command, cwd, { signal, timeout, onData, env }) {
    if (timeout !== undefined && (!Number.isFinite(timeout) || timeout <= 0 || timeout > 2147483))
      throw Error('Invalid shell timeout');
    signal?.throwIfAborted();
    // Regular file handles avoid waiting on Windows pipe creation inside the AppContainer.
    const output = path.join(os.tmpdir(), 'pi-cmd-' + randomUUID());
    const fd = fs.openSync(output, 'wx+');
    let reader, child, timer, poll, offset = 0, expired = false, failed;
    const buffer = Buffer.alloc(16384);
    // An independent reader keeps its file position separate from the child's output handle.
    function drain() {
      const end = fs.fstatSync(reader).size;
      while (offset < end) {
        const n = fs.readSync(reader, buffer, 0, Math.min(buffer.length, end-offset), offset);
        if (!n) break;
        offset += n;
        onData(Buffer.from(buffer.subarray(0,n)));
      }
    }
    function stop() {
      if (!child?.pid || child.exitCode !== null) return;
      const killer = spawn(path.join(process.env.SystemRoot,'System32','taskkill.exe'),
        ['/PID',String(child.pid),'/T','/F'], {stdio:'ignore',windowsHide:true});
      killer.once('error', () => child.kill());
      killer.once('exit', code => { if (code !== 0) child.kill(); });
    }
    try {
      reader = fs.openSync(output,'r');
      child = spawn(path.join(process.env.SystemRoot,'System32','cmd.exe'),
        ['/d','/s','/c','"'+command+'"'], { cwd, env:env ?? process.env,
          windowsVerbatimArguments:true, windowsHide:true, stdio:['ignore',fd,fd] });
      const exited = once(child,'exit');
      signal?.addEventListener('abort',stop,{once:true});
      if(signal?.aborted) stop();
      if(timeout !== undefined) timer=setTimeout(() => {expired=true;stop();},timeout*1000);
      poll=setInterval(() => {try {drain();} catch(e) {failed=e;stop();}},80);
      const [code] = await exited;
      signal?.throwIfAborted();
      if(expired) throw Error('timeout:'+timeout);
      if(failed) throw failed;
      drain();
      return {exitCode:code ?? 1};
    } finally {
      clearInterval(poll); clearTimeout(timer);
      signal?.removeEventListener('abort',stop);
      if(reader !== undefined) fs.closeSync(reader);
      fs.closeSync(fd);
      fs.unlinkSync(output);
    }
  }
};

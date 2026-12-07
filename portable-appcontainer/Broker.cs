using System;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.Web.Script.Serialization;

internal sealed class Broker : IDisposable {
    readonly NamedPipeServerStream pipe;
    readonly string endpoint, model, key;
    readonly Thread worker;
    internal readonly string Address; internal volatile bool ModelProbeReceived;
    internal Broker(SecurityIdentifier sid,string url,string id,string credential) {
        endpoint=url; model=id; key=credential;
        var acl=new PipeSecurity();
        acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(sid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
        // Create a fresh endpoint with a package-specific ACL for each session.
        string name="pi-safe-"+Guid.NewGuid().ToString("N");
        Address=@"\\.\pipe\"+name;
        pipe=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,8192,8192,acl);
        worker=new Thread(Serve); worker.IsBackground=true; worker.Start();
    }
    void Serve() {
        while(true) {
            try { pipe.WaitForConnection(); }
            catch(ObjectDisposedException) { return; }
            catch(IOException) { return; }
            try { Forward(); }
            catch(Exception ex) { Console.Error.WriteLine("Broker error: "+ex.GetType().Name);
                try {
                    var error=Encoding.UTF8.GetBytes("{\"error\":{\"message\":\"Model broker rejected or could not forward request\"}}");
                    pipe.Write(BitConverter.GetBytes(502),0,4); Chunk(error,error.Length); Chunk(error,0);
                } catch(IOException) {} catch(ObjectDisposedException) { return; }
            } finally { try { pipe.Disconnect(); } catch(InvalidOperationException) {} catch(IOException) {} }
        }
    }
    void Chunk(byte[] data,int count) {
        pipe.Write(BitConverter.GetBytes(count),0,4);
        if(count>0) pipe.Write(data,0,count);
    }
    void Forward() {
        var reader=new BinaryReader(pipe,Encoding.UTF8,true);
        int size=reader.ReadInt32(); if(size<=0 || size>8*1024*1024) throw new InvalidDataException();
        byte[] body=reader.ReadBytes(size); if(body.Length!=size) throw new EndOfStreamException();
        if(endpoint==null) {
            if (Encoding.UTF8.GetString(body)!="{\"probe\":true}") {
                var query=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(body));
                if((string)query["model"]!="pi-safe-test" || !query.ContainsKey("messages")) throw new InvalidDataException();
                byte[] sse=Encoding.UTF8.GetBytes("data: {\"id\":\"test\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"PI_SAFE_MODEL_OK\"},\"finish_reason\":null}]}\n\ndata: {\"id\":\"test\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n");
                pipe.Write(BitConverter.GetBytes(200),0,4); Chunk(sse,sse.Length); Chunk(sse,0); pipe.Flush(); pipe.WaitForPipeDrain();
                ModelProbeReceived=true; return;
            }
            byte[] ok=Encoding.UTF8.GetBytes("{\"ok\":true}");
            pipe.Write(BitConverter.GetBytes(200),0,4); Chunk(ok,ok.Length); Chunk(ok,0); pipe.Flush();
            pipe.WaitForPipeDrain();
            return;
        }
        var json=new JavaScriptSerializer { MaxJsonLength=8*1024*1024 };
        var data=json.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(body));
        object id;
        if(!data.TryGetValue("model",out id) || !String.Equals(id as string,model,StringComparison.Ordinal)) throw new InvalidDataException();
        // Forward the parsed representation which passed the model check.
        body=Encoding.UTF8.GetBytes(json.Serialize(data));
        ServicePointManager.SecurityProtocol=(SecurityProtocolType)0;
        var req=(HttpWebRequest)WebRequest.Create(endpoint);
        req.Method="POST"; req.AllowAutoRedirect=false; req.ContentType="application/json"; req.Timeout=120000;
        if(!String.IsNullOrEmpty(key)) req.Headers[HttpRequestHeader.Authorization]="Bearer "+key;
        req.ContentLength=body.Length;
        using(var output=req.GetRequestStream()) output.Write(body,0,body.Length);
        HttpWebResponse response;
        try { response=(HttpWebResponse)req.GetResponse(); }
        catch(WebException ex) { response=ex.Response as HttpWebResponse; if(response==null) throw; }
        using(response) {
            int status=(int)response.StatusCode;
            if(status>=300 && status<400) throw new InvalidDataException();
            pipe.Write(BitConverter.GetBytes(status),0,4);
            using(var stream=response.GetResponseStream()) {
                byte[] buf=new byte[8192]; int count;
                do { count=stream.Read(buf,0,buf.Length); Chunk(buf,count); } while(count>0);
            }
            pipe.Flush(); pipe.WaitForPipeDrain();
        }
    }
    public void Dispose() { pipe.Dispose(); }
}






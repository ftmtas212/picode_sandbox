using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

internal sealed class Broker : IDisposable {
    const int Workers=6;
    const int MaxRequestBytes=16*1024*1024;
    readonly object gate=new object();
    readonly HashSet<NamedPipeServerStream> active=new HashSet<NamedPipeServerStream>();
    readonly PipeSecurity acl=new PipeSecurity();
    readonly string name="pi-safe-"+Guid.NewGuid().ToString("N");
    readonly string endpoint, model, key;
    bool stopping;
    internal readonly string Address;
    internal volatile bool ModelProbeReceived;
    internal Broker(SecurityIdentifier sid,string url,string id,string credential) {
        ServicePointManager.SecurityProtocol=(SecurityProtocolType)0;
        endpoint=url; model=id; key=credential;
        acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,PipeAccessRights.FullControl,AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(sid,PipeAccessRights.ReadWrite|PipeAccessRights.Synchronize,AccessControlType.Allow));
        Address=@"\\.\pipe\"+name;
        try {
            for(int i=0;i<Workers;i++) {
                var first=Open();
                var worker=new Thread(() => Serve(first)); worker.IsBackground=true; worker.Start();
            }
        } catch { Dispose(); throw; }
    }
    NamedPipeServerStream Open() {
        lock(gate) {
            if(stopping) return null;
            var p=new NamedPipeServerStream(name,PipeDirection.InOut,Workers,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,8192,8192,acl);
            active.Add(p); return p;
        }
    }
    void Serve(NamedPipeServerStream pipe) {
        while(pipe!=null) {
            bool started=false;
            try {
                pipe.WaitForConnection();
                byte[] body;
                var requestPipe=pipe;
                using(var deadline=new Timer(_=>requestPipe.Dispose(),null,30000,Timeout.Infinite)) {
                    var input=new BinaryReader(pipe,Encoding.UTF8,true);
                    int count=input.ReadInt32();
                    if(count<=0 || count>MaxRequestBytes) throw new InvalidDataException();
                    body=input.ReadBytes(count);
                    if(body.Length!=count) throw new EndOfStreamException();
                    deadline.Change(Timeout.Infinite,Timeout.Infinite);
                }
                if(endpoint==null) Probe(pipe,body,ref started);
                else Forward(pipe,body,ref started);
                pipe.WaitForPipeDrain();
            } catch(Exception ex) {
                var web=ex as WebException;
                string reason=web==null ? ex.GetType().Name : web.Status.ToString();
                lock(gate) { if(!stopping) Console.Error.WriteLine("Pi Safe broker: "+reason); }
                if(!started && pipe.IsConnected) {
                    try {
                        bool ignored=false;
                        Headers(pipe,ex is InvalidDataException ? 400 : 502,"application/json",null,ref ignored);
                        TextFrame(pipe,"{\"error\":{\"message\":\"Model broker: "+reason+"\"}}");
                        End(pipe); pipe.WaitForPipeDrain();
                    } catch(IOException) {} catch(InvalidOperationException) {}
                }
            } finally {
                lock(gate) { active.Remove(pipe); pipe.Dispose(); }
            }
            try { pipe=Open(); } catch(Exception e) { Console.Error.WriteLine("Pipe listener: "+e.GetType().Name); return; }
        }
    }
    static void Frame(Stream pipe,byte[] bytes,int size) {
        pipe.Write(BitConverter.GetBytes(size),0,4);
        if(size>0) pipe.Write(bytes,0,size);
    }
    static void End(Stream p) { p.Write(BitConverter.GetBytes(0),0,4); }
    static void TextFrame(Stream p,string s) { var b=Encoding.UTF8.GetBytes(s); Frame(p,b,b.Length); }
    static void Headers(Stream p,int status,string type,WebHeaderCollection source,ref bool started) {
        var headers=new Dictionary<string,string>();
        headers["content-type"]=String.IsNullOrEmpty(type) ? "application/octet-stream" : type;
        if(source!=null) foreach(string h in new[]{"retry-after","x-request-id","apim-request-id","retry-after-ms"}) {
            if(source[h]!=null) headers[h]=source[h];
        }
        started=true;
        p.Write(BitConverter.GetBytes(status),0,4);
        TextFrame(p,new JavaScriptSerializer().Serialize(headers));
    }
    void Forward(NamedPipeServerStream pipe,byte[] body,ref bool started) {
        ModelJson.Validate(body,model);
        var req=(HttpWebRequest)WebRequest.Create(endpoint);
        req.Method="POST"; req.AllowAutoRedirect=false; req.ContentType="application/json";
        req.Timeout=120000; req.ReadWriteTimeout=120000; req.ServicePoint.ConnectionLimit=Workers;
        if(!String.IsNullOrEmpty(key)) req.Headers[HttpRequestHeader.Authorization]="Bearer "+key;
        // No more request bytes are expected. A disconnect or extra byte cancels upstream I/O.
        pipe.BeginRead(new byte[1],0,1,ar=>{
            try { pipe.EndRead(ar); } catch(IOException) {} catch(InvalidOperationException) {}
            req.Abort();
        },null);
        try {
            req.ContentLength=body.Length;
            using(var output=req.GetRequestStream()) output.Write(body,0,body.Length);
            HttpWebResponse response;
            try { response=(HttpWebResponse)req.GetResponse(); }
            catch(WebException ex) { response=ex.Response as HttpWebResponse; if(response==null) throw; }
            using(response) {
                int status=(int)response.StatusCode;
                if(status>=300 && status<400) throw new InvalidDataException("Redirect refused");
                if(status>=400) Console.Error.WriteLine("Model endpoint returned HTTP "+status);
                Headers(pipe,status,response.ContentType,response.Headers,ref started);
                using(var stream=response.GetResponseStream()) {
                    var buf=new byte[8192]; int n;
                    while((n=stream.Read(buf,0,buf.Length))>0) Frame(pipe,buf,n);
                }
                End(pipe);
            }
        } finally { req.Abort(); }
    }
    void Probe(Stream pipe,byte[] body,ref bool started) {
        string request=Encoding.UTF8.GetString(body);
        if(request=="{\"probe\":true}") {
            Headers(pipe,200,"application/json",null,ref started);
            TextFrame(pipe,"{\"ok\":true}"); End(pipe); return;
        }
        ModelJson.Validate(body,"pi-safe-test");
        var data=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(request);
        bool ran=false;
        foreach(Dictionary<string,object> msg in (System.Collections.IEnumerable)data["messages"]) {
            if((string)msg["role"]=="tool") {
                if(!new JavaScriptSerializer().Serialize(msg["content"]).Contains("PI_SAFE_CMD_2")) throw new InvalidDataException("Shell test failed");
                ran=true;
            }
        }
        string delta=ran ? "{\"content\":\"PI_SAFE_MODEL_OK\"}" :
            "{\"tool_calls\":[{\"index\":0,\"id\":\"call_probe\",\"type\":\"function\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"echo PI_SAFE_CMD_%CMDEXTVERSION%\\\"}\"}}]}";
        Headers(pipe,200,"text/event-stream",null,ref started);
        TextFrame(pipe,"data: {\"id\":\"test\",\"choices\":[{\"index\":0,\"delta\":"+delta+",\"finish_reason\":null}]}\n\ndata: {\"id\":\"test\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\""+(ran?"stop":"tool_calls")+"\"}]}\n\ndata: [DONE]\n\n");
        if(ran) ModelProbeReceived=true;
        End(pipe);
    }
    public void Dispose() {
        lock(gate) {
            stopping=true;
            foreach(var p in active) p.Dispose();
        }
    }
}

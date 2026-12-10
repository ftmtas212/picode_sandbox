using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

internal static class Launcher {
    static string Root=Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
    static string Folder(string name) {
        string path=Path.Combine(Root,name);
        DirectoryInfo info=new DirectoryInfo(path);
        if(!info.Exists) throw new DirectoryNotFoundException(path);
        for(var p=info;p!=null;p=p.Parent)
            if((p.Attributes&FileAttributes.ReparsePoint)!=0) throw new IOException("Reparse point in package path: "+p.FullName);
        return path;
    }
    static void Grant(string dir,SecurityIdentifier sid,FileSystemRights rights) {
        var acl=Directory.GetAccessControl(dir);
        var rule=new FileSystemAccessRule(sid,rights,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow);
        foreach(FileSystemAccessRule r in acl.GetAccessRules(true,false,typeof(SecurityIdentifier)))
            if(r.IdentityReference.Equals(sid) && r.FileSystemRights==rule.FileSystemRights && r.InheritanceFlags==rule.InheritanceFlags && r.PropagationFlags==rule.PropagationFlags && r.AccessControlType==rule.AccessControlType) return;
        acl.SetAccessRule(rule); Directory.SetAccessControl(dir,acl);
    }
    static int Main(string[] args) {
        try { return Start(args); }
        catch(Exception ex) { Console.Error.WriteLine("Pi Safe: "+ex.Message); return 1; }
    }
    static int Start(string[] args) {
        bool test=args.SequenceEqual(new[]{"--self-test"}), version=args.SequenceEqual(new[]{"--version"});
        if(args.Length>0 && !test && !version) throw new ArgumentException("Usage: pi-safe.exe [--self-test | --version]");
        if(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new Exception("Run with a standard, non-elevated token.");
        string raw;
        using(var r=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("policy"))) raw=r.ReadToEnd();
        var cfg=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(raw);
        string hash;
        using(var sha=SHA256.Create()) hash=BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(Root.ToUpperInvariant()+"\n"+raw))).Replace("-","").Substring(0,32);
        var sid=Native.Profile("Pi.Safe."+hash);
        try {
            var identity=new SecurityIdentifier(sid);
            string rt=Folder("runtime"), work=Folder("workspace"), state=Folder("state"), reference=Folder("reference");
            bool writable=cfg["workspaceAccess"]=="read-write";
            Grant(rt,identity,FileSystemRights.ReadAndExecute);
            Grant(work,identity,writable?FileSystemRights.Modify:FileSystemRights.ReadAndExecute);
            Grant(state,identity,FileSystemRights.Modify);
            if(cfg["referenceAccess"]=="read-only") Grant(reference,identity,FileSystemRights.ReadAndExecute);
            var env=new SortedDictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            env["SystemRoot"]=env["WINDIR"]=win;
            env["PATH"]=rt+";"+Path.Combine(win,"System32");
            env["NODE_OPTIONS"]="--preserve-symlinks --preserve-symlinks-main"; env["ComSpec"]=Path.Combine(win,@"System32\cmd.exe");
            env["TMP"]=env["TEMP"]=env["HOME"]=env["USERPROFILE"]=env["APPDATA"]=env["LOCALAPPDATA"]=state;
            env["PI_CODING_AGENT_DIR"]=Path.Combine(state,"agent");
            env["PI_SAFE_ACCESS"]=cfg["workspaceAccess"]; env["PI_SAFE_REFERENCE"]=cfg["referenceAccess"];
            env["PI_SAFE_MODEL"]=cfg["modelId"]; env["PI_OFFLINE"]="1"; env["TERM"]="xterm-256color";
            var node=Path.Combine(rt,"node.exe"); var bootstrap=Path.Combine(rt,"bootstrap.cjs");
            if(version) return Native.Run(sid,node,bootstrap,"version",work,env,false);
            string canary=Path.GetTempFileName();
            var listener=new TcpListener(IPAddress.Loopback,0);
            try {
                listener.Start(); env["PI_SAFE_PORT"]=((IPEndPoint)listener.LocalEndpoint).Port.ToString();
                env["PI_SAFE_CANARY"]=canary;
                using(var client=new TcpClient()) {
                    client.Connect(IPAddress.Loopback,((IPEndPoint)listener.LocalEndpoint).Port);
                    using(var accepted=listener.AcceptTcpClient()) {}
                }
                int result;
                using(var probeBroker=new Broker(identity,null,null,null)) {
                    env["PI_SAFE_PIPE"]=probeBroker.Address;
                    result=Native.Run(sid,node,bootstrap,"self-test",work,env,false);
                    if(result==0) {
                        env["PI_SAFE_MODEL"]="pi-safe-test";
                        result=Native.Run(sid,node,bootstrap,"model-test",work,env,false);
                        env["PI_SAFE_MODEL"]=cfg["modelId"];
                        if(result==0 && !probeBroker.ModelProbeReceived) throw new Exception("Pi did not contact the test model broker");
                    }
                }
                if(listener.Pending()) throw new Exception("Sandbox reached host listener");
                if(result!=0) throw new Exception("Sandbox self-test failed (exit "+result+"). Pi was not started.");
                Console.WriteLine("PASS: Pi CLI startup, workspace and reference permissions, private fixture, child isolation, host loopback denial, concurrent IPC and Pi cmd tool round trip.");
            } finally { listener.Stop(); File.Delete(canary); }
            if(test) return 0;
            env.Remove("PI_SAFE_CANARY"); env.Remove("PI_SAFE_PORT");
            if(String.IsNullOrEmpty(cfg["modelEndpoint"])) throw new Exception("Offline build. Set a model endpoint and model ID at build time.");
            string key=null;
            if(cfg["apiKeyEnvironment"].Length!=0) {
                key=Environment.GetEnvironmentVariable(cfg["apiKeyEnvironment"]);
                if(String.IsNullOrWhiteSpace(key)) throw new Exception("Missing model credential in "+cfg["apiKeyEnvironment"]);
            }
            using(var broker=new Broker(identity,cfg["modelEndpoint"],cfg["modelId"],key)) {
                env["PI_SAFE_PIPE"]=broker.Address;
                return Native.Run(sid,node,bootstrap,"interactive",work,env,true);
            }
        } finally { Native.FreeSid(sid); }
    }
}

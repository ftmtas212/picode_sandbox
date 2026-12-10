using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

internal static class Native {
    [StructLayout(LayoutKind.Sequential)] struct Capabilities {
        public IntPtr sid, caps; public uint count, reserved;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct Startup {
        public int size; public IntPtr reserved, desktop, title;
        public uint x,y,width,height,charsX,charsY,fill,flags;
        public ushort show, reserved2; public IntPtr buffer,input,output,error,attributes;
    }
    [StructLayout(LayoutKind.Sequential)] struct ProcessInfo {
        public IntPtr process, thread; public uint pid, tid;
    }
    [StructLayout(LayoutKind.Sequential)] struct BasicLimit {
        public long processTime, jobTime; public uint flags;
        public UIntPtr min,max; public uint active; public UIntPtr affinity; public uint priority,scheduling;
    }
    [StructLayout(LayoutKind.Sequential)] struct JobLimit {
        public BasicLimit basic;
        public ulong readOps,writeOps,otherOps,readBytes,writeBytes,otherBytes;
        public UIntPtr processMem,jobMem,peakProcess,peakJob;
    }
    [DllImport("userenv",CharSet=CharSet.Unicode)] static extern int CreateAppContainerProfile(string name,string title,string desc,IntPtr caps,uint count,out IntPtr sid);
    [DllImport("userenv",CharSet=CharSet.Unicode)] static extern int DeriveAppContainerSidFromAppContainerName(string name,out IntPtr sid);
    [DllImport("advapi32")] internal static extern IntPtr FreeSid(IntPtr sid);
    [DllImport("kernel32",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
    [DllImport("kernel32",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attr,IntPtr value,IntPtr size,IntPtr prev,IntPtr ret);
    [DllImport("kernel32")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool CreateProcess(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref Startup si,out ProcessInfo pi);
    [DllImport("kernel32",SetLastError=true)] static extern IntPtr CreateJobObject(IntPtr attrs,string name);
    [DllImport("kernel32",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref JobLimit limits,int size);
    [DllImport("kernel32",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr obj,uint ms);
    [DllImport("kernel32",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr process,out uint code);
    [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
    [DllImport("advapi32",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,int kind,IntPtr data,int size,out int used);
    static void Check(bool ok,string action) {
        if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(),action+" failed, Win32 "+Marshal.GetLastWin32Error());
    }
    internal static IntPtr Profile(string name) {
        IntPtr sid;
        int hr=CreateAppContainerProfile(name,name,"Pi portable sandbox",IntPtr.Zero,0,out sid);
        if (hr==unchecked((int)0x800700b7)) hr=DeriveAppContainerSidFromAppContainerName(name,out sid);
        Marshal.ThrowExceptionForHR(hr);
        return sid;
    }
    static void Verify(IntPtr process, IntPtr expected) {
        IntPtr token;
        Check(OpenProcessToken(process,8,out token),"OpenProcessToken");
        IntPtr data=Marshal.AllocHGlobal(1024);
        try {
            int used;
            Check(GetTokenInformation(token,29,data,1024,out used),"TokenIsAppContainer");
            if (Marshal.ReadInt32(data)!=1) throw new Exception("Missing AppContainer");
            Check(GetTokenInformation(token,31,data,1024,out used),"TokenAppContainerSid");
            if (!new SecurityIdentifier(expected).Equals(new SecurityIdentifier(Marshal.ReadIntPtr(data)))) throw new Exception("Unexpected container SID");
            Check(GetTokenInformation(token,30,data,1024,out used),"TokenCapabilities");
            if (Marshal.ReadInt32(data)!=0) throw new Exception("Unexpected token capabilities");
        } finally { Marshal.FreeHGlobal(data); CloseHandle(token); }
    }
    internal static int Run(IntPtr sid,string exe,string script,string mode,string cwd,SortedDictionary<string,string> environment,bool interactive) {
        IntPtr job=CreateJobObject(IntPtr.Zero,null);
        Check(job!=IntPtr.Zero,"CreateJobObject");
        var limits=new JobLimit(); limits.basic.flags=0x2000;
        IntPtr size=IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref size);
        IntPtr list=Marshal.AllocHGlobal(size), jobValue=Marshal.AllocHGlobal(IntPtr.Size);
        var caps=new Capabilities {sid=sid};
        IntPtr capValue=Marshal.AllocHGlobal(Marshal.SizeOf(caps));
        var block=new StringBuilder();
        foreach (var kv in environment) block.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        IntPtr env=Marshal.StringToHGlobalUni(block.Append('\0').ToString());
        var pi=new ProcessInfo(); bool initialized=false;
        try {
            Check(SetInformationJobObject(job,9,ref limits,Marshal.SizeOf(limits)),"Configure process tree");
            Check(InitializeProcThreadAttributeList(list,2,0,ref size),"Initialize attributes"); initialized=true;
            Marshal.StructureToPtr(caps,capValue,false); Marshal.WriteIntPtr(jobValue,job);
            Check(UpdateProcThreadAttribute(list,0,(IntPtr)0x20009,capValue,(IntPtr)Marshal.SizeOf(caps),IntPtr.Zero,IntPtr.Zero),"Set AppContainer");
            Check(UpdateProcThreadAttribute(list,0,(IntPtr)0x2000d,jobValue,(IntPtr)IntPtr.Size,IntPtr.Zero,IntPtr.Zero),"Set job");
            var si=new Startup {size=Marshal.SizeOf(typeof(Startup)),attributes=list};
            var cmd=new StringBuilder("\""+exe+"\" \""+script+"\" "+mode);
            uint flags=0x80000|0x400|4;
            if (interactive) flags|=0x10;
            Check(CreateProcess(exe,cmd,IntPtr.Zero,IntPtr.Zero,false,flags,env,cwd,ref si,out pi),"Start sandboxed Node");
            Verify(pi.process,sid);
            Check(ResumeThread(pi.thread)!=uint.MaxValue,"Resume sandboxed Node");
            uint wait=WaitForSingleObject(pi.process,interactive?uint.MaxValue:120000);
            if (wait==258) throw new TimeoutException("Sandbox check timed out");
            Check(wait==0,"Wait for sandboxed Node");
            uint code; Check(GetExitCodeProcess(pi.process,out code),"Read exit status");
            return unchecked((int)code);
        } finally {
            CloseHandle(job); if(pi.thread!=IntPtr.Zero) CloseHandle(pi.thread); if(pi.process!=IntPtr.Zero) CloseHandle(pi.process);
            if(initialized) DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(list); Marshal.FreeHGlobal(jobValue); Marshal.FreeHGlobal(capValue); Marshal.FreeHGlobal(env);
        }
    }
}

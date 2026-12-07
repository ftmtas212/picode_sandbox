// PiWinSandbox.cs - Native Windows Sandbox Runner for Pi CLI
// Zero external dependencies; compiles with Windows built-in .NET Framework csc.exe.
// Supports two non-admin OS-level isolation modes:
//   1. restricted   - Win32 CreateRestrictedToken (WRITE_RESTRICTED + per-workspace synthetic S-1-5-21 SID + NTFS DACL + Job Object)
//   2. appcontainer - Win32 AppContainer (0 network capabilities => kernel-level offline + strict per-workspace read/write isolation)
//
// Security invariant: FAIL-CLOSED. If required ACLs, Job Object assignment, or pre-resume token verification fail,
// the suspended child process is terminated and the helper exits non-zero.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace PiWinSandbox
{
    internal static class Native
    {
        public const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        public const uint TOKEN_DUPLICATE = 0x0002;
        public const uint TOKEN_IMPERSONATE = 0x0004;
        public const uint TOKEN_QUERY = 0x0008;
        public const uint TOKEN_ADJUST_DEFAULT = 0x0080;

        public const uint DISABLE_MAX_PRIVILEGE = 0x1;
        public const uint WRITE_RESTRICTED = 0x8;

        public const uint CREATE_SUSPENDED = 0x00000004;
        public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;

        public const uint STARTF_USESTDHANDLES = 0x00000100;

        public const int STD_INPUT_HANDLE = -10;
        public const int STD_OUTPUT_HANDLE = -11;
        public const int STD_ERROR_HANDLE = -12;

        public const uint INFINITE = 0xFFFFFFFF;

        public const int TokenGroups = 2;
        public const int TokenDefaultDacl = 6;
        public const int TokenRestrictedSids = 11;
        public const int TokenIsAppContainer = 29;
        public const int TokenCapabilities = 30;
        public const int TokenAppContainerSid = 31;
        public const uint SE_GROUP_LOGON_ID = 0xC0000000;
        public const uint GENERIC_ALL = 0x10000000;

        public const int JobObjectBasicUIRestrictions = 4;
        public const int JobObjectExtendedLimitInformation = 9;

        public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
        public const uint JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002;
        public const uint JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004;
        public const uint JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008;
        public const uint JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010;
        public const uint JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080;

        public static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = new IntPtr(0x00020009);

        public const int S_OK = 0;
        public const int HRESULT_ERROR_ALREADY_EXISTS = unchecked((int)0x800700B7);

        // Win32 ACL / SetNamedSecurityInfo constants
        public const int SE_FILE_OBJECT = 1;
        public const uint DACL_SECURITY_INFORMATION = 0x00000004;

        public const int GRANT_ACCESS = 1;
        public const int DENY_ACCESS = 3;

        public const int NO_MULTIPLE_TRUSTEE = 0;
        public const int TRUSTEE_IS_SID = 0;
        public const int TRUSTEE_IS_UNKNOWN = 0;

        public const uint SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3;
        public const uint NO_INHERITANCE = 0x0;

        // File access rights
        public const uint FILE_GENERIC_READ = 0x00120089;
        public const uint FILE_GENERIC_WRITE = 0x00120116;
        public const uint FILE_GENERIC_EXECUTE = 0x001200A0;
        public const uint DELETE_RIGHT = 0x00010000;
        public const uint FILE_DELETE_CHILD = 0x00000040;
        public const uint WRITE_DAC = 0x00040000;
        public const uint WRITE_OWNER = 0x00080000;

        public const uint RIGHTS_MODIFY = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE_RIGHT | FILE_DELETE_CHILD;
        public const uint RIGHTS_READ_EXEC = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        public const uint RIGHTS_DENY_WRITE = FILE_GENERIC_WRITE | DELETE_RIGHT | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER;

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_DEFAULT_DACL
        {
            public IntPtr DefaultDacl;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct SECURITY_CAPABILITIES
        {
            public IntPtr AppContainerSid;
            public IntPtr Capabilities;
            public uint CapabilityCount;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TRUSTEE
        {
            public IntPtr pMultipleTrustee;
            public int MultipleTrusteeOperation;
            public int TrusteeForm;
            public int TrusteeType;
            public IntPtr ptstrName;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct EXPLICIT_ACCESS
        {
            public uint grfAccessPermissions;
            public int grfAccessMode;
            public uint grfInheritance;
            public TRUSTEE Trustee;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFOEX
        {
            public STARTUPINFO StartupInfo;
            public IntPtr lpAttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct JOBOBJECT_BASIC_UI_RESTRICTIONS
        {
            public uint UIRestrictionsClass;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetInformationJobObject(
            IntPtr hJob,
            int JobObjectInfoClass,
            IntPtr lpJobObjectInfo,
            uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool InitializeProcThreadAttributeList(
            IntPtr lpAttributeList,
            int dwAttributeCount,
            int dwFlags,
            ref IntPtr lpSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool UpdateProcThreadAttribute(
            IntPtr lpAttributeList,
            uint dwFlags,
            IntPtr Attribute,
            IntPtr lpValue,
            IntPtr cbSize,
            IntPtr lpPreviousValue,
            IntPtr lpReturnSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenProcessToken(
            IntPtr ProcessHandle,
            uint DesiredAccess,
            out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            uint TokenInformationLength,
            out uint ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetTokenInformation(
            IntPtr TokenHandle,
            int TokenInformationClass,
            IntPtr TokenInformation,
            uint TokenInformationLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateRestrictedToken(
            IntPtr ExistingTokenHandle,
            uint Flags,
            uint DisableSidCount,
            IntPtr SidsToDisable,
            uint DeletePrivilegeCount,
            IntPtr PrivilegesToDelete,
            uint RestrictedSidCount,
            SID_AND_ATTRIBUTES[] SidsToRestrict,
            out IntPtr NewTokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CreateProcessAsUserW(
            IntPtr hToken,
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ConvertStringSidToSidW(string StringSid, out IntPtr Sid);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ConvertSidToStringSidW(IntPtr Sid, out IntPtr StringSid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern IntPtr FreeSid(IntPtr pSid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern uint GetNamedSecurityInfoW(
            string pObjectName,
            int ObjectType,
            uint SecurityInfo,
            out IntPtr ppsidOwner,
            out IntPtr ppsidGroup,
            out IntPtr ppDacl,
            out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern uint SetEntriesInAclW(
            uint cCountOfExplicitEntries,
            ref EXPLICIT_ACCESS pListOfExplicitEntries,
            IntPtr OldAcl,
            out IntPtr NewAcl);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        public static extern uint SetNamedSecurityInfoW(
            string pObjectName,
            int ObjectType,
            uint SecurityInfo,
            IntPtr psidOwner,
            IntPtr psidGroup,
            IntPtr pDacl,
            IntPtr pSacl);

        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int CreateAppContainerProfile(
            string pszAppContainerName,
            string pszDisplayName,
            string pszDescription,
            IntPtr pCapabilities,
            uint dwCapabilityCount,
            out IntPtr ppSidAppContainerSid);

        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int DeriveAppContainerSidFromAppContainerName(
            string pszAppContainerName,
            out IntPtr ppsidAppContainerSid);
    }

    internal sealed class Options
    {
        public string Mode = "restricted";
        public string Cwd = Environment.CurrentDirectory;
        public string TempDir = null;
        public string ProfileName = null;
        public string CapabilitySid = null;
        public bool CheckOnly = false;
        public bool DisableUiLimits = false;
        public readonly List<string> WritablePaths = new List<string>();
        public readonly List<string> ReadablePaths = new List<string>();
        public readonly List<string> DenyWritePaths = new List<string>();
        public readonly List<string> Command = new List<string>();
    }

    internal static class Program
    {
        private static Win32Exception Win32Error(string op, int? explicitCode = null)
        {
            int err = explicitCode ?? Marshal.GetLastWin32Error();
            return new Win32Exception(err, string.Format("{0} (win32={1}: {2})", op, err, new Win32Exception(err).Message));
        }

        // Derive a deterministic per-workspace synthetic SID (S-1-5-21-...) so separate workspaces
        // NEVER share NTFS write ACLs.
        private static string DeriveWorkspaceCapabilitySid(string cwd)
        {
            string norm = Path.GetFullPath(cwd).TrimEnd('\\', '/').ToUpperInvariant();
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes("pi-win-sandbox:restricted:" + norm));
                uint r1 = BitConverter.ToUInt32(hash, 0);
                uint r2 = BitConverter.ToUInt32(hash, 4);
                uint r3 = BitConverter.ToUInt32(hash, 8);
                uint r4 = BitConverter.ToUInt32(hash, 12);
                return string.Format("S-1-5-21-{0}-{1}-{2}-{3}", r1, r2, r3, r4);
            }
        }

        // Derive a deterministic per-workspace AppContainer profile name so separate workspaces
        // NEVER share AppContainer SIDs or accumulated folder ACLs.
        private static string DeriveWorkspaceProfileName(string cwd)
        {
            string norm = Path.GetFullPath(cwd).TrimEnd('\\', '/').ToUpperInvariant();
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes("pi-win-sandbox:appcontainer:" + norm));
                var sb = new StringBuilder("PiWinSandbox.");
                for (int i = 0; i < 12; i++)
                {
                    sb.Append(hash[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private static Options ParseArgs(string[] args)
        {
            var opts = new Options();
            int i = 0;
            while (i < args.Length)
            {
                string a = args[i];
                if (a == "--")
                {
                    for (int j = i + 1; j < args.Length; j++)
                    {
                        opts.Command.Add(args[j]);
                    }
                    break;
                }
                else if (a == "--mode" && i + 1 < args.Length)
                {
                    opts.Mode = args[++i].ToLowerInvariant();
                }
                else if (a == "--cwd" && i + 1 < args.Length)
                {
                    opts.Cwd = Path.GetFullPath(args[++i]);
                }
                else if (a == "--temp-dir" && i + 1 < args.Length)
                {
                    opts.TempDir = Path.GetFullPath(args[++i]);
                }
                else if (a == "--profile" && i + 1 < args.Length)
                {
                    opts.ProfileName = args[++i];
                }
                else if (a == "--cap-sid" && i + 1 < args.Length)
                {
                    opts.CapabilitySid = args[++i];
                }
                else if (a == "--writable" && i + 1 < args.Length)
                {
                    opts.WritablePaths.Add(Path.GetFullPath(args[++i]));
                }
                else if (a == "--readable" && i + 1 < args.Length)
                {
                    opts.ReadablePaths.Add(Path.GetFullPath(args[++i]));
                }
                else if (a == "--deny-write" && i + 1 < args.Length)
                {
                    opts.DenyWritePaths.Add(Path.GetFullPath(args[++i]));
                }
                else if (a == "--no-ui-limits")
                {
                    opts.DisableUiLimits = true;
                }
                else if (a == "--check")
                {
                    opts.CheckOnly = true;
                }
                else if (a == "-h" || a == "--help")
                {
                    PrintUsage();
                    Environment.Exit(0);
                }
                else
                {
                    Console.Error.WriteLine("Unknown argument: " + a);
                    PrintUsage();
                    Environment.Exit(2);
                }
                i++;
            }
            return opts;
        }

        private static void PrintUsage()
        {
            Console.Error.WriteLine(
                "Usage: pi-win-sandbox.exe --mode <restricted|appcontainer> [--cwd <dir>] [--profile <name>] [--cap-sid <sid>] " +
                "[--temp-dir <dir>] [--writable <dir>]... [--readable <dir>]... [--deny-write <path>]... [--check] -- <exe> [args...]");
        }

        private static string QuoteArg(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            bool needsQuotes = false;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == ' ' || c == '\t' || c == '"' || c == '\n' || c == '\v')
                {
                    needsQuotes = true;
                    break;
                }
            }
            if (!needsQuotes) return arg;

            var sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string BuildCommandLine(List<string> args)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < args.Count; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(QuoteArg(args[i]));
            }
            return sb.ToString();
        }

        private static string SidPtrToString(IntPtr sidPtr)
        {
            IntPtr strPtr;
            if (!Native.ConvertSidToStringSidW(sidPtr, out strPtr))
            {
                throw Win32Error("ConvertSidToStringSidW failed");
            }
            try
            {
                return Marshal.PtrToStringUni(strPtr);
            }
            finally
            {
                Native.LocalFree(strPtr);
            }
        }

        private static bool IsTokenAppContainer(IntPtr tokenHandle)
        {
            uint isAc = 0;
            uint retLen = 0;
            IntPtr buf = Marshal.AllocHGlobal(4);
            try
            {
                if (Native.GetTokenInformation(tokenHandle, Native.TokenIsAppContainer, buf, 4, out retLen))
                {
                    isAc = (uint)Marshal.ReadInt32(buf);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
            return isAc != 0;
        }

        private static int GetTokenRestrictedSidCount(IntPtr tokenHandle)
        {
            uint len = 0;
            Native.GetTokenInformation(tokenHandle, Native.TokenRestrictedSids, IntPtr.Zero, 0, out len);
            if (len < 4) return 0;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                if (!Native.GetTokenInformation(tokenHandle, Native.TokenRestrictedSids, buf, len, out len))
                    return 0;
                return Marshal.ReadInt32(buf);
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static int GetTokenCapabilityCount(IntPtr tokenHandle)
        {
            uint len = 0;
            Native.GetTokenInformation(tokenHandle, Native.TokenCapabilities, IntPtr.Zero, 0, out len);
            if (len < 4) return -1;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                if (!Native.GetTokenInformation(tokenHandle, Native.TokenCapabilities, buf, len, out len))
                    return -1;
                return Marshal.ReadInt32(buf);
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static void VerifyRestrictedChildToken(IntPtr childProcess)
        {
            IntPtr tok;
            if (!Native.OpenProcessToken(childProcess, Native.TOKEN_QUERY, out tok))
            {
                throw Win32Error("OpenProcessToken(child restricted) failed");
            }
            try
            {
                int count = GetTokenRestrictedSidCount(tok);
                if (count <= 0)
                {
                    throw new InvalidOperationException("Child process token is missing restricted SIDs; aborting fail-closed.");
                }
            }
            finally
            {
                Native.CloseHandle(tok);
            }
        }

        private static void VerifyAppContainerChildToken(IntPtr childProcess, string expectedSidStr)
        {
            IntPtr tok;
            if (!Native.OpenProcessToken(childProcess, Native.TOKEN_QUERY, out tok))
            {
                throw Win32Error("OpenProcessToken(child appcontainer) failed");
            }
            try
            {
                if (!IsTokenAppContainer(tok))
                {
                    throw new InvalidOperationException("Child process is not running in an AppContainer; aborting fail-closed.");
                }
                int capCount = GetTokenCapabilityCount(tok);
                if (capCount != 0)
                {
                    throw new InvalidOperationException("Child AppContainer unexpectedly has capabilities (count=" + capCount + "); aborting fail-closed.");
                }
                uint len = 0;
                Native.GetTokenInformation(tok, Native.TokenAppContainerSid, IntPtr.Zero, 0, out len);
                if (len < (uint)IntPtr.Size)
                {
                    throw new InvalidOperationException("Unable to read child TokenAppContainerSid.");
                }
                IntPtr buf = Marshal.AllocHGlobal((int)len);
                try
                {
                    if (!Native.GetTokenInformation(tok, Native.TokenAppContainerSid, buf, len, out len))
                    {
                        throw Win32Error("GetTokenInformation(TokenAppContainerSid) failed");
                    }
                    IntPtr actualSidPtr = Marshal.ReadIntPtr(buf);
                    string actualSidStr = SidPtrToString(actualSidPtr);
                    if (!string.Equals(actualSidStr, expectedSidStr, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException("Child AppContainer SID mismatch (" + actualSidStr + " != " + expectedSidStr + ").");
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                Native.CloseHandle(tok);
            }
        }

        private static void GrantCapSidOnTokenDefaultDacl(IntPtr tokenHandle, IntPtr capSidPtr)
        {
            uint len = 0;
            Native.GetTokenInformation(tokenHandle, Native.TokenDefaultDacl, IntPtr.Zero, 0, out len);
            if (len == 0) return;

            IntPtr buf = Marshal.AllocHGlobal((int)len);
            IntPtr newDacl = IntPtr.Zero;
            IntPtr tddPtr = IntPtr.Zero;
            try
            {
                if (!Native.GetTokenInformation(tokenHandle, Native.TokenDefaultDacl, buf, len, out len))
                {
                    return;
                }
                var tdd = (Native.TOKEN_DEFAULT_DACL)Marshal.PtrToStructure(buf, typeof(Native.TOKEN_DEFAULT_DACL));
                var ea = new Native.EXPLICIT_ACCESS
                {
                    grfAccessPermissions = Native.GENERIC_ALL,
                    grfAccessMode = Native.GRANT_ACCESS,
                    grfInheritance = Native.NO_INHERITANCE,
                    Trustee = new Native.TRUSTEE
                    {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = Native.NO_MULTIPLE_TRUSTEE,
                        TrusteeForm = Native.TRUSTEE_IS_SID,
                        TrusteeType = Native.TRUSTEE_IS_UNKNOWN,
                        ptstrName = capSidPtr
                    }
                };
                if (Native.SetEntriesInAclW(1, ref ea, tdd.DefaultDacl, out newDacl) != 0 || newDacl == IntPtr.Zero)
                {
                    return;
                }
                var newTdd = new Native.TOKEN_DEFAULT_DACL { DefaultDacl = newDacl };
                int tddSize = Marshal.SizeOf(typeof(Native.TOKEN_DEFAULT_DACL));
                tddPtr = Marshal.AllocHGlobal(tddSize);
                Marshal.StructureToPtr(newTdd, tddPtr, false);
                Native.SetTokenInformation(tokenHandle, Native.TokenDefaultDacl, tddPtr, (uint)tddSize);
            }
            finally
            {
                if (tddPtr != IntPtr.Zero) Marshal.FreeHGlobal(tddPtr);
                if (newDacl != IntPtr.Zero) Native.LocalFree(newDacl);
                Marshal.FreeHGlobal(buf);
            }
        }

        private static IntPtr GetLogonSidPtr(IntPtr tokenHandle)
        {
            uint len = 0;
            Native.GetTokenInformation(tokenHandle, Native.TokenGroups, IntPtr.Zero, 0, out len);
            if (len == 0) return IntPtr.Zero;
            IntPtr buf = Marshal.AllocHGlobal((int)len);
            try
            {
                if (!Native.GetTokenInformation(tokenHandle, Native.TokenGroups, buf, len, out len))
                {
                    return IntPtr.Zero;
                }
                int count = Marshal.ReadInt32(buf);
                IntPtr entryPtr = IntPtr.Add(buf, IntPtr.Size);
                int structSize = Marshal.SizeOf(typeof(Native.SID_AND_ATTRIBUTES));
                for (int i = 0; i < count; i++)
                {
                    var saa = (Native.SID_AND_ATTRIBUTES)Marshal.PtrToStructure(
                        IntPtr.Add(entryPtr, i * structSize),
                        typeof(Native.SID_AND_ATTRIBUTES));
                    if ((saa.Attributes & Native.SE_GROUP_LOGON_ID) == Native.SE_GROUP_LOGON_ID)
                    {
                        string sidStr = SidPtrToString(saa.Sid);
                        IntPtr copySid;
                        if (Native.ConvertStringSidToSidW(sidStr, out copySid))
                        {
                            return copySid;
                        }
                    }
                }
                return IntPtr.Zero;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        private static uint ApplySidAce(string targetPath, IntPtr sidPtr, uint rights, int accessMode, uint inheritance)
        {
            IntPtr owner, group, oldDacl, sacl, sd;
            uint rc = Native.GetNamedSecurityInfoW(
                targetPath,
                Native.SE_FILE_OBJECT,
                Native.DACL_SECURITY_INFORMATION,
                out owner,
                out group,
                out oldDacl,
                out sacl,
                out sd);
            if (rc != 0)
            {
                return rc;
            }

            IntPtr newDacl = IntPtr.Zero;
            try
            {
                var ea = new Native.EXPLICIT_ACCESS
                {
                    grfAccessPermissions = rights,
                    grfAccessMode = accessMode,
                    grfInheritance = inheritance,
                    Trustee = new Native.TRUSTEE
                    {
                        pMultipleTrustee = IntPtr.Zero,
                        MultipleTrusteeOperation = Native.NO_MULTIPLE_TRUSTEE,
                        TrusteeForm = Native.TRUSTEE_IS_SID,
                        TrusteeType = Native.TRUSTEE_IS_UNKNOWN,
                        ptstrName = sidPtr
                    }
                };

                rc = Native.SetEntriesInAclW(1, ref ea, oldDacl, out newDacl);
                if (rc != 0)
                {
                    return rc;
                }

                rc = Native.SetNamedSecurityInfoW(
                    targetPath,
                    Native.SE_FILE_OBJECT,
                    Native.DACL_SECURITY_INFORMATION,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    newDacl,
                    IntPtr.Zero);
                return rc;
            }
            finally
            {
                if (newDacl != IntPtr.Zero) Native.LocalFree(newDacl);
                if (sd != IntPtr.Zero) Native.LocalFree(sd);
            }
        }

        private static void EnsureDirectoryAce(string dirPath, IntPtr sidPtr, uint rights, int accessMode, bool failOnError)
        {
            if (!Directory.Exists(dirPath)) return;
            uint rc = ApplySidAce(dirPath, sidPtr, rights, accessMode, Native.SUB_CONTAINERS_AND_OBJECTS_INHERIT);
            if (rc != 0 && failOnError)
            {
                throw Win32Error("SetNamedSecurityInfoW failed on " + dirPath, (int)rc);
            }
        }

        // Fail-closed: if a requested deny-write protection cannot be applied, abort before launching child!
        private static void EnsurePathDenyWriteAce(string targetPath, IntPtr sidPtr)
        {
            if (Directory.Exists(targetPath))
            {
                EnsureDirectoryAce(targetPath, sidPtr, Native.RIGHTS_DENY_WRITE, Native.DENY_ACCESS, true);
            }
            else if (File.Exists(targetPath))
            {
                uint rc = ApplySidAce(targetPath, sidPtr, Native.RIGHTS_DENY_WRITE, Native.DENY_ACCESS, Native.NO_INHERITANCE);
                if (rc != 0)
                {
                    throw Win32Error("Failed to apply required deny-write ACL on " + targetPath, (int)rc);
                }
            }
        }

        private static IntPtr CreateHardenedJob(bool disableUiLimits)
        {
            IntPtr hJob = Native.CreateJobObjectW(IntPtr.Zero, null);
            if (hJob == IntPtr.Zero)
            {
                throw Win32Error("CreateJobObjectW failed");
            }

            var extInfo = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            extInfo.BasicLimitInformation.LimitFlags = Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            int extSize = Marshal.SizeOf(typeof(Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            IntPtr extPtr = Marshal.AllocHGlobal(extSize);
            try
            {
                Marshal.StructureToPtr(extInfo, extPtr, false);
                if (!Native.SetInformationJobObject(hJob, Native.JobObjectExtendedLimitInformation, extPtr, (uint)extSize))
                {
                    throw Win32Error("SetInformationJobObject(ExtendedLimit) failed");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(extPtr);
            }

            if (!disableUiLimits)
            {
                var uiInfo = new Native.JOBOBJECT_BASIC_UI_RESTRICTIONS();
                uiInfo.UIRestrictionsClass =
                    Native.JOB_OBJECT_UILIMIT_READCLIPBOARD |
                    Native.JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
                    Native.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                    Native.JOB_OBJECT_UILIMIT_EXITWINDOWS |
                    Native.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
                int uiSize = Marshal.SizeOf(typeof(Native.JOBOBJECT_BASIC_UI_RESTRICTIONS));
                IntPtr uiPtr = Marshal.AllocHGlobal(uiSize);
                try
                {
                    Marshal.StructureToPtr(uiInfo, uiPtr, false);
                    Native.SetInformationJobObject(hJob, Native.JobObjectBasicUIRestrictions, uiPtr, (uint)uiSize);
                }
                finally
                {
                    Marshal.FreeHGlobal(uiPtr);
                }
            }

            return hJob;
        }

        private static IntPtr BuildUnicodeEnvBlock(string tempDir)
        {
            var env = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                string k = entry.Key as string;
                string v = entry.Value as string;
                if (!string.IsNullOrEmpty(k) && v != null)
                {
                    env[k] = v;
                }
            }
            if (!string.IsNullOrEmpty(tempDir))
            {
                env["TEMP"] = tempDir;
                env["TMP"] = tempDir;
                env["TMPDIR"] = tempDir;
            }

            var sb = new StringBuilder();
            foreach (var kv in env)
            {
                sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            sb.Append('\0');
            byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
            IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            return ptr;
        }

        private static int RunRestricted(Options opts)
        {
            string capSidStr = string.IsNullOrEmpty(opts.CapabilitySid)
                ? DeriveWorkspaceCapabilitySid(opts.Cwd)
                : opts.CapabilitySid;

            IntPtr currentToken;
            if (!Native.OpenProcessToken(
                Native.GetCurrentProcess(),
                Native.TOKEN_DUPLICATE | Native.TOKEN_ASSIGN_PRIMARY | Native.TOKEN_QUERY | Native.TOKEN_ADJUST_DEFAULT,
                out currentToken))
            {
                throw Win32Error("OpenProcessToken failed");
            }

            IntPtr capSidPtr = IntPtr.Zero;
            IntPtr logonSidPtr = IntPtr.Zero;
            IntPtr everyoneSidPtr = IntPtr.Zero;
            IntPtr restrictedToken = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            IntPtr hJob = IntPtr.Zero;
            var pi = new Native.PROCESS_INFORMATION();
            bool resumed = false;

            try
            {
                if (!Native.ConvertStringSidToSidW(capSidStr, out capSidPtr))
                {
                    throw Win32Error("ConvertStringSidToSidW failed");
                }
                if (!Native.ConvertStringSidToSidW("S-1-1-0", out everyoneSidPtr))
                {
                    throw Win32Error("ConvertStringSidToSidW(Everyone) failed");
                }

                if (opts.CheckOnly)
                {
                    bool nestedAc = IsTokenAppContainer(currentToken);
                    int nestedRestricted = GetTokenRestrictedSidCount(currentToken);
                    var testRestrict = new Native.SID_AND_ATTRIBUTES[] {
                        new Native.SID_AND_ATTRIBUTES { Sid = capSidPtr, Attributes = 0 },
                        new Native.SID_AND_ATTRIBUTES { Sid = everyoneSidPtr, Attributes = 0 }
                    };
                    IntPtr testTok;
                    if (!Native.CreateRestrictedToken(currentToken, Native.DISABLE_MAX_PRIVILEGE | Native.WRITE_RESTRICTED, 0, IntPtr.Zero, 0, IntPtr.Zero, (uint)testRestrict.Length, testRestrict, out testTok))
                    {
                        throw Win32Error("CreateRestrictedToken failed");
                    }
                    Native.CloseHandle(testTok);
                    Console.WriteLine(string.Format(
                        "{{\"ok\":true,\"mode\":\"restricted\",\"sid\":\"{0}\",\"nestedAppContainer\":{1},\"nestedRestrictedSids\":{2}}}",
                        capSidStr,
                        nestedAc ? "true" : "false",
                        nestedRestricted));
                    return 0;
                }

                // Fail-closed ACL provisioning
                if (!string.IsNullOrEmpty(opts.TempDir))
                {
                    Directory.CreateDirectory(opts.TempDir);
                    EnsureDirectoryAce(opts.TempDir, capSidPtr, Native.RIGHTS_MODIFY, Native.GRANT_ACCESS, true);
                }
                foreach (string w in opts.WritablePaths)
                {
                    EnsureDirectoryAce(w, capSidPtr, Native.RIGHTS_MODIFY, Native.GRANT_ACCESS, true);
                }
                foreach (string d in opts.DenyWritePaths)
                {
                    EnsurePathDenyWriteAce(d, capSidPtr);
                }

                logonSidPtr = GetLogonSidPtr(currentToken);

                var restrictList = new List<Native.SID_AND_ATTRIBUTES>();
                restrictList.Add(new Native.SID_AND_ATTRIBUTES { Sid = capSidPtr, Attributes = 0 });
                restrictList.Add(new Native.SID_AND_ATTRIBUTES { Sid = everyoneSidPtr, Attributes = 0 });
                if (logonSidPtr != IntPtr.Zero)
                {
                    restrictList.Add(new Native.SID_AND_ATTRIBUTES { Sid = logonSidPtr, Attributes = 0 });
                }

                if (!Native.CreateRestrictedToken(
                    currentToken,
                    Native.DISABLE_MAX_PRIVILEGE | Native.WRITE_RESTRICTED,
                    0, IntPtr.Zero,
                    0, IntPtr.Zero,
                    (uint)restrictList.Count,
                    restrictList.ToArray(),
                    out restrictedToken))
                {
                    throw Win32Error("CreateRestrictedToken failed");
                }

                GrantCapSidOnTokenDefaultDacl(restrictedToken, capSidPtr);

                var si = new Native.STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(Native.STARTUPINFO));
                si.dwFlags = Native.STARTF_USESTDHANDLES;
                si.hStdInput = Native.GetStdHandle(Native.STD_INPUT_HANDLE);
                si.hStdOutput = Native.GetStdHandle(Native.STD_OUTPUT_HANDLE);
                si.hStdError = Native.GetStdHandle(Native.STD_ERROR_HANDLE);

                envBlock = BuildUnicodeEnvBlock(opts.TempDir);
                var cmdLine = new StringBuilder(BuildCommandLine(opts.Command));

                hJob = CreateHardenedJob(opts.DisableUiLimits);

                if (!Native.CreateProcessAsUserW(
                    restrictedToken,
                    null,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    Native.CREATE_SUSPENDED | Native.CREATE_UNICODE_ENVIRONMENT,
                    envBlock,
                    opts.Cwd,
                    ref si,
                    out pi))
                {
                    throw Win32Error("CreateProcessAsUserW failed");
                }

                // Fail-closed: verify Job Object assignment AND child token before resuming
                if (!Native.AssignProcessToJobObject(hJob, pi.hProcess))
                {
                    throw Win32Error("AssignProcessToJobObject failed (aborting fail-closed)");
                }
                VerifyRestrictedChildToken(pi.hProcess);

                if (Native.ResumeThread(pi.hThread) == uint.MaxValue)
                {
                    throw Win32Error("ResumeThread failed");
                }
                resumed = true;
                Native.WaitForSingleObject(pi.hProcess, Native.INFINITE);

                uint exitCode;
                if (!Native.GetExitCodeProcess(pi.hProcess, out exitCode))
                {
                    return 1;
                }
                return unchecked((int)exitCode);
            }
            finally
            {
                if (!resumed && pi.hProcess != IntPtr.Zero)
                {
                    Native.TerminateProcess(pi.hProcess, 1);
                }
                if (pi.hThread != IntPtr.Zero) Native.CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) Native.CloseHandle(pi.hProcess);
                if (hJob != IntPtr.Zero) Native.CloseHandle(hJob);
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
                if (restrictedToken != IntPtr.Zero) Native.CloseHandle(restrictedToken);
                if (logonSidPtr != IntPtr.Zero) Native.LocalFree(logonSidPtr);
                if (everyoneSidPtr != IntPtr.Zero) Native.LocalFree(everyoneSidPtr);
                if (capSidPtr != IntPtr.Zero) Native.LocalFree(capSidPtr);
                Native.CloseHandle(currentToken);
            }
        }

        private static IntPtr EnsureAppContainerSid(string profileName)
        {
            IntPtr acSid = IntPtr.Zero;
            int hr = Native.CreateAppContainerProfile(
                profileName,
                "Pi CLI Sandbox",
                "Zero-network strict per-workspace AppContainer sandbox for Pi CLI",
                IntPtr.Zero,
                0,
                out acSid);

            if (hr == Native.S_OK && acSid != IntPtr.Zero)
            {
                return acSid;
            }
            if (hr == Native.HRESULT_ERROR_ALREADY_EXISTS)
            {
                hr = Native.DeriveAppContainerSidFromAppContainerName(profileName, out acSid);
                if (hr == Native.S_OK && acSid != IntPtr.Zero)
                {
                    return acSid;
                }
            }
            throw new Win32Exception(hr, string.Format("CreateAppContainerProfile/Derive failed (HRESULT=0x{0:X8})", hr));
        }

        private static int RunAppContainer(Options opts)
        {
            string profileName = string.IsNullOrEmpty(opts.ProfileName)
                ? DeriveWorkspaceProfileName(opts.Cwd)
                : opts.ProfileName;

            IntPtr curTok;
            bool nestedAc = false;
            if (Native.OpenProcessToken(Native.GetCurrentProcess(), Native.TOKEN_QUERY, out curTok))
            {
                nestedAc = IsTokenAppContainer(curTok);
                Native.CloseHandle(curTok);
            }

            IntPtr acSidPtr = EnsureAppContainerSid(profileName);
            IntPtr attrList = IntPtr.Zero;
            IntPtr secCapPtr = IntPtr.Zero;
            IntPtr envBlock = IntPtr.Zero;
            IntPtr hJob = IntPtr.Zero;
            var pi = new Native.PROCESS_INFORMATION();
            bool resumed = false;

            try
            {
                string acSidStr = SidPtrToString(acSidPtr);
                if (opts.CheckOnly)
                {
                    Console.WriteLine(string.Format(
                        "{{\"ok\":true,\"mode\":\"appcontainer\",\"sid\":\"{0}\",\"profile\":\"{1}\",\"nestedAppContainer\":{2}}}",
                        acSidStr,
                        profileName,
                        nestedAc ? "true" : "false"));
                    return 0;
                }

                if (nestedAc)
                {
                    throw new InvalidOperationException(
                        "Cannot spawn an AppContainer from inside an existing AppContainer (fail-closed). Run Pi from a normal Windows terminal.");
                }

                // Fail-closed ACL provisioning
                if (!string.IsNullOrEmpty(opts.TempDir))
                {
                    Directory.CreateDirectory(opts.TempDir);
                    EnsureDirectoryAce(opts.TempDir, acSidPtr, Native.RIGHTS_MODIFY, Native.GRANT_ACCESS, true);
                }
                foreach (string w in opts.WritablePaths)
                {
                    EnsureDirectoryAce(w, acSidPtr, Native.RIGHTS_MODIFY, Native.GRANT_ACCESS, true);
                }
                foreach (string r in opts.ReadablePaths)
                {
                    // Extra readable dirs may be system/admin-owned; best-effort for system dirs
                    EnsureDirectoryAce(r, acSidPtr, Native.RIGHTS_READ_EXEC, Native.GRANT_ACCESS, false);
                }
                foreach (string d in opts.DenyWritePaths)
                {
                    EnsurePathDenyWriteAce(d, acSidPtr);
                }

                var secCaps = new Native.SECURITY_CAPABILITIES
                {
                    AppContainerSid = acSidPtr,
                    Capabilities = IntPtr.Zero,
                    CapabilityCount = 0, // ZERO capabilities => Windows kernel/WFP blocks ALL network sockets
                    Reserved = 0
                };
                secCapPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Native.SECURITY_CAPABILITIES)));
                Marshal.StructureToPtr(secCaps, secCapPtr, false);

                IntPtr attrSize = IntPtr.Zero;
                Native.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);
                attrList = Marshal.AllocHGlobal(attrSize);
                if (!Native.InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize))
                {
                    throw Win32Error("InitializeProcThreadAttributeList failed");
                }
                if (!Native.UpdateProcThreadAttribute(
                    attrList,
                    0,
                    Native.PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    secCapPtr,
                    new IntPtr(Marshal.SizeOf(typeof(Native.SECURITY_CAPABILITIES))),
                    IntPtr.Zero,
                    IntPtr.Zero))
                {
                    throw Win32Error("UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed");
                }

                var siEx = new Native.STARTUPINFOEX();
                siEx.StartupInfo.cb = Marshal.SizeOf(typeof(Native.STARTUPINFOEX));
                siEx.StartupInfo.dwFlags = Native.STARTF_USESTDHANDLES;
                siEx.StartupInfo.hStdInput = Native.GetStdHandle(Native.STD_INPUT_HANDLE);
                siEx.StartupInfo.hStdOutput = Native.GetStdHandle(Native.STD_OUTPUT_HANDLE);
                siEx.StartupInfo.hStdError = Native.GetStdHandle(Native.STD_ERROR_HANDLE);
                siEx.lpAttributeList = attrList;

                envBlock = BuildUnicodeEnvBlock(opts.TempDir);
                var cmdLine = new StringBuilder(BuildCommandLine(opts.Command));
                hJob = CreateHardenedJob(true);

                if (!Native.CreateProcessW(
                    null,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    true,
                    Native.EXTENDED_STARTUPINFO_PRESENT | Native.CREATE_SUSPENDED | Native.CREATE_UNICODE_ENVIRONMENT,
                    envBlock,
                    opts.Cwd,
                    ref siEx,
                    out pi))
                {
                    throw Win32Error("CreateProcessW(AppContainer) failed");
                }

                // Fail-closed: verify Job Object assignment AND AppContainer token before resuming
                if (!Native.AssignProcessToJobObject(hJob, pi.hProcess))
                {
                    throw Win32Error("AssignProcessToJobObject failed (aborting fail-closed)");
                }
                VerifyAppContainerChildToken(pi.hProcess, acSidStr);

                if (Native.ResumeThread(pi.hThread) == uint.MaxValue)
                {
                    throw Win32Error("ResumeThread failed");
                }
                resumed = true;
                Native.WaitForSingleObject(pi.hProcess, Native.INFINITE);

                uint exitCode;
                if (!Native.GetExitCodeProcess(pi.hProcess, out exitCode))
                {
                    return 1;
                }
                return unchecked((int)exitCode);
            }
            finally
            {
                if (!resumed && pi.hProcess != IntPtr.Zero)
                {
                    Native.TerminateProcess(pi.hProcess, 1);
                }
                if (pi.hThread != IntPtr.Zero) Native.CloseHandle(pi.hThread);
                if (pi.hProcess != IntPtr.Zero) Native.CloseHandle(pi.hProcess);
                if (hJob != IntPtr.Zero) Native.CloseHandle(hJob);
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
                if (attrList != IntPtr.Zero)
                {
                    Native.DeleteProcThreadAttributeList(attrList);
                    Marshal.FreeHGlobal(attrList);
                }
                if (secCapPtr != IntPtr.Zero) Marshal.FreeHGlobal(secCapPtr);
                if (acSidPtr != IntPtr.Zero) Native.FreeSid(acSidPtr);
            }
        }

        public static int Main(string[] args)
        {
            try
            {
                var opts = ParseArgs(args);
                if (!opts.CheckOnly && opts.Command.Count == 0)
                {
                    Console.Error.WriteLine("Error: no command specified after --");
                    PrintUsage();
                    return 2;
                }
                if (opts.Mode == "restricted")
                {
                    return RunRestricted(opts);
                }
                if (opts.Mode == "appcontainer")
                {
                    return RunAppContainer(opts);
                }
                Console.Error.WriteLine("Unknown --mode: " + opts.Mode);
                return 2;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[pi-win-sandbox] fatal: " + ex.Message);
                return 125;
            }
        }
    }
}

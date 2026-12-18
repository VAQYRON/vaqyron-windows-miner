using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

// No service names, command lines or caller identity are accepted from the UI.
internal static class StartTestnet
{
    internal const string Core = "VAQYRON-Testnet-Core", Miner = "VAQYRON-Testnet-Miner";
    const string Installed = @"C:\Program Files\VAQYRON\gui\StartTestnet.exe";
    const string Python = @"C:\Program Files\VAQYRON\python\python.exe";
    const string Descriptor = @"C:\ProgramData\VAQYRON\testnet\config\hybrid-runtime.json";
    const int Denied = 10, Invalid = 11, Failed = 12, Busy = 13;
    const uint QueryConfig = 1, QueryStatus = 4, Start = 16;

    [StructLayout(LayoutKind.Sequential)]
    struct Config {
        public uint type, start, error;
        public IntPtr command, group;
        public uint tag;
        public IntPtr dependencies, account, display;
    }

    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, uint length, out uint needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
    static extern bool QueryServiceConfig2(IntPtr service, uint level, out uint value, uint length, out uint needed);
    [DllImport("advapi32.dll")]
    static extern bool QueryServiceStatusEx(IntPtr service, uint level, [Out] uint[] status, uint length, out uint needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool StartService(IntPtr service, uint count, IntPtr args);

    internal static bool Allowed(string sid, string[] policy, bool admin, int arguments, string location)
    {
        return admin && arguments == 0 && policy != null && policy.Length == 1 &&
            !String.IsNullOrEmpty(sid) && sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) &&
            sid == policy[0] && String.Equals(location, Installed, StringComparison.OrdinalIgnoreCase);
    }

    internal static bool Matches(string name, string command, string account, string dependency,
                                 uint type, uint start, uint sidType)
    {
        if (name != Core && name != Miner) return false;
        string prefix = "\"" + Python + "\" -I -B -m miner.hybrid_service --role " +
            (name == Core ? "core" : "miner") + " --descriptor-file ";
        return type == 16 && start == 3 && sidType == 3 &&
            String.Equals(account, @"NT SERVICE\" + name, StringComparison.OrdinalIgnoreCase) &&
            String.Equals(dependency, name == Core ? "RpcSs" : Core, StringComparison.OrdinalIgnoreCase) &&
            (command == prefix + "\"" + Descriptor + "\"" || command == prefix + Descriptor);
    }

    static bool Verified(IntPtr service, string name)
    {
        if (service == IntPtr.Zero) return false;
        IntPtr p = Marshal.AllocHGlobal(8192);
        try {
            uint size, sidType;
            if (!QueryServiceConfig(service, p, 8192, out size) ||
                !QueryServiceConfig2(service, 5, out sidType, 4, out size)) return false;
            Config c = (Config)Marshal.PtrToStructure(p, typeof(Config));
            string dep = Marshal.PtrToStringUni(c.dependencies);
            return !String.IsNullOrEmpty(dep) && Marshal.ReadInt16(c.dependencies, (dep.Length+1)*2) == 0 &&
                Matches(name, Marshal.PtrToStringUni(c.command), Marshal.PtrToStringUni(c.account),
                        dep, c.type, c.start, sidType);
        } finally { Marshal.FreeHGlobal(p); }
    }

    static uint State(IntPtr service)
    {
        uint size;
        uint[] status = new uint[9];
        if (!QueryServiceStatusEx(service, 0, status, 36, out size)) throw new IOException();
        return status[1];
    }

    internal static int Request(bool coreVerified, bool minerVerified, uint coreState,
                                uint minerState, Func<int> startMiner)
    {
        if (!coreVerified || !minerVerified) return Invalid;
        if (minerState == 4 || minerState == 2) return 0;
        if (minerState != 1 || (coreState != 1 && coreState != 4)) return Busy;
        // The SCM starts the verified Core dependency. No independent Core start permission.
        int error = startMiner();
        return error == 0 || error == 1056 ? 0 : Failed;
    }

    static int Main(string[] args)
    {
        try {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\VAQYRON\Testnet", false)) {
                if (key == null || !Allowed(id.User.Value, key.GetValue("GuiOperatorSids") as string[],
                        new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator),
                        args.Length, Assembly.GetExecutingAssembly().Location)) return Denied;
            }
            IntPtr manager = OpenSCManager(null,null,1);
            if (manager == IntPtr.Zero) return Failed;
            IntPtr core = IntPtr.Zero, miner = IntPtr.Zero;
            try {
                core = OpenService(manager, Core, QueryStatus | QueryConfig);
                miner = OpenService(manager, Miner, QueryStatus | QueryConfig | Start);
                if (core == IntPtr.Zero || miner == IntPtr.Zero) return Invalid;
                return Request(Verified(core,Core),Verified(miner,Miner),State(core),State(miner),
                    delegate { return StartService(miner,0,IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error(); });
            } finally {
                if (miner != IntPtr.Zero) CloseServiceHandle(miner);
                if (core != IntPtr.Zero) CloseServiceHandle(core);
                CloseServiceHandle(manager);
            }
        } catch (Exception) { return Failed; }
    }
}

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace WinSlim.Core;

public static class PrivilegeEscalator
{
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint TOKEN_DUPLICATE = 0x0002;
    private const uint TOKEN_IMPERSONATE = 0x0004;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int ERROR_NOT_ALL_ASSIGNED = 1300;
    private const int ERROR_NO_TOKEN = 1008;

    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_START = 0x0010;
    private const uint SC_STATUS_PROCESS_INFO = 0;
    private const uint SERVICE_RUNNING = 0x00000004;

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int SecurityImpersonation = 2;
    private const int TokenImpersonation = 2;

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenThreadToken(
        IntPtr threadHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool openAsSelf,
        out IntPtr tokenHandle);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentThread();

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState,
        int bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartService(IntPtr hService, int dwNumServiceArgs, IntPtr lpServiceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr hService,
        uint infoLevel,
        out SERVICE_STATUS_PROCESS lpBuffer,
        int cbBufSize,
        out int pcbBytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ImpersonateLoggedOnUser(IntPtr hToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RevertToSelf();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct TOKEN_PRIVILEGES
    {
        public int PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public int dwProcessId;
        public uint dwServiceFlags;
    }

    public static void EnableHiveAndOwnershipPrivileges()
    {
        string[] privileges =
        [
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeTakeOwnershipPrivilege",
            "SeSecurityPrivilege",
            "SeDebugPrivilege",
            "SeImpersonatePrivilege"
        ];

        foreach (string priv in privileges)
        {
            EnablePrivilege(priv);
        }
    }

    public static bool EnablePrivilege(string privilege)
    {
        IntPtr hToken = IntPtr.Zero;

        if (!OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, true, out hToken))
        {
            if (Marshal.GetLastWin32Error() != ERROR_NO_TOKEN)
                return false;

            if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out hToken))
                return false;
        }

        try
        {
            if (!LookupPrivilegeValue(null, privilege, out LUID luid))
                return false;

            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };

            if (!AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;

            return Marshal.GetLastWin32Error() != ERROR_NOT_ALL_ASSIGNED;
        }
        finally
        {
            if (hToken != IntPtr.Zero)
                CloseHandle(hToken);
        }
    }

    private static IntPtr DuplicateProcessImpersonationToken(int pid)
    {
        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"OpenProcess(PID {pid}) failed.");

        IntPtr hProcToken = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_QUERY, out hProcToken))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"OpenProcessToken(PID {pid}) failed.");

            if (!DuplicateTokenEx(
                hProcToken,
                TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                IntPtr.Zero,
                SecurityImpersonation,
                TokenImpersonation,
                out IntPtr hDupToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"DuplicateTokenEx(PID {pid}) failed.");
            }

            return hDupToken;
        }
        finally
        {
            if (hProcToken != IntPtr.Zero) CloseHandle(hProcToken);
            CloseHandle(hProcess);
        }
    }

    private static int EnsureServiceRunningAndGetPid(IntPtr hService)
    {
        int bytesNeeded;
        if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, out SERVICE_STATUS_PROCESS status, Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out bytesNeeded))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx(TrustedInstaller) failed.");

        if (status.dwCurrentState != SERVICE_RUNNING)
        {
            if (!StartService(hService, 0, IntPtr.Zero))
            {
                int err = Marshal.GetLastWin32Error();
                if (err != 1056)
                    throw new Win32Exception(err, "StartService(TrustedInstaller) failed.");
            }

            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (DateTime.UtcNow < deadline)
            {
                Thread.Sleep(200);
                if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, out status, Marshal.SizeOf<SERVICE_STATUS_PROCESS>(), out bytesNeeded))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceStatusEx polling failed.");

                if (status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId > 0)
                    return status.dwProcessId;
            }

            throw new TimeoutException("Timed out waiting for TrustedInstaller service to start.");
        }

        if (status.dwProcessId <= 0)
            throw new InvalidOperationException("TrustedInstaller is running but returned an invalid PID.");

        return status.dwProcessId;
    }

    public static IDisposable ImpersonateTrustedInstaller()
    {
        if (!EnablePrivilege("SeDebugPrivilege"))
            throw new InvalidOperationException("Failed to enable SeDebugPrivilege. Ensure WinSlim.Cli is running as an elevated Administrator.");

        EnableHiveAndOwnershipPrivileges();

        Process[] winlogonProcs = Process.GetProcessesByName("winlogon");
        if (winlogonProcs.Length == 0)
            throw new InvalidOperationException("Could not find winlogon.exe to acquire SYSTEM token.");

        IntPtr hSystemToken = IntPtr.Zero;
        IntPtr hTiToken = IntPtr.Zero;
        IntPtr hScm = IntPtr.Zero;
        IntPtr hService = IntPtr.Zero;

        try
        {
            hSystemToken = DuplicateProcessImpersonationToken(winlogonProcs[0].Id);
            if (!ImpersonateLoggedOnUser(hSystemToken))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ImpersonateLoggedOnUser(SYSTEM) failed.");

            hScm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (hScm == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager failed.");

            hService = OpenService(hScm, "TrustedInstaller", SERVICE_QUERY_STATUS | SERVICE_START);
            if (hService == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenService(TrustedInstaller) failed.");

            int tiPid = EnsureServiceRunningAndGetPid(hService);

            hTiToken = DuplicateProcessImpersonationToken(tiPid);
            if (!ImpersonateLoggedOnUser(hTiToken))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ImpersonateLoggedOnUser(TrustedInstaller) failed.");

            EnableHiveAndOwnershipPrivileges();

            return new ImpersonationScope(hTiToken);
        }
        catch
        {
            RevertToSelf();
            if (hTiToken != IntPtr.Zero) CloseHandle(hTiToken);
            throw;
        }
        finally
        {
            if (hSystemToken != IntPtr.Zero) CloseHandle(hSystemToken);
            if (hService != IntPtr.Zero) CloseServiceHandle(hService);
            if (hScm != IntPtr.Zero) CloseServiceHandle(hScm);
            foreach (var p in winlogonProcs) p.Dispose();
        }
    }

    private sealed class ImpersonationScope(IntPtr hToken) : IDisposable
    {
        private IntPtr _hToken = hToken;

        public void Dispose()
        {
            if (_hToken != IntPtr.Zero)
            {
                RevertToSelf();
                CloseHandle(_hToken);
                _hToken = IntPtr.Zero;
            }
        }
    }
}

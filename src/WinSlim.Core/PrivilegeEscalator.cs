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
            "SeDebugPrivilege"
        ];

        foreach (string priv in privileges)
        {
            EnablePrivilege(priv);
        }
    }

    public static bool EnablePrivilege(string privilege)
    {
        if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr hToken))
            return false;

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

    public static IDisposable ImpersonateTrustedInstaller()
    {
        EnableHiveAndOwnershipPrivileges();

        IntPtr hScm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (hScm == IntPtr.Zero)
            throw new InvalidOperationException($"OpenSCManager failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

        IntPtr hService = IntPtr.Zero;
        IntPtr hProcess = IntPtr.Zero;
        IntPtr hProcToken = IntPtr.Zero;
        IntPtr hDupToken = IntPtr.Zero;

        try
        {
            hService = OpenService(hScm, "TrustedInstaller", SERVICE_QUERY_STATUS | SERVICE_START);
            if (hService == IntPtr.Zero)
                throw new InvalidOperationException($"OpenService(TrustedInstaller) failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            int tiPid = EnsureServiceRunningAndGetPid(hService);

            hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, tiPid);
            if (hProcess == IntPtr.Zero)
                throw new InvalidOperationException($"OpenProcess(TrustedInstaller PID {tiPid}) failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            if (!OpenProcessToken(hProcess, TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE, out hProcToken))
                throw new InvalidOperationException($"OpenProcessToken(TrustedInstaller) failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            if (!DuplicateTokenEx(hProcToken, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, IntPtr.Zero, SecurityImpersonation, TokenImpersonation, out hDupToken))
                throw new InvalidOperationException($"DuplicateTokenEx(TrustedInstaller) failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            if (!ImpersonateLoggedOnUser(hDupToken))
                throw new InvalidOperationException($"ImpersonateLoggedOnUser(TrustedInstaller) failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            return new ImpersonationScope(hDupToken);
        }
        catch
        {
            if (hDupToken != IntPtr.Zero) CloseHandle(hDupToken);
            throw;
        }
        finally
        {
            if (hProcToken != IntPtr.Zero) CloseHandle(hProcToken);
            if (hProcess != IntPtr.Zero) CloseHandle(hProcess);
            if (hService != IntPtr.Zero) CloseServiceHandle(hService);
            CloseServiceHandle(hScm);
        }
    }

    private static int EnsureServiceRunningAndGetPid(IntPtr hService)
    {
        int size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();

        for (int attempt = 0; attempt < 30; attempt++)
        {
            if (!QueryServiceStatusEx(hService, SC_STATUS_PROCESS_INFO, out SERVICE_STATUS_PROCESS status, size, out _))
                throw new InvalidOperationException($"QueryServiceStatusEx failed (Win32 Error: {Marshal.GetLastWin32Error()}).");

            if (status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId > 0)
                return status.dwProcessId;

            if (attempt == 0)
            {
                StartService(hService, 0, IntPtr.Zero);
            }

            Thread.Sleep(200);
        }

        throw new TimeoutException("Timed out waiting for TrustedInstaller service to start.");
    }

    private sealed class ImpersonationScope(IntPtr tokenHandle) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            RevertToSelf();
            if (tokenHandle != IntPtr.Zero)
                CloseHandle(tokenHandle);
        }
    }
}

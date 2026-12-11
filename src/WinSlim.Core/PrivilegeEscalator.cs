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

    private const uint SC_MANAGER_CONNECT = 0x0001;
    private const uint SERVICE_QUERY_STATUS = 0x0004;
    private const uint SERVICE_START = 0x0010;
    private const uint SC_STATUS_PROCESS_INFO = 0;
    private const uint SERVICE_RUNNING = 0x00000004;

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int SecurityImpersonation = 2;
    private const int TokenImpersonation = 2;

    // ... [Keep existing P/Invoke declarations and structs] ...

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

    private static IntPtr DuplicateProcessImpersonationToken(int pid)
    {
        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), $"OpenProcess(PID {pid}) failed.");

        IntPtr hProcToken = IntPtr.Zero;
        try
        {
            // Only request TOKEN_DUPLICATE | TOKEN_QUERY on the primary token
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

    public static IDisposable ImpersonateTrustedInstaller()
    {
        EnableHiveAndOwnershipPrivileges();

        // Step 1: Escalate current thread to NT AUTHORITY\SYSTEM via winlogon.exe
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

            // Step 2: Now running as SYSTEM, start TrustedInstaller and steal its token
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

    // ... [Keep EnsureServiceRunningAndGetPid and ImpersonationScope] ...
}

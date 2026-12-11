param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [Parameter(Mandatory=$false)][string]$Arguments = ""
)

$ErrorActionPreference = "Stop"

$code = @"
using System;
using System.IO;
using System.Text;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public class TiRunner
{
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessWithTokenW(IntPtr hToken, int dwLogonFlags, string lpApplicationName, string lpCommandLine, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CreatePipe(out SafeFileHandle hReadPipe, out SafeFileHandle hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetHandleInformation(SafeFileHandle hObject, uint dwMask, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID Luid; public uint Attributes; }

    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId; }

    static void EnablePrivilege(IntPtr token, string privName)
    {
        if (!LookupPrivilegeValue(null, privName, out LUID luid))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 0x00000002 };
        if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public static int Run(int tiPid, string exePath, string args)
    {
        IntPtr curToken;
        if (!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x0028, out curToken))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        EnablePrivilege(curToken, "SeDebugPrivilege");
        EnablePrivilege(curToken, "SeImpersonatePrivilege");

        var tiProc = System.Diagnostics.Process.GetProcessById(tiPid);
        IntPtr tiToken;
        if (!OpenProcessToken(tiProc.Handle, 0x0002 | 0x0008, out tiToken))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        IntPtr dupToken;
        if (!DuplicateTokenEx(tiToken, 0x02000000, IntPtr.Zero, 2, 1, out dupToken))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        EnablePrivilege(dupToken, "SeBackupPrivilege");
        EnablePrivilege(dupToken, "SeRestorePrivilege");
        EnablePrivilege(dupToken, "SeTakeOwnershipPrivilege");

        var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), bInheritHandle = true };
        CreatePipe(out SafeFileHandle outRead, out SafeFileHandle outWrite, ref sa, 0);
        SetHandleInformation(outRead, 1, 0);

        var si = new STARTUPINFO
        {
            cb = Marshal.SizeOf(typeof(STARTUPINFO)),
            dwFlags = 0x00000101,
            wShowWindow = 0,
            hStdOutput = outWrite.DangerousGetHandle(),
            hStdError = outWrite.DangerousGetHandle()
        };

        string cmdLine = "\"" + exePath + "\" " + args;
        if (!CreateProcessWithTokenW(dupToken, 0, null, cmdLine, 0x08000000, IntPtr.Zero, Environment.CurrentDirectory, ref si, out PROCESS_INFORMATION pi))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        outWrite.Dispose();
        using (var reader = new StreamReader(new FileStream(outRead, FileAccess.Read), Encoding.UTF8))
        {
            string line;
            while ((line = reader.ReadLine()) != null)
                Console.WriteLine(line);
        }

        WaitForSingleObject(pi.hProcess, 0xFFFFFFFF);
        GetExitCodeProcess(pi.hProcess, out uint exitCode);

        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CloseHandle(dupToken);
        CloseHandle(tiToken);
        CloseHandle(curToken);

        return (int)exitCode;
    }
}
"@

Add-Type -TypeDefinition $code

sc.exe config TrustedInstaller start= demand | Out-Null
Start-Service -Name TrustedInstaller -ErrorAction SilentlyContinue
$tiProcess = Get-Process -Name TrustedInstaller -ErrorAction Stop | Select-Object -First 1

$resolvedExe = (Resolve-Path $FilePath).Path
$exitCode = [TiRunner]::Run($tiProcess.Id, $resolvedExe, $Arguments)
exit $exitCode


using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace WinSlim.Core;

public static class HiveEditor
{
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int RegLoadKey(IntPtr hKey, string lpSubKey, string lpFile);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int RegUnLoadKey(IntPtr hKey, string lpSubKey);

    private static readonly IntPtr HKEY_LOCAL_MACHINE = new(unchecked((int)0x80000002));
    private const string TempSoftwareHive = "WINSLIM_OFFLINE_SOFTWARE";

    public static Dictionary<string, int> ReadCbsPackageVisibilities(string mountDir)
    {
        PrivilegeEscalator.EnableHiveAndOwnershipPrivileges();

        string softwareHivePath = Path.Combine(mountDir, @"Windows\System32\config\SOFTWARE");
        if (!File.Exists(softwareHivePath))
            throw new FileNotFoundException($"Offline SOFTWARE hive not found at: {softwareHivePath}");

        var visibilities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        // Ensure no stale hive mount exists from an interrupted run
        RegUnLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive);

        int res = RegLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive, softwareHivePath);
        if (res != 0)
            throw new InvalidOperationException($"Failed to load offline SOFTWARE hive (Win32 Error: {res}).");

        try
        {
            string cbsPath = $@"{TempSoftwareHive}\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
            using RegistryKey? packagesKey = Registry.LocalMachine.OpenSubKey(cbsPath, writable: false);
            if (packagesKey != null)
            {
                foreach (string pkgName in packagesKey.GetSubKeyNames())
                {
                    using RegistryKey? pkgSubKey = packagesKey.OpenSubKey(pkgName, writable: false);
                    int vis = 2;
                    if (pkgSubKey?.GetValue("Visibility") is int val)
                        vis = val;

                    visibilities[pkgName] = vis;
                }
            }
        }
        finally
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            RegUnLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive);
        }

        return visibilities;
    }
}

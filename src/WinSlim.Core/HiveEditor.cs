using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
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
    private const string TempComponentsHive = "WINSLIM_OFFLINE_COMPONENTS";
    private static readonly SecurityIdentifier AdminSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public static Dictionary<string, int> ReadCbsPackageVisibilities(string mountDir)
    {
        PrivilegeEscalator.EnableHiveAndOwnershipPrivileges();

        string softwareHivePath = Path.Combine(mountDir, @"Windows\System32\config\SOFTWARE");
        if (!File.Exists(softwareHivePath))
            throw new FileNotFoundException($"Offline SOFTWARE hive not found at: {softwareHivePath}");

        var visibilities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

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

    public static void CleanOfflineHives(
        string mountDir,
        IEnumerable<string> removedPackageNames,
        IEnumerable<string> removedManifestStems,
        IEnumerable<string> removedAssemblyNames)
    {
        var pkgSet = new HashSet<string>(removedPackageNames, StringComparer.OrdinalIgnoreCase);
        var stemSet = new HashSet<string>(removedManifestStems, StringComparer.OrdinalIgnoreCase);
        var asmSet = new HashSet<string>(removedAssemblyNames, StringComparer.OrdinalIgnoreCase);

        if (pkgSet.Count == 0 && stemSet.Count == 0 && asmSet.Count == 0)
            return;

        using IDisposable tiScope = PrivilegeEscalator.ImpersonateTrustedInstaller();

        if (pkgSet.Count > 0)
        {
            CleanSoftwareCbsKeys(mountDir, pkgSet);
        }

        if (stemSet.Count > 0 || asmSet.Count > 0)
        {
            CleanComponentsHiveKeys(mountDir, stemSet, asmSet);
        }
    }

    private static void CleanSoftwareCbsKeys(string mountDir, HashSet<string> pkgSet)
    {
        string softwareHivePath = Path.Combine(mountDir, @"Windows\System32\config\SOFTWARE");
        if (!File.Exists(softwareHivePath))
            throw new FileNotFoundException($"Offline SOFTWARE hive not found at: {softwareHivePath}");

        RegUnLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive);
        int res = RegLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive, softwareHivePath);
        if (res != 0)
            throw new InvalidOperationException($"Failed to load offline SOFTWARE hive for cleanup (Win32 Error: {res}).");

        try
        {
            string cbsBase = $@"{TempSoftwareHive}\Microsoft\Windows\CurrentVersion\Component Based Servicing";
            DeleteMatchingSubKeys($@"{cbsBase}\Packages", pkgSet, "[CBS-Packages]");
            DeleteMatchingSubKeys($@"{cbsBase}\PackageIndex", pkgSet, "[CBS-PackageIndex]");
        }
        finally
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            RegUnLoadKey(HKEY_LOCAL_MACHINE, TempSoftwareHive);
        }
    }

    private static void CleanComponentsHiveKeys(
        string mountDir,
        HashSet<string> stemSet,
        HashSet<string> asmSet)
    {
        string compHivePath = Path.Combine(mountDir, @"Windows\System32\config\COMPONENTS");
        if (!File.Exists(compHivePath))
            return;

        RegUnLoadKey(HKEY_LOCAL_MACHINE, TempComponentsHive);
        int res = RegLoadKey(HKEY_LOCAL_MACHINE, TempComponentsHive, compHivePath);
        if (res != 0)
            throw new InvalidOperationException($"Failed to load offline COMPONENTS hive for cleanup (Win32 Error: {res}).");

        try
        {
            if (stemSet.Count > 0)
            {
                DeleteMatchingSubKeys($@"{TempComponentsHive}\DerivedData\Components", stemSet, "[COMPONENTS]");
            }

            if (asmSet.Count > 0)
            {
                using RegistryKey? winnersRoot = Registry.LocalMachine.OpenSubKey(
                    $@"{TempComponentsHive}\Winners",
                    RegistryKeyPermissionCheck.ReadWriteSubTree,
                    RegistryRights.FullControl);

                if (winnersRoot != null)
                {
                    foreach (string winKey in winnersRoot.GetSubKeyNames())
                    {
                        bool isMatch = asmSet.Any(asm =>
                        {
                            string norm = asm.ToLowerInvariant();
                            if (norm.Length > 40)
                                norm = norm.Substring(0, 18) + ".." + norm.Substring(norm.Length - 18);

                            return winKey.Contains(norm, StringComparison.OrdinalIgnoreCase) ||
                                   winKey.Contains(asm, StringComparison.OrdinalIgnoreCase);
                        });

                        if (isMatch)
                        {
                            Console.WriteLine($"[WINNERS] Removing: {winKey}");
                            TakeOwnershipRecursive(winnersRoot, winKey);
                            winnersRoot.DeleteSubKeyTree(winKey, throwOnMissingSubKey: false);
                        }
                    }
                }
            }
        }
        finally
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            RegUnLoadKey(HKEY_LOCAL_MACHINE, TempComponentsHive);
        }
    }

    private static void DeleteMatchingSubKeys(string parentPath, HashSet<string> targetNames, string logPrefix)
    {
        using RegistryKey? rootKey = Registry.LocalMachine.OpenSubKey(
            parentPath,
            RegistryKeyPermissionCheck.ReadWriteSubTree,
            RegistryRights.FullControl);

        if (rootKey == null)
            return;

        foreach (string subKey in rootKey.GetSubKeyNames())
        {
            if (!targetNames.Contains(subKey))
                continue;

            Console.WriteLine($"{logPrefix} Removing: {subKey}");
            TakeOwnershipRecursive(rootKey, subKey);
            rootKey.DeleteSubKeyTree(subKey, throwOnMissingSubKey: false);
        }
    }

    private static void TakeOwnershipRecursive(RegistryKey parent, string subKeyName)
    {
        try
        {
            using RegistryKey? key = parent.OpenSubKey(
                subKeyName,
                RegistryKeyPermissionCheck.ReadWriteSubTree,
                RegistryRights.TakeOwnership | RegistryRights.ChangePermissions | RegistryRights.EnumerateSubKeys);

            if (key == null)
                return;

            RegistrySecurity rs = key.GetAccessControl();
            rs.SetOwner(AdminSid);
            rs.AddAccessRule(new RegistryAccessRule(
                AdminSid,
                RegistryRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            key.SetAccessControl(rs);

            foreach (string child in key.GetSubKeyNames())
            {
                TakeOwnershipRecursive(key, child);
            }
        }
        catch
        {
            // Ignore keys already accessible under TrustedInstaller impersonation
        }
    }
}

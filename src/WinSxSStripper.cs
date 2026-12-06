using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using System.Security.AccessControl;
using Microsoft.Win32;

namespace WinSxSStripper
{
    class Program
    {
        [StructLayout(LayoutKind.Sequential)]
        struct DELTA_INPUT
        {
            public IntPtr lpStart;
            public UIntPtr uSize;
            [MarshalAs(UnmanagedType.Bool)]
            public bool Editable;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct DELTA_OUTPUT
        {
            public IntPtr lpStart;
            public UIntPtr uSize;
        }

        [DllImport("msdelta.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool ApplyDeltaB(long ApplyFlags, DELTA_INPUT Source, DELTA_INPUT Delta, out DELTA_OUTPUT lpTarget);

        [DllImport("msdelta.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool DeltaFree(IntPtr lpMemory);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern int RegLoadKey(IntPtr hKey, string lpSubKey, string lpFile);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern int RegUnLoadKey(IntPtr hKey, string lpSubKey);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        struct TokPriv1Luid
        {
            public int Count;
            public long Luid;
            public int Attr;
        }

        static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
        static readonly SecurityIdentifier AdminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        const string COMP_HIVE_NAME = "WIM_COMPONENTS";

        static int deletedFilesCount = 0;
        static int deletedDirsCount = 0;

        static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: WinSxSStripper.exe <MountDir> <AssemblyListTxt>");
                return 1;
            }

            string mountDir = Path.GetFullPath(args[0].TrimEnd('\\', '/'));
            string listPath = Path.GetFullPath(args[1]);
            string manifestsDir = Path.Combine(mountDir, @"Windows\WinSxS\Manifests");
            string winsxsDir = Path.Combine(mountDir, @"Windows\WinSxS");
            string compHiveFile = Path.Combine(mountDir, @"Windows\System32\config\COMPONENTS");

            if (!Directory.Exists(manifestsDir) || !File.Exists(compHiveFile))
            {
                Console.Error.WriteLine("[ERROR] Valid mounted Windows image not found at: " + mountDir);
                return 1;
            }

            var targetNames = File.ReadAllLines(listPath)
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith(";") && !l.StartsWith("#"))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (targetNames.Count == 0)
            {
                Console.WriteLine("[INFO] Target list is empty. Nothing to strip.");
                return 0;
            }

            EnablePrivilege("SeBackupPrivilege");
            EnablePrivilege("SeRestorePrivilege");
            EnablePrivilege("SeTakeOwnershipPrivilege");
            EnablePrivilege("SeSecurityPrivilege");

            var matchedManifestIds = new List<string>();
            var filesToDelete = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var dirsToDelete = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            Console.WriteLine("[INFO] Resolving WinSxS manifests for " + targetNames.Count + " target assemblies...");

            foreach (string manifestPath in Directory.GetFiles(manifestsDir, "*.manifest"))
            {
                string xml = ReadManifestXml(manifestPath);
                if (string.IsNullOrEmpty(xml)) continue;

                string asmName = ExtractAssemblyName(xml);
                if (string.IsNullOrEmpty(asmName)) continue;

                // Match exact assembly name or its .Resources satellite
                bool isMatch = targetNames.Contains(asmName) ||
                               (asmName.EndsWith(".Resources", StringComparison.OrdinalIgnoreCase) &&
                                targetNames.Contains(asmName.Substring(0, asmName.Length - ".Resources".Length)));

                if (!isMatch) continue;

                string manifestBaseName = Path.GetFileNameWithoutExtension(manifestPath);
                matchedManifestIds.Add(manifestBaseName);
                filesToDelete.Add(manifestPath);

                string payloadFolder = Path.Combine(winsxsDir, manifestBaseName);
                if (Directory.Exists(payloadFolder))
                    dirsToDelete.Add(payloadFolder);

                // Parse <file name="..." destinationPath="..." /> entries to remove System32/SysWOW64 hardlinks
                foreach (string sysFile in ExtractSystemFiles(xml, mountDir))
                {
                    filesToDelete.Add(sysFile);
                }
            }

            Console.WriteLine(string.Format("[INFO] Matched {0} WinSxS assembly instances ({1} target files, {2} target folders).",
                matchedManifestIds.Count, filesToDelete.Count, dirsToDelete.Count));

            if (matchedManifestIds.Count == 0)
                return 0;

            // 1. Take ownership from TrustedInstaller & delete hardlinked payload files + WinSxS directories
            foreach (string file in filesToDelete)
            {
                ForceDeleteFile(file);
            }
            foreach (string dir in dirsToDelete)
            {
                ForceDeleteDirectory(dir);
            }

            Console.WriteLine(string.Format("[INFO] Deleted {0} files and {1} directories from mounted image.",
                deletedFilesCount, deletedDirsCount));

            // 2. Clean matching entries from offline COMPONENTS hive (DerivedData\Components & Winners)
            RegUnLoadKey(HKEY_LOCAL_MACHINE, COMP_HIVE_NAME);
            int loadRes = RegLoadKey(HKEY_LOCAL_MACHINE, COMP_HIVE_NAME, compHiveFile);
            if (loadRes != 0)
            {
                Console.Error.WriteLine("[ERROR] Failed to load COMPONENTS hive. Win32 Error: " + loadRes);
                return 1;
            }

            try
            {
                CleanComponentsSubTree(COMP_HIVE_NAME + @"\DerivedData\Components", matchedManifestIds, AdminSid);
                CleanWinnersSubTree(COMP_HIVE_NAME + @"\Winners", targetNames, AdminSid);
            }
            finally
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                RegUnLoadKey(HKEY_LOCAL_MACHINE, COMP_HIVE_NAME);
            }

            Console.WriteLine("[SUCCESS] WinSxS stripping and COMPONENTS hive cleanup completed.");
            return 0;
        }

        static void CleanComponentsSubTree(string subKeyPath, List<string> manifestIds, IdentityReference adminSid)
        {
            using (RegistryKey compRoot = Registry.LocalMachine.OpenSubKey(subKeyPath, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.FullControl))
            {
                if (compRoot == null) return;
                var existingKeys = new HashSet<string>(compRoot.GetSubKeyNames(), StringComparer.OrdinalIgnoreCase);

                foreach (string id in manifestIds)
                {
                    if (existingKeys.Contains(id))
                    {
                        Console.WriteLine("[COMPONENTS] Removing: " + id);
                        TakeOwnershipRecursive(compRoot, id, adminSid);
                        compRoot.DeleteSubKeyTree(id, false);
                    }
                }
            }
        }

        static void CleanWinnersSubTree(string winnersPath, HashSet<string> targetNames, IdentityReference adminSid)
        {
            using (RegistryKey winnersRoot = Registry.LocalMachine.OpenSubKey(winnersPath, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.FullControl))
            {
                if (winnersRoot == null) return;

                foreach (string winKey in winnersRoot.GetSubKeyNames())
                {
                    // Winner keys start with arch_normalized-name_publickeytoken...
                    bool isMatch = targetNames.Any(t =>
                    {
                        string norm = t.ToLowerInvariant();
                        if (norm.Length > 40)
                            norm = norm.Substring(0, 18) + ".." + norm.Substring(norm.Length - 18);
                        return winKey.IndexOf(norm, StringComparison.OrdinalIgnoreCase) >= 0 ||
                               winKey.IndexOf(t, StringComparison.OrdinalIgnoreCase) >= 0;
                    });

                    if (isMatch)
                    {
                        Console.WriteLine("[WINNERS] Removing: " + winKey);
                        TakeOwnershipRecursive(winnersRoot, winKey, adminSid);
                        winnersRoot.DeleteSubKeyTree(winKey, false);
                    }
                }
            }
        }

        static IEnumerable<string> ExtractSystemFiles(string xml, string mountDir)
        {
            var results = new List<string>();
            try
            {
                XDocument doc = XDocument.Parse(xml);
                XNamespace ns = doc.Root.Name.Namespace;

                foreach (var fileElem in doc.Descendants(ns + "file"))
                {
                    string name = (string)fileElem.Attribute("name");
                    string dest = (string)fileElem.Attribute("destinationPath");
                    if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(dest)) continue;

                    string resolvedDir = dest
                        .Replace("$(runtime.system32)", Path.Combine(mountDir, @"Windows\System32"))
                        .Replace("$(runtime.syswow64)", Path.Combine(mountDir, @"Windows\SysWOW64"))
                        .Replace("$(runtime.windows)", Path.Combine(mountDir, @"Windows"))
                        .Replace("$(runtime.programFiles)", Path.Combine(mountDir, @"Program Files"))
                        .Replace("$(runtime.programFilesX86)", Path.Combine(mountDir, @"Program Files (x86)"));

                    if (!resolvedDir.Contains("$("))
                    {
                        results.Add(Path.Combine(resolvedDir, name));
                    }
                }
            }
            catch { }
            return results;
        }

        static void ForceDeleteFile(string path)
        {
            try
            {
                if (!File.Exists(path)) return;

                var fs = new FileSecurity();
                fs.SetOwner(AdminSid);
                fs.AddAccessRule(new FileSystemAccessRule(AdminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                File.SetAccessControl(path, fs);

                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
                deletedFilesCount++;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[WARN] Failed to delete file " + path + ": " + ex.Message);
            }
        }

        static void ForceDeleteDirectory(string path)
        {
            try
            {
                if (!Directory.Exists(path)) return;

                var rootSec = new DirectorySecurity();
                rootSec.SetOwner(AdminSid);
                rootSec.AddAccessRule(new DirectoryAccessRule(AdminSid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(path, rootSec);

                foreach (string subDir in Directory.GetDirectories(path, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        var subSec = new DirectorySecurity();
                        subSec.SetOwner(AdminSid);
                        subSec.AddAccessRule(new DirectoryAccessRule(AdminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                        Directory.SetAccessControl(subDir, subSec);
                    }
                    catch { }
                }

                foreach (string f in Directory.GetFiles(path, "*", SearchOption.AllDirectories))
                {
                    ForceDeleteFile(f);
                }

                Directory.Delete(path, true);
                deletedDirsCount++;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[WARN] Failed to delete directory " + path + ": " + ex.Message);
            }
        }

        static void TakeOwnershipRecursive(RegistryKey parent, string subKeyName, IdentityReference owner)
        {
            try
            {
                using (RegistryKey key = parent.OpenSubKey(subKeyName, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership | RegistryRights.ChangePermissions | RegistryRights.EnumerateSubKeys))
                {
                    if (key == null) return;
                    RegistrySecurity rs = key.GetAccessControl();
                    rs.SetOwner(owner);
                    rs.AddAccessRule(new RegistryAccessRule(owner, RegistryRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                    key.SetAccessControl(rs);

                    foreach (string child in key.GetSubKeyNames())
                    {
                        TakeOwnershipRecursive(key, child, owner);
                    }
                }
            }
            catch { }
        }

        static string ReadManifestXml(string path)
        {
            byte[] rawBytes = File.ReadAllBytes(path);
            if (rawBytes.Length < 4) return null;

            if (rawBytes[0] == 0x3C || (rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF))
                return Encoding.UTF8.GetString(rawBytes);

            if (rawBytes[0] == 0x44 && rawBytes[1] == 0x43 && rawBytes[2] == 0x4D && rawBytes[3] == 0x01)
            {
                byte[] deltaPayload = new byte[rawBytes.Length - 4];
                Buffer.BlockCopy(rawBytes, 4, deltaPayload, 0, deltaPayload.Length);

                IntPtr pDelta = Marshal.AllocHGlobal(deltaPayload.Length);
                try
                {
                    Marshal.Copy(deltaPayload, 0, pDelta, deltaPayload.Length);
                    DELTA_INPUT source = new DELTA_INPUT { lpStart = IntPtr.Zero, uSize = UIntPtr.Zero, Editable = false };
                    DELTA_INPUT delta = new DELTA_INPUT { lpStart = pDelta, uSize = (UIntPtr)deltaPayload.Length, Editable = false };
                    DELTA_OUTPUT target;

                    if (ApplyDeltaB(0, source, delta, out target))
                    {
                        try
                        {
                            int outLen = (int)target.uSize;
                            byte[] outBytes = new byte[outLen];
                            Marshal.Copy(target.lpStart, outBytes, 0, outLen);
                            return Encoding.UTF8.GetString(outBytes);
                        }
                        finally
                        {
                            DeltaFree(target.lpStart);
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pDelta);
                }
            }
            return null;
        }

        static string ExtractAssemblyName(string xml)
        {
            try
            {
                Match m = Regex.Match(xml, @"<assemblyIdentity[^>]* name\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase);
                if (m.Success) return m.Groups[1].Value.Trim();
            }
            catch { }
            return null;
        }

        static void EnablePrivilege(string privilege)
        {
            IntPtr htok = IntPtr.Zero;
            if (!OpenProcessToken(Process.GetCurrentProcess().Handle, 0x0028, ref htok)) return;
            TokPriv1Luid tp = new TokPriv1Luid { Count = 1, Attr = 0x00000002 };
            if (LookupPrivilegeValue(null, privilege, ref tp.Luid))
            {
                AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
        }
    }
}

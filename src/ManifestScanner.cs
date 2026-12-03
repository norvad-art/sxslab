using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace ManifestScanner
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
        static extern bool ApplyDeltaB(
            long ApplyFlags,
            DELTA_INPUT Source,
            DELTA_INPUT Delta,
            out DELTA_OUTPUT lpTarget);

        [DllImport("msdelta.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool DeltaFree(IntPtr lpMemory);

        // Strict core OS whitelist prefixes to prevent BSODs or breaking core desktop/servicing
        static readonly string[] CoreWhitelistPrefixes = new[]
        {
            "Microsoft-Windows-Core",
            "Microsoft-Windows-Kernel",
            "Microsoft-Windows-Boot",
            "Microsoft-Windows-ServicingStack",
            "Microsoft-Windows-WinPE",
            "Microsoft-Windows-Setup",
            "Microsoft-Windows-PnP",
            "Microsoft-Windows-Registry",
            "Microsoft-Windows-NetFx",
            "Microsoft.VC",
            "Microsoft-Windows-DirectX",
            "Microsoft-Windows-GDI",
            "Microsoft-Windows-Font",
            "Microsoft-Windows-TCPIP",
            "Microsoft-Windows-WindowsFirewall",
            "Microsoft-Windows-WindowsDefender",
            "Microsoft-Windows-WindowsUpdate",
            "Microsoft-Windows-Crypto",
            "Microsoft-Windows-LSASS",
            "Microsoft-Windows-RPC",
            "Microsoft-Windows-Client.CBS",
            "Microsoft-Windows-ShellExperienceHost",
            "Microsoft-Windows-StartMenuExperienceHost",
            "Microsoft-Windows-UndockedDevKit",
            "Microsoft-Windows-CloudExperienceHost",
            "Microsoft-Edge-WebView",
            "Microsoft-Windows-Search",
            "Microsoft-Windows-SecurityCenter",
            "Microsoft-Windows-NcsiUwpApp",
            "Microsoft-Windows-CredentialDialogHost",
            "Microsoft-Windows-FilePicker",
            "Microsoft-Windows-AppResolverUX",
            "Microsoft-Windows-CapturePicker",
            "Microsoft-Windows-PrintDialog"
        };

        // Target keywords indicating non-core telemetry, cloud, legacy, or enterprise bloat
        static readonly string[] TargetKeywords = new[]
        {
            "telemetry", "diagtrack", "sqm", "ceip", "cortana", "xbox", "gaming",
            "holo", "holographic", "assignedaccess", "cloud", "feedback", "biometric",
            "insider", "flighting", "onedrive", "settingsync", "cdp", "spotlight",
            "pushnotifications", "teredo", "homegroup", "offlinefiles", "mobsync",
            "telnet", "tftp", "fax", "scan", "people", "meetnow", "feeds",
            "gamedvr", "broadcastdvr", "lockapp", "speech", "ink", "handwriting",
            "wer", "errorreporting", "wdi", "census", "retaildemo", "wallet",
            "maps", "multipoint", "workfolders", "remoteassistance", "migwiz"
        };

        static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: ManifestScanner.exe <MountDir> <OutputBatchesDir> [BatchCount]");
                return 1;
            }

            string mountDir = Path.GetFullPath(args[0].TrimEnd('\\', '/'));
            string outDir = Path.GetFullPath(args[1]);
            int count = 6;
            int batchCount = (args.Length >= 3 && int.TryParse(args[2], out count)) ? count : 6;


            string manifestsDir = Path.Combine(mountDir, @"Windows\WinSxS\Manifests");
            if (!Directory.Exists(manifestsDir))
            {
                Console.Error.WriteLine("[ERROR] WinSxS Manifests folder not found: " + manifestsDir);
                return 1;
            }

            Directory.CreateDirectory(outDir);

            Console.WriteLine("[INFO] Scanning manifests in: " + manifestsDir);
            var manifestFiles = Directory.GetFiles(manifestsDir, "*.manifest");
            Console.WriteLine("[INFO] Total manifest files found: " + manifestFiles.Length);

            // Group assemblies by their canonical assembly identity name (grouping amd64, wow64, msil, resources)
            var groupedAssemblies = new SortedDictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

            foreach (string file in manifestFiles)
            {
                string fileName = Path.GetFileNameWithoutExtension(file);

                // Skip hardware INF driver store manifests
                if (fileName.IndexOf(".inf_", StringComparison.OrdinalIgnoreCase) >= 0)
                    continue;

                string xmlContent = ReadManifestXml(file);
                if (string.IsNullOrEmpty(xmlContent))
                    continue;

                string assemblyName = ExtractAssemblyName(xmlContent);
                if (string.IsNullOrEmpty(assemblyName))
                    continue;

                // Skip resource/language satellite assemblies directly (they follow parent assembly)
                if (assemblyName.EndsWith(".Resources", StringComparison.OrdinalIgnoreCase))
                    continue;

                // Check core OS whitelist
                if (CoreWhitelistPrefixes.Any(w => assemblyName.StartsWith(w, StringComparison.OrdinalIgnoreCase)))
                    continue;

                // Check if assembly matches non-core candidate keywords
                bool isCandidate = TargetKeywords.Any(k => assemblyName.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0);
                if (!isCandidate)
                    continue;

                if (!groupedAssemblies.ContainsKey(assemblyName))
                    groupedAssemblies[assemblyName] = new List<string>();

                groupedAssemblies[assemblyName].Add(fileName);
            }

            var candidateNames = groupedAssemblies.Keys.ToList();
            Console.WriteLine("[INFO] Filtered non-core candidate assembly groups: " + candidateNames.Count);

            if (candidateNames.Count == 0)
            {
                Console.WriteLine("[WARN] No candidate assemblies matched.");
                return 0;
            }

            // Distribute candidate groups evenly across N batch files
            int itemsPerBatch = (int)Math.Ceiling((double)candidateNames.Count / batchCount);

            for (int i = 0; i < batchCount; i++)
            {
                var batchItems = candidateNames.Skip(i * itemsPerBatch).Take(itemsPerBatch).ToList();
                if (batchItems.Count == 0) break;

                string batchFile = Path.Combine(outDir, string.Format("batch_{0}.txt", i + 1));
                var lines = new List<string>
                {
                    string.Format("; WinSxS Candidate Batch {0} ({1} assemblies)", i + 1, batchItems.Count),
                    "; Generated automatically by ManifestScanner.exe"
                };
                lines.AddRange(batchItems);

                File.WriteAllLines(batchFile, lines, new UTF8Encoding(false));
                Console.WriteLine(string.Format("[SAVED] {0} ({1} items)", batchFile, batchItems.Count));
            }

            return 0;
        }

        static string ReadManifestXml(string path)
        {
            byte[] rawBytes = File.ReadAllBytes(path);
            if (rawBytes.Length < 4) return null;

            // Check if already plain XML ('<' = 0x3C or UTF-8 BOM 0xEF 0xBB 0xBF)
            if (rawBytes[0] == 0x3C || (rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF))
            {
                return Encoding.UTF8.GetString(rawBytes);
            }

            // Check for Microsoft DCM header ('D', 'C', 'M', 0x01)
            if (rawBytes[0] == 0x44 && rawBytes[1] == 0x43 && rawBytes[2] == 0x4D && rawBytes[3] == 0x01)
            {
                // Strip 4-byte DCM signature before passing to msdelta.dll ApplyDeltaB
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
                // Fast regex extraction for assemblyIdentity name attribute
                Match m = Regex.Match(xml, @"<assemblyIdentity[^>]*name\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase);
                if (m.Success)
                    return m.Groups[1].Value.Trim();
            }
            catch { }
            return null;
        }
    }
}


using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace WinSxSTools
{
    class ManifestScanner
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
            out DELTA_OUTPUT Target);

        [DllImport("msdelta.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool DeltaFree(IntPtr lpMemory);

        static readonly string[] CorePrefixes = new[]
        {
            "microsoft-windows-core", "microsoft-windows-kernel", "microsoft-windows-ntoskrnl",
            "microsoft-windows-hal", "microsoft-windows-win32k", "microsoft-windows-base",
            "microsoft-windows-servicing", "microsoft-windows-cbs", "microsoft-windows-dism",
            "microsoft-windows-wcp", "microsoft-windows-security-", "microsoft-windows-lsa",
            "microsoft-windows-sam", "microsoft-windows-ntlm", "microsoft-windows-kerberos",
            "microsoft-windows-crypto", "microsoft-windows-bcrypt", "microsoft-windows-ncrypt",
            "microsoft-windows-tcpip", "microsoft-windows-ndis", "microsoft-windows-dns",
            "microsoft-windows-dhcp", "microsoft-windows-firewall", "microsoft-windows-mpssvc",
            "microsoft-windows-rpc", "microsoft-windows-com-", "microsoft-windows-ole",
            "microsoft-windows-gdi", "microsoft-windows-directx", "microsoft-windows-dxgi",
            "microsoft-windows-d3d", "microsoft-windows-dwm", "microsoft-windows-explorer",
            "microsoft-windows-shell32", "microsoft-windows-user32", "microsoft-windows-ntdll",
            "microsoft-windows-crt", "microsoft-windows-msvcrt", "microsoft-windows-ucrt",
            "microsoft-windows-dotnet", "netfx", "microsoft-windows-powershell",
            "microsoft-windows-cmd", "microsoft-windows-conhost", "microsoft-windows-pnf",
            "microsoft-windows-pnp", "microsoft-windows-usb", "microsoft-windows-pci",
            "microsoft-windows-storage", "microsoft-windows-ntfs", "microsoft-windows-volmgr",
            "microsoft-windows-boot", "microsoft-windows-winpe", "microsoft-windows-setup",
            "microsoft-windows-wmi", "microsoft-windows-eventlog", "microsoft-windows-taskscheduler",
            "microsoft-windows-font", "microsoft-windows-international", "microsoft-windows-nls",
            "dual_", "msil_mscorlib", "msil_system"
        };

        static readonly string[] TargetKeywords = new[]
        {
            "telemetry", "diagtrack", "utc", "appcompat", "aep", "ceip", "sqm",
            "watson", "wer", "errorreporting", "feedback", "insider", "flighting",
            "cloud", "onedrive", "sync", "cdp", "connecteddevices", "wns", "pushnotifications",
            "cortana", "search", "bing", "iris", "contentdelivery", "spotlight",
            "store", "appx", "clip", "licensemanager", "xbox", "gamebar", "gaming",
            "biometric", "hello", "face", "fingerprint", "wallet", "payment",
            "location", "geoloc", "sensor", "maps", "mixedreality", "holographic",
            "tablet", "pen", "ink", "handwriting", "speech", "voice", "narrator",
            "accessibility", "easeofaccess", "magnifier", "osk", "mobilepc", "mobility",
            "p2p", "deliveryoptimization", "peernet", "homegroup", "workfolders",
            "offlinefiles", "csc", "synccenter", "fax", "scan", "print-3d", "xps",
            "mediaplayer", "wmp", "dvd", "silverlight", "ie-", "internetexplorer",
            "edge", "webview", "smartscreen", "defender", "sense", "mdm", "dmwappush",
            "assignedaccess", "kiosk", "retaildemo", " Parental", "family", "child"
        };

        static string ReadManifestText(string filePath)
        {
            byte[] raw = File.ReadAllBytes(filePath);
            if (raw.Length < 4) return string.Empty;

            // Check for DCS\x01 (raw MSDelta) or DCD\x01 (diff MSDelta)
            if (raw[0] == 0x44 && raw[1] == 0x43 && (raw[2] == 0x53 || raw[2] == 0x44) && raw[3] == 0x01)
            {
                IntPtr deltaPtr = Marshal.AllocHGlobal(raw.Length);
                try
                {
                    Marshal.Copy(raw, 0, deltaPtr, raw.Length);
                    DELTA_INPUT src = new DELTA_INPUT { lpStart = IntPtr.Zero, uSize = UIntPtr.Zero, Editable = false };
                    DELTA_INPUT delta = new DELTA_INPUT { lpStart = deltaPtr, uSize = (UIntPtr)raw.Length, Editable = false };
                    DELTA_OUTPUT target;

                    if (ApplyDeltaB(0, src, delta, out target))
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
                    Marshal.FreeHGlobal(deltaPtr);
                }
            }

            return Encoding.UTF8.GetString(raw);
        }

        static void Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: ManifestScanner.exe <MountDir> <OutputDir> [BatchCount]");
                Environment.Exit(1);
            }

            string mountDir = args[0];
            string outDir = args[1];
            int count = 6;
            int batchCount = (args.Length >= 3 && int.TryParse(args[2], out count)) ? count : 6;

            string manifestDir = Path.Combine(mountDir, @"Windows\WinSxS\Manifests");
            if (!Directory.Exists(manifestDir))
            {
                Console.WriteLine("[ERROR] Manifests directory not found: " + manifestDir);
                Environment.Exit(1);
            }

            Directory.CreateDirectory(outDir);
            string[] files = Directory.GetFiles(manifestDir, "*.manifest");
            Console.WriteLine("[INFO] Scanning manifests in: " + manifestDir);
            Console.WriteLine("[INFO] Total manifest files found: " + files.Length);

            var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var nameRegex = new Regex(@"\x3CassemblyIdentity[^\x3E]*\bname\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase);
            int parsedCount = 0;

            foreach (string file in files)
            {
                string xml = ReadManifestText(file);
                if (string.IsNullOrEmpty(xml) || xml.IndexOf("<assembly", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                parsedCount++;
                Match m = nameRegex.Match(xml);
                if (!m.Success) continue;

                string asmName = m.Groups[1].Value.Trim();
                string lower = asmName.ToLowerInvariant();

                if (lower.EndsWith(".resources") || lower.EndsWith(".mui")) continue;
                if (CorePrefixes.Any(p => lower.StartsWith(p))) continue;

                bool isCandidate = TargetKeywords.Any(k => lower.Contains(k.Trim().ToLowerInvariant()));
                if (isCandidate)
                {
                    candidates.Add(asmName);
                }
            }

            Console.WriteLine("[INFO] Successfully parsed XML manifests: " + parsedCount);
            var sorted = candidates.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            Console.WriteLine("[INFO] Filtered non-core candidate assembly groups: " + sorted.Count);

            if (sorted.Count == 0)
            {
                Console.WriteLine("[WARN] No candidate assemblies matched.");
                return;
            }

            int actualBatches = Math.Min(batchCount, sorted.Count);
            int chunkSize = (int)Math.Ceiling((double)sorted.Count / actualBatches);

            for (int i = 0; i < actualBatches; i++)
            {
                var chunk = sorted.Skip(i * chunkSize).Take(chunkSize).ToList();
                if (chunk.Count == 0) continue;
                string batchFile = Path.Combine(outDir, string.Format("batch_{0}.txt", i + 1));
                File.WriteAllLines(batchFile, chunk, Encoding.UTF8);
                Console.WriteLine(string.Format("[INFO] Wrote {0} ({1} assemblies)", batchFile, chunk.Count));
            }
        }
    }
}

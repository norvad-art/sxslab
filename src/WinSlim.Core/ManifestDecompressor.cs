using System.Runtime.InteropServices;
using System.Text;
using System.Xml;

namespace WinSlim.Core;

public sealed record ParsedManifest(
    string ManifestStem,
    string AssemblyName,
    string ManifestPath,
    string? PayloadDir,
    List<string> DeployedFiles
);

public static class ManifestDecompressor
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DELTA_INPUT
    {
        public IntPtr lpStart;
        public UIntPtr uSize;
        [MarshalAs(UnmanagedType.Bool)]
        public bool Editable;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DELTA_OUTPUT
    {
        public IntPtr lpStart;
        public UIntPtr uSize;
    }

    [DllImport("msdelta.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ApplyDeltaB(
        long applyFlags,
        DELTA_INPUT source,
        DELTA_INPUT delta,
        out DELTA_OUTPUT lpTarget);

    [DllImport("msdelta.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeltaFree(IntPtr lpMemory);

    public static string? ReadManifestXml(string path)
    {
        byte[] rawBytes = File.ReadAllBytes(path);
        if (rawBytes.Length < 4)
            return null;

        // Plain UTF-8 or UTF-8 BOM XML
        if (rawBytes[0] == 0x3C || (rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF))
            return Encoding.UTF8.GetString(rawBytes);

        // Binary DCD01 (MSDelta) compressed manifest
        if (rawBytes[0] == 0x44 && rawBytes[1] == 0x43 && rawBytes[2] == 0x4D && rawBytes[3] == 0x01)
        {
            int payloadLen = rawBytes.Length - 4;
            if (payloadLen <= 0)
                return null;

            IntPtr pDelta = Marshal.AllocHGlobal(payloadLen);
            try
            {
                Marshal.Copy(rawBytes, 4, pDelta, payloadLen);
                var source = new DELTA_INPUT { lpStart = IntPtr.Zero, uSize = UIntPtr.Zero, Editable = false };
                var delta = new DELTA_INPUT { lpStart = pDelta, uSize = (UIntPtr)payloadLen, Editable = false };

                if (ApplyDeltaB(0, source, delta, out DELTA_OUTPUT target))
                {
                    try
                    {
                        ulong rawSize = target.uSize.ToUInt64();
                        if (rawSize == 0 || rawSize > int.MaxValue)
                            return null;

                        int outLen = (int)rawSize;
                        byte[] outBytes = new byte[outLen];
                        Marshal.Copy(target.lpStart, outBytes, 0, outLen);
                        return Encoding.UTF8.GetString(outBytes);
                    }
                    finally
                    {
                        if (target.lpStart != IntPtr.Zero)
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

    public static ParsedManifest? ParseManifestFile(string manifestPath, string winsxsDir, string mountDir)
    {
        string? xml = ReadManifestXml(manifestPath);
        if (string.IsNullOrWhiteSpace(xml))
            return null;

        string stem = Path.GetFileNameWithoutExtension(manifestPath);
        string? asmName = null;
        var deployed = new List<string>();

        var settings = new XmlReaderSettings
        {
            IgnoreWhitespace = true,
            IgnoreComments = true,
            DtdProcessing = DtdProcessing.Ignore
        };

        try
        {
            using var sr = new StringReader(xml);
            using var reader = XmlReader.Create(sr, settings);

            while (reader.Read())
            {
                if (reader.NodeType != XmlNodeType.Element)
                    continue;

                if (asmName == null && reader.LocalName == "assemblyIdentity")
                {
                    asmName = reader.GetAttribute("name")?.Trim();
                }
                else if (reader.LocalName == "file")
                {
                    string? fileName = reader.GetAttribute("name");
                    string? destPath = reader.GetAttribute("destinationPath");
                    if (!string.IsNullOrEmpty(fileName) && !string.IsNullOrEmpty(destPath))
                    {
                        string? resolved = ResolveDestinationPath(destPath, fileName, mountDir);
                        if (resolved != null)
                            deployed.Add(resolved);
                    }
                }
            }
        }
        catch
        {
            return null;
        }

        if (string.IsNullOrEmpty(asmName))
            return null;

        string payloadCandidate = Path.Combine(winsxsDir, stem);
        string? payloadDir = Directory.Exists(payloadCandidate) ? payloadCandidate : null;

        return new ParsedManifest(stem, asmName, manifestPath, payloadDir, deployed);
    }

    private static string? ResolveDestinationPath(string destPath, string fileName, string mountDir)
    {
        string dir = destPath
            .Replace("$(runtime.system32)", Path.Combine(mountDir, @"Windows\System32"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.syswow64)", Path.Combine(mountDir, @"Windows\SysWOW64"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.windows)", Path.Combine(mountDir, @"Windows"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.programFiles)", Path.Combine(mountDir, @"Program Files"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.programFilesX86)", Path.Combine(mountDir, @"Program Files (x86)"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.commonFiles)", Path.Combine(mountDir, @"Program Files\Common Files"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.commonFilesX86)", Path.Combine(mountDir, @"Program Files (x86)\Common Files"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.drivers)", Path.Combine(mountDir, @"Windows\System32\drivers"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.inf)", Path.Combine(mountDir, @"Windows\INF"), StringComparison.OrdinalIgnoreCase)
            .Replace("$(runtime.fonts)", Path.Combine(mountDir, @"Windows\Fonts"), StringComparison.OrdinalIgnoreCase);

        if (dir.Contains("$("))
            return null;

        return Path.Combine(dir, fileName);
    }
}

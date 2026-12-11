using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace WinSlim.Core;

public sealed class RemovalBatchConfig
{
    public string BatchId { get; set; } = string.Empty;
    public string? RuleId { get; set; }
    public List<string>? RuleIds { get; set; } = [];
    public List<JsonElement>? Packages { get; set; } = [];
    public List<string>? PackageNames { get; set; } = [];
}

public static class SurgicalRemover
{
    private static readonly SecurityIdentifier AdminSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public static void RemoveBatch(string mountDir, string dbPath, string batchJsonPath)
    {
        if (!Directory.Exists(mountDir))
            throw new DirectoryNotFoundException($"Target mount directory not found: {mountDir}");
        if (!File.Exists(dbPath))
            throw new FileNotFoundException($"Compiled SQLite database not found: {dbPath}");
        if (!File.Exists(batchJsonPath))
            throw new FileNotFoundException($"Batch configuration JSON not found: {batchJsonPath}");

        var batch = JsonSerializer.Deserialize<RemovalBatchConfig>(
            File.ReadAllText(batchJsonPath),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
        ) ?? throw new InvalidOperationException("Failed to deserialize batch configuration JSON.");

        batch.RuleIds ??= [];
        batch.PackageNames ??= [];

        if (!string.IsNullOrWhiteSpace(batch.RuleId) && !batch.RuleIds.Contains(batch.RuleId, StringComparer.OrdinalIgnoreCase))
            batch.RuleIds.Add(batch.RuleId);

        if (batch.Packages is { Count: > 0 })
        {
            foreach (var item in batch.Packages)
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is string s && !string.IsNullOrWhiteSpace(s))
                    batch.PackageNames.Add(s);
                else if (item.ValueKind == JsonValueKind.Object &&
                         (item.TryGetProperty("packageName", out var p) || item.TryGetProperty("name", out p)) &&
                         p.GetString() is string objName && !string.IsNullOrWhiteSpace(objName))
                    batch.PackageNames.Add(objName);
            }
        }

        Console.WriteLine($"[INFO] Starting surgical removal for batch '{batch.BatchId}' on: {mountDir}");


        using var conn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly");
        conn.Open();

        // 1. Resolve all unlocked, non-DISM target packages matching ruleIds or explicit packageNames
        var targetPackages = ResolveTargetPackages(conn, batch.RuleIds, batch.PackageNames);
        if (targetPackages.Count == 0)
        {
            Console.WriteLine("[WARN] No unlocked non-DISM packages matched the requested batch rules/names. Nothing to remove.");
            return;
        }

        Console.WriteLine($"[INFO] Resolved {targetPackages.Count} target CBS packages (including child dependencies).");

        var targetPackageIds = targetPackages.Keys.ToHashSet();
        var targetPackageNames = targetPackages.Values.Select(p => p.PackageName).ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 2. Determine which WinSxS manifests drop to zero remaining references (ref_count <= removed_refs)
        var manifestsToDelete = ResolveUnreferencedManifests(conn, targetPackageIds);
        Console.WriteLine($"[INFO] Identified {manifestsToDelete.Count} WinSxS manifests with zero remaining package references.");

        // 3. Collect all deployed file paths tied to those unreferenced manifests
        var deployedFiles = ResolveDeployedFiles(conn, manifestsToDelete.Select(m => m.ManifestStem));
        Console.WriteLine($"[INFO] Identified {deployedFiles.Count} deployed hardlink files to remove.");

        // 4. Impersonate TrustedInstaller and delete filesystem artifacts
        int deletedFiles = 0;
        int deletedPayloadDirs = 0;
        int deletedManifests = 0;
        int deletedMums = 0;

        using (PrivilegeEscalator.ImpersonateTrustedInstaller())
        {
            // Delete deployed System32 / SysWOW64 / Program Files hardlinks
            foreach (string rawPath in deployedFiles)
            {
                string targetPath = RebaseMountPath(rawPath, mountDir);
                if (DeleteFileForce(targetPath))
                    deletedFiles++;
            }

            // Delete WinSxS payload directories and .manifest files
            foreach (var m in manifestsToDelete)
            {
                if (!string.IsNullOrEmpty(m.PayloadDir))
                {
                    string payloadPath = RebaseMountPath(m.PayloadDir, mountDir);
                    if (DeleteDirectoryForce(payloadPath))
                        deletedPayloadDirs++;
                }

                string manifestPath = RebaseMountPath(m.ManifestPath, mountDir);
                if (DeleteFileForce(manifestPath))
                    deletedManifests++;
            }

            // Delete .mum and .cat package files in Windows\servicing\Packages
            foreach (var pkg in targetPackages.Values)
            {
                string mumPath = RebaseMountPath(pkg.MumPath, mountDir);
                if (DeleteFileForce(mumPath))
                    deletedMums++;

                string catPath = Path.ChangeExtension(mumPath, ".cat");
                DeleteFileForce(catPath);
            }
        }

        Console.WriteLine($"[INFO] Filesystem cleanup complete: {deletedMums} .mum, {deletedManifests} .manifest, {deletedPayloadDirs} WinSxS dirs, {deletedFiles} deployed files.");

        // 5. Clean offline SOFTWARE and COMPONENTS registry hives
        HiveEditor.CleanOfflineHives(
            mountDir,
            targetPackageNames,
            manifestsToDelete.Select(m => m.ManifestStem),
            manifestsToDelete.Select(m => m.AssemblyName).Distinct(StringComparer.OrdinalIgnoreCase)
        );

        Console.WriteLine($"[SUCCESS] Surgical removal completed for batch '{batch.BatchId}'.");
    }

    private sealed record PackageRow(long Id, string PackageName, string MumPath);
    private sealed record ManifestRow(string ManifestStem, string AssemblyName, string ManifestPath, string? PayloadDir, int RefCount);

    private static Dictionary<long, PackageRow> ResolveTargetPackages(
        SqliteConnection conn,
        List<string> ruleIds,
        List<string> packageNames)
    {
        var allPackages = new Dictionary<string, (long Id, string MumPath, bool IsLocked, bool IsNativeDism)>(StringComparer.OrdinalIgnoreCase);
        var byRule = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var dependencies = new Dictionary<long, List<string>>();

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id, package_name, mum_path, rule_id, is_locked, is_native_dism FROM packages;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long id = reader.GetInt64(0);
                string name = reader.GetString(1);
                string mum = reader.GetString(2);
                string? ruleId = reader.IsDBNull(3) ? null : reader.GetString(3);
                bool isLocked = reader.GetInt32(4) != 0;
                bool isNativeDism = reader.GetInt32(5) != 0;

                allPackages[name] = (id, mum, isLocked, isNativeDism);
                if (!string.IsNullOrEmpty(ruleId))
                {
                    if (!byRule.TryGetValue(ruleId, out var list))
                    {
                        list = [];
                        byRule[ruleId] = list;
                    }
                    list.Add(name);
                }
            }
        }

        using (var depCmd = conn.CreateCommand())
        {
            depCmd.CommandText = "SELECT parent_package_id, child_package_name FROM package_dependencies;";
            using var reader = depCmd.ExecuteReader();
            while (reader.Read())
            {
                long parentId = reader.GetInt64(0);
                string childName = reader.GetString(1);
                if (!dependencies.TryGetValue(parentId, out var list))
                {
                    list = [];
                    dependencies[parentId] = list;
                }
                list.Add(childName);
            }
        }

        var queue = new Queue<string>();
        var allRuleIds = new List<string>(ruleIds);
        if (!string.IsNullOrWhiteSpace(singleRuleId) && !allRuleIds.Contains(singleRuleId, StringComparer.OrdinalIgnoreCase))
            allRuleIds.Add(singleRuleId);

        foreach (string rId in allRuleIds)
        {
            if (byRule.TryGetValue(rId, out var matches))
            {
                foreach (string name in matches)
                    queue.Enqueue(name);
            }
        }
        foreach (string name in packageNames.Concat(packages))
        {
            queue.Enqueue(name);
        }

        var resolved = new Dictionary<long, PackageRow>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (queue.Count > 0)
        {
            string current = queue.Dequeue();
            if (!visited.Add(current))
                continue;

            if (!allPackages.TryGetValue(current, out var info))
                continue;

            // Never touch locked core OS packages or native DISM packages
            if (info.IsLocked || info.IsNativeDism)
                continue;

            resolved[info.Id] = new PackageRow(info.Id, current, info.MumPath);

            if (dependencies.TryGetValue(info.Id, out var children))
            {
                foreach (string child in children)
                {
                    if (!visited.Contains(child))
                        queue.Enqueue(child);
                }
            }
        }

        return resolved;
    }

    private static List<ManifestRow> ResolveUnreferencedManifests(SqliteConnection conn, HashSet<long> targetPackageIds)
    {
        var removedRefCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT package_id, manifest_stem FROM package_manifests;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                long pkgId = reader.GetInt64(0);
                string stem = reader.GetString(1);
                if (targetPackageIds.Contains(pkgId))
                {
                    removedRefCounts[stem] = removedRefCounts.GetValueOrDefault(stem) + 1;
                }
            }
        }

        var result = new List<ManifestRow>();
        using (var mCmd = conn.CreateCommand())
        {
            mCmd.CommandText = "SELECT manifest_stem, assembly_name, manifest_path, payload_dir, ref_count FROM manifests;";
            using var reader = mCmd.ExecuteReader();
            while (reader.Read())
            {
                string stem = reader.GetString(0);
                if (!removedRefCounts.TryGetValue(stem, out int removedRefs))
                    continue;

                int totalRefs = reader.GetInt32(4);
                // Only delete if all referencing packages are being removed (and at least 1 package referenced it)
                if (totalRefs > 0 && totalRefs - removedRefs <= 0)
                {
                    string asmName = reader.GetString(1);
                    string mPath = reader.GetString(2);
                    string? pDir = reader.IsDBNull(3) ? null : reader.GetString(3);
                    result.Add(new ManifestRow(stem, asmName, mPath, pDir, totalRefs));
                }
            }
        }

        return result;
    }

    private static List<string> ResolveDeployedFiles(SqliteConnection conn, IEnumerable<string> manifestStems)
    {
        var stemSet = new HashSet<string>(manifestStems, StringComparer.OrdinalIgnoreCase);
        var files = new List<string>();
        if (stemSet.Count == 0)
            return files;

        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT manifest_stem, target_path FROM deployed_files;";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            string stem = reader.GetString(0);
            if (stemSet.Contains(stem))
            {
                files.Add(reader.GetString(1));
            }
        }

        return files;
    }

    private static string RebaseMountPath(string storedPath, string currentMountDir)
    {
        // Rebase paths recorded during Workflow 2 (e.g. D:\work\mount\Windows\...) onto the active mount/VHDX drive (e.g. E:\Windows\...)
        const string marker = @"\Windows\";
        int idx = storedPath.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx >= 0)
        {
            string relativeFromWindows = storedPath.Substring(idx + 1);
            return Path.Combine(currentMountDir, relativeFromWindows);
        }

        const string pfMarker = @"\Program Files";
        int pfIdx = storedPath.IndexOf(pfMarker, StringComparison.OrdinalIgnoreCase);
        if (pfIdx >= 0)
        {
            string relativeFromPf = storedPath.Substring(pfIdx + 1);
            return Path.Combine(currentMountDir, relativeFromPf);
        }

        return storedPath;
    }

    private static bool DeleteFileForce(string path)
    {
        try
        {
            if (!File.Exists(path))
                return false;

            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
            return true;
        }
        catch
        {
            try
            {
                var fi = new FileInfo(path);
                var fs = fi.GetAccessControl();
                fs.SetOwner(AdminSid);
                fs.AddAccessRule(new FileSystemAccessRule(AdminSid, FileSystemRights.FullControl, AccessControlType.Allow));
                fi.SetAccessControl(fs);
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    private static bool DeleteDirectoryForce(string dirPath)
    {
        try
        {
            if (!Directory.Exists(dirPath))
                return false;

            foreach (string file in Directory.GetFiles(dirPath, "*", SearchOption.AllDirectories))
            {
                DeleteFileForce(file);
            }

            Directory.Delete(dirPath, recursive: true);
            return true;
        }
        catch
        {
            try
            {
                var di = new DirectoryInfo(dirPath);
                var ds = di.GetAccessControl();
                ds.SetOwner(AdminSid);
                ds.AddAccessRule(new FileSystemAccessRule(
                    AdminSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
                di.SetAccessControl(ds);
                Directory.Delete(dirPath, recursive: true);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}

using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Data.Sqlite;

namespace WinSlim.Core;

public sealed class MasterRule
{
    public string Id { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public bool Locked { get; set; }
    public List<string> Patterns { get; set; } = [];
}

public sealed class MasterRulesConfig
{
    public string SchemaVersion { get; set; } = "1.0";
    public string TargetBuild { get; set; } = "19044";
    public List<MasterRule> Rules { get; set; } = [];
}

public sealed record NonDismPackageEntry(
    string PackageName,
    string RuleId,
    string Category,
    int Visibility,
    int DependentPackages,
    int LinkedManifests
);

public static class GraphIndexer
{
    public static void BuildDatabase(
        string mountDir,
        string rulesJsonPath,
        string schemaSqlPath,
        string exclusionsTxtPath,
        string outputDbPath,
        string outputCatalogJsonPath)
    {
        Console.WriteLine($"[INFO] Starting WinSxS & CBS graph indexing on: {mountDir}");

        if (!File.Exists(rulesJsonPath))
            throw new FileNotFoundException($"Master rules JSON not found at: {rulesJsonPath}");
        if (!File.Exists(schemaSqlPath))
            throw new FileNotFoundException($"Schema SQL not found at: {schemaSqlPath}");

        var rulesConfig = JsonSerializer.Deserialize<MasterRulesConfig>(
            File.ReadAllText(rulesJsonPath),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true }
        ) ?? throw new InvalidOperationException("Failed to parse master-rules.json");

        var nativeDismNames = File.Exists(exclusionsTxtPath)
            ? File.ReadAllLines(exclusionsTxtPath)
                .Select(l => l.Trim())
                .Where(l => !string.IsNullOrEmpty(l))
                .ToHashSet(StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Console.WriteLine($"[INFO] Loaded {nativeDismNames.Count} native DISM exclusion entries.");

        var visibilities = HiveEditor.ReadCbsPackageVisibilities(mountDir);
        Console.WriteLine($"[INFO] Read {visibilities.Count} CBS package entries from offline SOFTWARE hive.");

        string manifestsDir = Path.Combine(mountDir, @"Windows\WinSxS\Manifests");
        string winsxsDir = Path.Combine(mountDir, @"Windows\WinSxS");
        if (!Directory.Exists(manifestsDir))
            throw new DirectoryNotFoundException($"WinSxS Manifests directory not found at: {manifestsDir}");

        string[] manifestFiles = Directory.GetFiles(manifestsDir, "*.manifest");
        Console.WriteLine($"[INFO] Decompressing & parsing {manifestFiles.Length} manifests in parallel...");

        var parsedManifests = new ConcurrentBag<ParsedManifest>();
        Parallel.ForEach(manifestFiles, file =>
        {
            var parsed = ManifestDecompressor.ParseManifestFile(file, winsxsDir, mountDir);
            if (parsed != null)
                parsedManifests.Add(parsed);
        });

        var manifestByStem = parsedManifests
            .GroupBy(m => m.ManifestStem, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var stemsByAssembly = manifestByStem.Values
            .GroupBy(m => m.AssemblyName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Select(x => x.ManifestStem).ToList(), StringComparer.OrdinalIgnoreCase);

        Console.WriteLine($"[INFO] Parsed {manifestByStem.Count} valid WinSxS manifests.");

        string packagesDir = Path.Combine(mountDir, @"Windows\servicing\Packages");
        if (!Directory.Exists(packagesDir))
            throw new DirectoryNotFoundException($"Servicing Packages directory not found at: {packagesDir}");

        string[] mumFiles = Directory.GetFiles(packagesDir, "*.mum");
        Console.WriteLine($"[INFO] Indexing {mumFiles.Length} .mum package definitions...");

        string? outDbDir = Path.GetDirectoryName(outputDbPath);
        if (!string.IsNullOrEmpty(outDbDir))
            Directory.CreateDirectory(outDbDir);

        string? outCatDir = Path.GetDirectoryName(outputCatalogJsonPath);
        if (!string.IsNullOrEmpty(outCatDir))
            Directory.CreateDirectory(outCatDir);

        if (File.Exists(outputDbPath))
            File.Delete(outputDbPath);

        using var conn = new SqliteConnection($"Data Source={outputDbPath}");
        conn.Open();

        using (var initCmd = conn.CreateCommand())
        {
            initCmd.CommandText = File.ReadAllText(schemaSqlPath);
            initCmd.ExecuteNonQuery();
        }

        var refCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var catalogEntries = new List<NonDismPackageEntry>();

        using var tx = conn.BeginTransaction();

        foreach (string mumPath in mumFiles)
        {
            string pkgName = Path.GetFileNameWithoutExtension(mumPath);
            var (depPackages, depAssemblies) = ParseMumFile(mumPath);

            MasterRule? matchedRule = MatchRule(pkgName, rulesConfig.Rules);
            bool isLocked = matchedRule?.Locked ?? false;
            bool isNativeDism = nativeDismNames.Any(d =>
                pkgName.Contains(d, StringComparison.OrdinalIgnoreCase) ||
                d.Contains(pkgName, StringComparison.OrdinalIgnoreCase));

            int visibility = visibilities.TryGetValue(pkgName, out int v) ? v : 2;

            long pkgId;
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = """
                    INSERT OR IGNORE INTO packages (package_name, mum_path, rule_id, category, visibility, is_locked, is_native_dism)
                    VALUES ($name, $mum, $ruleId, $cat, $vis, $locked, $native);
                    SELECT id FROM packages WHERE package_name = $name;
                """;
                cmd.Parameters.AddWithValue("$name", pkgName);
                cmd.Parameters.AddWithValue("$mum", mumPath);
                cmd.Parameters.AddWithValue("$ruleId", (object?)matchedRule?.Id ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$cat", (object?)matchedRule?.Category ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$vis", visibility);
                cmd.Parameters.AddWithValue("$locked", isLocked ? 1 : 0);
                cmd.Parameters.AddWithValue("$native", isNativeDism ? 1 : 0);
                pkgId = (long)(cmd.ExecuteScalar() ?? 0L);
            }

            if (pkgId == 0L)
                continue;

            foreach (string childPkg in depPackages)
            {
                using var depCmd = conn.CreateCommand();
                depCmd.CommandText = "INSERT INTO package_dependencies (parent_package_id, child_package_name) VALUES ($pid, $child);";
                depCmd.Parameters.AddWithValue("$pid", pkgId);
                depCmd.Parameters.AddWithValue("$child", childPkg);
                depCmd.ExecuteNonQuery();
            }

            var linkedStems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string asm in depAssemblies)
            {
                if (stemsByAssembly.TryGetValue(asm, out var stems))
                {
                    foreach (string s in stems)
                        linkedStems.Add(s);
                }
            }

            foreach (string stem in linkedStems)
            {
                refCounts[stem] = refCounts.GetValueOrDefault(stem) + 1;
                using var linkCmd = conn.CreateCommand();
                linkCmd.CommandText = "INSERT OR IGNORE INTO package_manifests (package_id, manifest_stem) VALUES ($pid, $stem);";
                linkCmd.Parameters.AddWithValue("$pid", pkgId);
                linkCmd.Parameters.AddWithValue("$stem", stem);
                linkCmd.ExecuteNonQuery();
            }

            if (!isLocked && !isNativeDism)
            {
                catalogEntries.Add(new NonDismPackageEntry(
                    pkgName,
                    matchedRule?.Id ?? "unclassified",
                    matchedRule?.Category ?? "Unclassified",
                    visibility,
                    depPackages.Count,
                    linkedStems.Count
                ));
            }
        }

        foreach (var m in manifestByStem.Values)
        {
            int refs = refCounts.GetValueOrDefault(m.ManifestStem);
            using (var mCmd = conn.CreateCommand())
            {
                mCmd.CommandText = """
                    INSERT OR IGNORE INTO manifests (manifest_stem, assembly_name, manifest_path, payload_dir, ref_count)
                    VALUES ($stem, $asm, $mpath, $pdir, $refs);
                """;
                mCmd.Parameters.AddWithValue("$stem", m.ManifestStem);
                mCmd.Parameters.AddWithValue("$asm", m.AssemblyName);
                mCmd.Parameters.AddWithValue("$mpath", m.ManifestPath);
                mCmd.Parameters.AddWithValue("$pdir", (object?)m.PayloadDir ?? DBNull.Value);
                mCmd.Parameters.AddWithValue("$refs", refs);
                mCmd.ExecuteNonQuery();
            }

            foreach (string file in m.DeployedFiles)
            {
                using var fCmd = conn.CreateCommand();
                fCmd.CommandText = "INSERT INTO deployed_files (manifest_stem, target_path) VALUES ($stem, $path);";
                fCmd.Parameters.AddWithValue("$stem", m.ManifestStem);
                fCmd.Parameters.AddWithValue("$path", file);
                fCmd.ExecuteNonQuery();
            }
        }

        tx.Commit();

        var sortedCatalog = catalogEntries
            .OrderBy(x => x.Category)
            .ThenBy(x => x.PackageName)
            .ToList();

        File.WriteAllText(
            outputCatalogJsonPath,
            JsonSerializer.Serialize(sortedCatalog, new JsonSerializerOptions { WriteIndented = true })
        );

        Console.WriteLine($"[SUCCESS] Database compiled: {outputDbPath}");
        Console.WriteLine($"[SUCCESS] Non-DISM removable package catalog written ({sortedCatalog.Count} packages): {outputCatalogJsonPath}");
    }

    private static (List<string> DepPackages, List<string> DepAssemblies) ParseMumFile(string mumPath)
    {
        var depPackages = new List<string>();
        var depAssemblies = new List<string>();

        try
        {
            var settings = new XmlReaderSettings
            {
                IgnoreWhitespace = true,
                IgnoreComments = true,
                DtdProcessing = DtdProcessing.Ignore
            };
            using var reader = XmlReader.Create(mumPath, settings);
            bool inPackageBlock = false;
            bool rootIdentitySkipped = false;

            while (reader.Read())
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    if (reader.LocalName == "package")
                    {
                        inPackageBlock = true;
                    }
                    else if (reader.LocalName == "assemblyIdentity")
                    {
                        if (!rootIdentitySkipped)
                        {
                            rootIdentitySkipped = true;
                            continue;
                        }

                        string? name = reader.GetAttribute("name");
                        if (!string.IsNullOrEmpty(name))
                        {
                            if (inPackageBlock)
                                depPackages.Add(name);
                            else
                                depAssemblies.Add(name);
                        }
                    }
                }
                else if (reader.NodeType == XmlNodeType.EndElement && reader.LocalName == "package")
                {
                    inPackageBlock = false;
                }
            }
        }
        catch
        {
        }

        return (depPackages, depAssemblies);
    }

    private static MasterRule? MatchRule(string packageName, List<MasterRule> rules)
    {
        foreach (var rule in rules.OrderByDescending(r => r.Locked))
        {
            foreach (string pattern in rule.Patterns)
            {
                string regexPattern = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
                if (Regex.IsMatch(packageName, regexPattern, RegexOptions.IgnoreCase))
                    return rule;
            }
        }
        return null;
    }
}

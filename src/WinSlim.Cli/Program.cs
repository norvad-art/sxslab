using WinSlim.Core;

if (args.Length == 0)
{
    PrintUsage();
    return 1;
}

string command = args[0].Trim().ToLowerInvariant();

try
{
    switch (command)
    {
        case "index":
            if (args.Length < 7)
            {
                Console.Error.WriteLine("Usage: WinSlim.Cli.exe index <MountDir> <RulesJson> <SchemaSql> <ExclusionsTxt> <OutDbPath> <OutCatalogJson>");
                return 1;
            }

            GraphIndexer.BuildDatabase(
                Path.GetFullPath(args[1]),
                Path.GetFullPath(args[2]),
                Path.GetFullPath(args[3]),
                Path.GetFullPath(args[4]),
                Path.GetFullPath(args[5]),
                Path.GetFullPath(args[6])
            );
            return 0;

        case "strip":
            if (args.Length < 4)
            {
                Console.Error.WriteLine("Usage: WinSlim.Cli.exe strip <MountDir> <DbPath> <BatchJson>");
                return 1;
            }

            SurgicalRemover.RemoveBatch(
                Path.GetFullPath(args[1]),
                Path.GetFullPath(args[2]),
                Path.GetFullPath(args[3])
            );
            return 0;

        default:
            Console.Error.WriteLine($"Unknown command: {command}");
            PrintUsage();
            return 1;
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[ERROR] {ex.Message}");
    return 1;
}

static void PrintUsage()
{
    Console.WriteLine("WinSlim.Cli Commands:");
    Console.WriteLine("  index <MountDir> <RulesJson> <SchemaSql> <ExclusionsTxt> <OutDbPath> <OutCatalogJson>");
    Console.WriteLine("  strip <MountDir> <DbPath> <BatchJson>");
}

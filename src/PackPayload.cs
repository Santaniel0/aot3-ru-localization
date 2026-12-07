using System;
using System.IO;
using System.IO.Compression;
using System.Linq;

namespace PackPayload
{
    internal static class Program
    {
        public static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("Usage: PackPayload <translationsDir> <outZip>");
                return 1;
            }

            string srcDir = Path.GetFullPath(args[0]);
            string outZip = Path.GetFullPath(args[1]);
            Directory.CreateDirectory(Path.GetDirectoryName(outZip));
            if (File.Exists(outZip)) File.Delete(outZip);

            var files = Directory.GetFiles(srcDir, "*.tsv", SearchOption.AllDirectories)
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            int count = 0;
            using (var fs = File.Create(outZip))
            using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                foreach (var file in files)
                {
                    string rel = file.Substring(srcDir.Length).TrimStart('\\', '/').Replace('\\', '/');
                    if (rel.Equals("GUI/ArticleString.tsv", StringComparison.OrdinalIgnoreCase)) continue;
                    var entry = zip.CreateEntry(rel, CompressionLevel.Optimal);
                    using (var inStream = File.OpenRead(file))
                    using (var outStream = entry.Open())
                    {
                        inStream.CopyTo(outStream);
                    }
                    count++;
                }
            }

            long sizeKb = new FileInfo(outZip).Length / 1024;
            Console.WriteLine(string.Format("Packed {0} TSV files -> {1} ({2} KB)", count, outZip, sizeKb));
            return 0;
        }
    }
}

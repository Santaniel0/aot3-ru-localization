using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Aot3RuInstaller
{
    public sealed class ArcEntry
    {
        public ulong Hash;
        public uint Flag;
        public uint Pad;
        public byte[] RawData;
    }

    public sealed class TextEntry
    {
        public uint Id;
        public byte[] Meta; // 12 bytes
        public string Text;
    }

    public sealed class TextBin
    {
        public byte[] HeaderExtra; // 8 bytes
        public readonly List<TextEntry> Entries = new List<TextEntry>();

        public static TextBin Parse(byte[] data)
        {
            if (data == null || data.Length < 16)
                throw new InvalidDataException("TextBin payload too short.");

            int count = BitConverter.ToInt32(data, 0);
            int poolSize = BitConverter.ToInt32(data, 4);
            if (count < 0 || poolSize < 0 || 16L + (long)count * 20L + poolSize != data.Length)
                throw new InvalidDataException(string.Format(
                    "TextBin size mismatch (count={0}, pool={1}, len={2}).", count, poolSize, data.Length));

            var tb = new TextBin { HeaderExtra = new byte[8] };
            Buffer.BlockCopy(data, 8, tb.HeaderExtra, 0, 8);

            int tableEnd = 16 + count * 20;
            for (int i = 0; i < count; i++)
            {
                int eo = 16 + i * 20;
                uint id = BitConverter.ToUInt32(data, eo);
                int rel = BitConverter.ToInt32(data, eo + 4);
                byte[] meta = new byte[12];
                Buffer.BlockCopy(data, eo + 8, meta, 0, 12);

                int strOff = eo + 4 + rel;
                if (strOff < tableEnd || strOff >= data.Length)
                    throw new InvalidDataException("TextBin string offset out of bounds at index " + i);

                int end = strOff;
                while (end < data.Length && data[end] != 0) end++;
                string text = Encoding.UTF8.GetString(data, strOff, end - strOff);

                tb.Entries.Add(new TextEntry { Id = id, Meta = meta, Text = text });
            }
            return tb;
        }

        public byte[] Build()
        {
            int count = Entries.Count;
            int tableEnd = 16 + count * 20;
            using (var poolMs = new MemoryStream())
            {
                int[] strPoolOffsets = new int[count];
                for (int i = 0; i < count; i++)
                {
                    strPoolOffsets[i] = (int)poolMs.Position;
                    byte[] utf8 = Encoding.UTF8.GetBytes(Entries[i].Text ?? "");
                    poolMs.Write(utf8, 0, utf8.Length);
                    poolMs.WriteByte(0);
                }

                byte[] pool = poolMs.ToArray();
                byte[] result = new byte[tableEnd + pool.Length];
                Buffer.BlockCopy(BitConverter.GetBytes(count), 0, result, 0, 4);
                Buffer.BlockCopy(BitConverter.GetBytes(pool.Length), 0, result, 4, 4);
                Buffer.BlockCopy(HeaderExtra, 0, result, 8, 8);

                for (int i = 0; i < count; i++)
                {
                    int eo = 16 + i * 20;
                    int targetOff = tableEnd + strPoolOffsets[i];
                    int rel = targetOff - (eo + 4);
                    Buffer.BlockCopy(BitConverter.GetBytes(Entries[i].Id), 0, result, eo, 4);
                    Buffer.BlockCopy(BitConverter.GetBytes(rel), 0, result, eo + 4, 4);
                    Buffer.BlockCopy(Entries[i].Meta, 0, result, eo + 8, 12);
                }
                Buffer.BlockCopy(pool, 0, result, tableEnd, pool.Length);
                return result;
            }
        }
    }

    public sealed class Aot3Crypto
    {
        public readonly byte[] Key;
        public readonly byte[] Iv;
        public readonly byte[] Tail;
        public readonly long KeyOffset;
        public readonly long IvOffset;
        public readonly long TailOffset;

        internal Aot3Crypto(byte[] key, byte[] iv, byte[] tail)
        {
            Key = key;
            Iv = iv;
            Tail = tail;
        }

        /// <param name="data1Entries">Entries of data1.arc, used to recognize the right constants in the exe.</param>
        public Aot3Crypto(string exePath, List<ArcEntry> data1Entries)
        {
            var titleHashes = new HashSet<ulong>();
            foreach (var lang in Aot3Patcher.AllLangs)
                titleHashes.Add(HashPath("./asset/bulk/text_data/" + lang + "/TitleMenuText.bin"));

            var finder = new Aot3KeyFinder(
                File.ReadAllBytes(exePath),
                data1Entries.FindAll(e => titleHashes.Contains(e.Hash)).ConvertAll(e => e.RawData),
                data1Entries.ConvertAll(e => e.RawData));
            Key = finder.Key;
            Iv = finder.Iv;
            Tail = finder.Tail;
            KeyOffset = finder.KeyOffset;
            IvOffset = finder.IvOffset;
            TailOffset = finder.TailOffset;
        }

        public byte[] Decrypt(byte[] data)
        {
            byte[] outBuf = (byte[])data.Clone();
            int fullLen = (data.Length / 16) * 16;
            byte[] lastCt = (byte[])Iv.Clone();

            if (fullLen > 0)
            {
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.None;
                    aes.Key = Key;
                    aes.IV = Iv;
                    using (var dec = aes.CreateDecryptor())
                        dec.TransformBlock(data, 0, fullLen, outBuf, 0);
                }
                Buffer.BlockCopy(data, fullLen - 16, lastCt, 0, 16);
            }

            int rem = data.Length - fullLen;
            if (rem > 0)
            {
                int prev = lastCt[0];
                for (int j = 0; j < rem; j++)
                {
                    byte ct = data[fullLen + j];
                    int idx = prev % 19;
                    outBuf[fullLen + j] = (byte)(ct ^ Tail[idx * 16 + j] ^ lastCt[j]);
                    prev = ct;
                }
            }
            return outBuf;
        }

        public byte[] Encrypt(byte[] plain)
        {
            byte[] outBuf = (byte[])plain.Clone();
            int fullLen = (plain.Length / 16) * 16;
            byte[] lastCt = (byte[])Iv.Clone();

            if (fullLen > 0)
            {
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.None;
                    aes.Key = Key;
                    aes.IV = Iv;
                    using (var enc = aes.CreateEncryptor())
                        enc.TransformBlock(plain, 0, fullLen, outBuf, 0);
                }
                Buffer.BlockCopy(outBuf, fullLen - 16, lastCt, 0, 16);
            }

            int rem = plain.Length - fullLen;
            if (rem > 0)
            {
                int prev = lastCt[0];
                for (int j = 0; j < rem; j++)
                {
                    int idx = prev % 19;
                    byte ct = (byte)(plain[fullLen + j] ^ Tail[idx * 16 + j] ^ lastCt[j]);
                    outBuf[fullLen + j] = ct;
                    prev = ct;
                }
            }
            return outBuf;
        }

        public static ulong HashPath(string s)
        {
            ulong h = 0xCBF29CE484222325UL;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '.' || c == '/') c = '_';
                else if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                h ^= (ulong)(sbyte)(byte)c;
                h *= 0x100000001B3UL;
            }
            return h;
        }
    }

    public sealed class PatchResult
    {
        public int Data1FilesPatched;
        public int Data1StringsPatched;
        public int Data4FilesPatched;
        public int Data4StringsPatched;
        public int FontGlyphsFixed;
        public string FontWarning; // null if the font fix was applied
        public readonly List<string> Warnings = new List<string>();
        public bool BackupCreated;
        public bool UsedExistingBackup;
    }

    public static class Aot3Patcher
    {
        public const string AppVersion = "1.1.1";
        private const string BackupFolderName = ".aot3-ru-backup";
        private const string EmbeddedZipResource = "ru_translations.zip";

        private static readonly string[] StringTypeFiles = {
            "text_data/Type/Common/StringType_GUI.bin",
            "text_data/Type/Common/StringType_PM.bin",
            "text_data/Type/Common/StringType_JK.bin",
            "text_data/Type/Common/StringType_NM.bin",
            "text_data/Type/Common/StringType_SI.bin",
            "text_data/Type/Common/StringType_MEV.bin",
            "text_data/Type/Common/StringType_CEV.bin",
            "text_data/Type/Common/StringType_DM.bin",
            "text_data/Type/Common/StringType_RT.bin",
            "text_data/Type/Common/StringType_GEV.bin",
            "text_data/Type/Common/StringType_SV.bin",
            "text_data/Type/Common/StringType_VMES.bin"
        };

        internal static readonly string[] AllLangs = {
            "JPN", "ENG", "FRA", "ITA", "GER", "ESE", "SCH", "TCH", "HAN"
        };

        public static bool IsGameRunning()
        {
            return Process.GetProcessesByName("AOT3").Length > 0;
        }

        public static bool IsValidGameDir(string dir)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) return false;
            return File.Exists(Path.Combine(dir, "AOT3.exe"))
                && File.Exists(Path.Combine(GetArchiveDir(dir), "data1.arc"))
                && File.Exists(Path.Combine(GetArchiveDir(dir), "data4.arc"));
        }

        public static string GetBackupDir(string gameDir)
        {
            return Path.Combine(gameDir, BackupFolderName);
        }

        public static bool HasBackup(string gameDir)
        {
            if (string.IsNullOrWhiteSpace(gameDir)) return false;
            return FindBackup(gameDir, "data1.arc") != null || FindBackup(gameDir, "data4.arc") != null;
        }

        private static string NormalizePath(string p)
        {
            if (string.IsNullOrWhiteSpace(p)) return "";
            return p.Trim().Replace('/', '\\').TrimEnd('\\');
        }

        private static string TryReadInstallDirFromManifest(string manifestPath)
        {
            try
            {
                if (!File.Exists(manifestPath)) return null;
                string txt = File.ReadAllText(manifestPath, Encoding.UTF8);
                var m = Regex.Match(txt, "\"installdir\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
                return m.Success ? m.Groups[1].Value.Trim() : "AOT3";
            }
            catch { return null; }
        }

        public static string AutoDetectGameDir()
        {
            var steamRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam"))
                {
                    var p = k != null ? k.GetValue("SteamPath") as string : null;
                    if (!string.IsNullOrWhiteSpace(p)) steamRoots.Add(NormalizePath(p));
                }
            }
            catch { }

            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Valve\Steam"))
                {
                    var p = k != null ? k.GetValue("InstallPath") as string : null;
                    if (!string.IsNullOrWhiteSpace(p)) steamRoots.Add(NormalizePath(p));
                }
            }
            catch { }

            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Valve\Steam"))
                {
                    var p = k != null ? k.GetValue("InstallPath") as string : null;
                    if (!string.IsNullOrWhiteSpace(p)) steamRoots.Add(NormalizePath(p));
                }
            }
            catch { }

            // Fallback common roots
            steamRoots.Add(@"C:\Program Files (x86)\Steam");
            steamRoots.Add(@"C:\Program Files\Steam");
            steamRoots.Add(@"D:\Steam");
            steamRoots.Add(@"D:\SteamLibrary");
            steamRoots.Add(@"E:\SteamLibrary");

            var libraries = new HashSet<string>(steamRoots, StringComparer.OrdinalIgnoreCase);
            var rxPath = new Regex("\"path\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
            var rxLegacy = new Regex("^\\s*\"\\d+\"\\s+\"([A-Za-z]:[^\"]+)\"", RegexOptions.Multiline);

            foreach (var root in steamRoots)
            {
                string[] vdfs = {
                    Path.Combine(root, @"config\libraryfolders.vdf"),
                    Path.Combine(root, @"steamapps\libraryfolders.vdf")
                };
                foreach (var vdf in vdfs)
                {
                    try
                    {
                        if (!File.Exists(vdf)) continue;
                        string text = File.ReadAllText(vdf, Encoding.UTF8);
                        foreach (Match m in rxPath.Matches(text))
                        {
                            string lib = NormalizePath(m.Groups[1].Value.Replace(@"\\", @"\"));
                            if (!string.IsNullOrWhiteSpace(lib)) libraries.Add(lib);
                        }
                        foreach (Match m in rxLegacy.Matches(text))
                        {
                            string lib = NormalizePath(m.Groups[1].Value.Replace(@"\\", @"\"));
                            if (!string.IsNullOrWhiteSpace(lib)) libraries.Add(lib);
                        }
                    }
                    catch { }
                }
            }

            // Tier 1: Authoritative Steam manifest for Full Game (AppID 2916700)
            foreach (var lib in libraries)
            {
                try
                {
                    string manifest = Path.Combine(lib, @"steamapps\appmanifest_2916700.acf");
                    string installDir = TryReadInstallDirFromManifest(manifest);
                    if (!string.IsNullOrWhiteSpace(installDir))
                    {
                        string full = Path.Combine(Path.Combine(lib, @"steamapps\common"), installDir);
                        if (IsValidGameDir(full)) return full;
                    }
                }
                catch { }
            }

            // Tier 2: Heuristic fallback across libraries (skipping Demo AppID 4517540)
            foreach (var lib in libraries)
            {
                try
                {
                    string c = Path.Combine(lib, @"steamapps\common\AOT3");
                    if (IsValidGameDir(c)) return c;
                }
                catch { }
            }

            return "";
        }

        public static Dictionary<string, Dictionary<int, string>> LoadTranslations(string externalDir, Action<string> log)
        {
            var dict = new Dictionary<string, Dictionary<int, string>>(StringComparer.OrdinalIgnoreCase);

            if (!string.IsNullOrWhiteSpace(externalDir) && Directory.Exists(externalDir))
            {
                if (log != null) log("Загрузка переводов из папки: " + externalDir);
                foreach (var file in Directory.GetFiles(externalDir, "*.tsv", SearchOption.AllDirectories))
                {
                    string rel = file.Substring(externalDir.Length).TrimStart('\\', '/').Replace('\\', '/');
                    if (rel.Equals("GUI/ArticleString.tsv", StringComparison.OrdinalIgnoreCase)) continue;
                    LoadTsvIntoDict(rel, File.ReadAllLines(file, Encoding.UTF8), dict);
                }
                return dict;
            }

            var asm = Assembly.GetExecutingAssembly();
            Stream resStream = asm.GetManifestResourceStream(EmbeddedZipResource);
            if (resStream == null)
            {
                foreach (var name in asm.GetManifestResourceNames())
                {
                    if (name.EndsWith(EmbeddedZipResource, StringComparison.OrdinalIgnoreCase))
                    {
                        resStream = asm.GetManifestResourceStream(name);
                        break;
                    }
                }
            }

            if (resStream == null)
                throw new InvalidOperationException("Встроенный пакет переводов (ru_translations.zip) не найден в исполняемом файле.");

            using (resStream)
            using (var zip = new ZipArchive(resStream, ZipArchiveMode.Read))
            {
                foreach (var entry in zip.Entries)
                {
                    if (!entry.FullName.EndsWith(".tsv", StringComparison.OrdinalIgnoreCase)) continue;
                    string rel = entry.FullName.Replace('\\', '/').TrimStart('/');
                    if (rel.Equals("GUI/ArticleString.tsv", StringComparison.OrdinalIgnoreCase)) continue;

                    using (var sr = new StreamReader(entry.Open(), Encoding.UTF8))
                    {
                        var lines = new List<string>();
                        string line;
                        while ((line = sr.ReadLine()) != null) lines.Add(line);
                        LoadTsvIntoDict(rel, lines, dict);
                    }
                }
            }

            if (log != null) log("Загружено встроенных таблиц перевода: " + dict.Count);
            return dict;
        }

        private static void LoadTsvIntoDict(string relPath, IEnumerable<string> lines, Dictionary<string, Dictionary<int, string>> dict)
        {
            // Supports both:
            // 1) Consolidated per-category TSV at root: "<Cat>.tsv" with lines "<Table>\t<Index>\t<Text>"
            // 2) Per-table TSV in subfolder: "<Cat>/<Table>.tsv" with lines "<Index>\t<Text>"
            if (!relPath.Contains("/"))
            {
                string cat = Path.GetFileNameWithoutExtension(relPath);
                foreach (var line in lines)
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    int tab1 = line.IndexOf('\t');
                    if (tab1 <= 0) continue;
                    int tab2 = line.IndexOf('\t', tab1 + 1);
                    if (tab2 <= tab1 + 1) continue;

                    string table = line.Substring(0, tab1);
                    if (cat.Equals("GUI", StringComparison.OrdinalIgnoreCase) &&
                        table.Equals("ArticleString", StringComparison.OrdinalIgnoreCase))
                        continue;

                    int idx;
                    if (!int.TryParse(line.Substring(tab1 + 1, tab2 - tab1 - 1), out idx)) continue;
                    string key = cat + "/" + table + ".tsv";
                    Dictionary<int, string> map;
                    if (!dict.TryGetValue(key, out map))
                    {
                        map = new Dictionary<int, string>();
                        dict[key] = map;
                    }
                    map[idx] = UnescapeTsv(line.Substring(tab2 + 1));
                }
            }
            else
            {
                dict[relPath] = ParseTsvLines(lines);
            }
        }

        private static Dictionary<int, string> ParseTsvLines(IEnumerable<string> lines)
        {
            var overrides = new Dictionary<int, string>();
            foreach (var line in lines)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                int tab = line.IndexOf('\t');
                if (tab <= 0) continue;
                int idx;
                if (!int.TryParse(line.Substring(0, tab), out idx)) continue;
                overrides[idx] = UnescapeTsv(line.Substring(tab + 1));
            }
            return overrides;
        }

        private static string UnescapeTsv(string s)
        {
            var sb = new StringBuilder(s.Length);
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] == '\\' && i + 1 < s.Length)
                {
                    char n = s[++i];
                    if (n == 'n') sb.Append('\n');
                    else if (n == 'r') sb.Append('\r');
                    else if (n == 't') sb.Append('\t');
                    else if (n == '\\') sb.Append('\\');
                    else { sb.Append('\\'); sb.Append(n); }
                }
                else sb.Append(s[i]);
            }
            return sb.ToString();
        }

        private const uint ArcMagic = 0x9186A482U;

        private struct ArcTableRow
        {
            public ulong Hash;
            public uint Flag;
            public uint Pad;
            public ulong Size;
            public ulong Offset;
        }

        private static List<ArcTableRow> ReadArcTable(BinaryReader br, string path)
        {
            string name = Path.GetFileName(path);
            var fs = br.BaseStream;
            if (fs.Length < 0x20 || br.ReadUInt32() != ArcMagic)
                throw new InvalidDataException("Неверная сигнатура архива: " + name);
            uint ver = br.ReadUInt32();
            if (ver != 1U)
                throw new InvalidDataException("Неподдерживаемая версия архива " + name + ": " + ver);
            br.ReadUInt64(); // hdrSz
            br.ReadUInt32(); // entSz
            uint count = br.ReadUInt32();
            ulong tblOff = br.ReadUInt64();
            if (tblOff > (ulong)fs.Length || count > ((ulong)fs.Length - tblOff) / 0x20)
                throw new InvalidDataException("Архив повреждён: " + name);

            var rows = new List<ArcTableRow>((int)count);
            fs.Position = (long)tblOff;
            for (uint i = 0; i < count; i++)
            {
                var row = new ArcTableRow();
                row.Hash = br.ReadUInt64();
                row.Flag = br.ReadUInt32();
                row.Pad = br.ReadUInt32();
                row.Size = br.ReadUInt64();
                row.Offset = br.ReadUInt64();
                rows.Add(row);
            }
            return rows;
        }

        private static List<ulong> ReadArcHashes(string path)
        {
            using (var br = new BinaryReader(File.OpenRead(path)))
                return ReadArcTable(br, path).ConvertAll(r => r.Hash);
        }

        private static List<ArcEntry> ReadArc(string path)
        {
            var list = new List<ArcEntry>();
            using (var br = new BinaryReader(File.OpenRead(path)))
            {
                foreach (var row in ReadArcTable(br, path))
                {
                    br.BaseStream.Position = (long)row.Offset;
                    byte[] raw = br.ReadBytes((int)row.Size);
                    if ((ulong)raw.Length != row.Size)
                        throw new InvalidDataException("Архив обрезан: " + Path.GetFileName(path));
                    list.Add(new ArcEntry { Hash = row.Hash, Flag = row.Flag, Pad = row.Pad, RawData = raw });
                }
            }
            return list;
        }

        private static void ClearReadOnly(string path)
        {
            if (!File.Exists(path)) return;
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
        }

        /// <summary>Moves a finished temporary file over the target.</summary>
        private static void ReplaceFile(string tmpPath, string targetPath)
        {
            ClearReadOnly(targetPath);
            try
            {
                if (File.Exists(targetPath))
                    File.Replace(tmpPath, targetPath, null, true);
                else
                    File.Move(tmpPath, targetPath);
            }
            catch (Exception)
            {
                if (!File.Exists(tmpPath)) throw;
                if (File.Exists(targetPath)) File.Delete(targetPath);
                File.Move(tmpPath, targetPath);
            }
        }

        private static void WriteArcAtomic(string targetPath, string tempDir, List<ArcEntry> entries, Action<string> beforeReplace)
        {
            // IMPORTANT: Never create temporary files inside asset\archive\ because AOT3.exe mounts
            // EVERY file matching magic 0x9186A482 in asset\archive\* alphabetically!
            Directory.CreateDirectory(tempDir);
            string tmpPath = Path.Combine(tempDir, Path.GetFileName(targetPath) + ".ru_tmp");
            try
            {
                using (var fs = File.Create(tmpPath))
                using (var bw = new BinaryWriter(fs))
                {
                    uint count = (uint)entries.Count;
                    bw.Write(0x9186A482U);
                    bw.Write(1U);
                    bw.Write(0x20UL);
                    bw.Write(0x20U);
                    bw.Write(count);
                    bw.Write(0x20UL);

                    long dataStart = 0x20L + (long)count * 0x20L;
                    dataStart = (dataStart + 0x1FL) & ~0x1FL;

                    long curOff = dataStart;
                    var offsets = new long[count];
                    for (int i = 0; i < count; i++)
                    {
                        offsets[i] = curOff;
                        bw.Write(entries[i].Hash);
                        bw.Write(entries[i].Flag);
                        bw.Write(entries[i].Pad);
                        bw.Write((ulong)entries[i].RawData.Length);
                        bw.Write((ulong)curOff);
                        curOff += entries[i].RawData.Length;
                        curOff = (curOff + 0x1FL) & ~0x1FL;
                    }

                    while (fs.Position < dataStart) bw.Write((byte)0);

                    byte[] padBuf = new byte[32];
                    for (int i = 0; i < count; i++)
                    {
                        if (fs.Position != offsets[i])
                            throw new InvalidOperationException("Ошибка выравнивания смещений архива.");
                        bw.Write(entries[i].RawData);
                        long rem = fs.Position & 0x1FL;
                        if (rem != 0)
                            bw.Write(padBuf, 0, (int)(0x20L - rem));
                    }
                    bw.Flush();
                    fs.Flush(true);
                }

                beforeReplace(tmpPath);
                ReplaceFile(tmpPath, targetPath);
            }
            catch
            {
                if (File.Exists(tmpPath))
                {
                    try { File.Delete(tmpPath); } catch { }
                }
                throw;
            }
        }

        private static string ReadCStr(byte[] b, int off)
        {
            if (off < 0 || off >= b.Length) return "";
            int e = off;
            while (e < b.Length && b[e] != 0) e++;
            return Encoding.UTF8.GetString(b, off, e - off);
        }

        private static List<Tuple<string, string, string>> DiscoverTables(Dictionary<ulong, ArcEntry> map, Aot3Crypto crypto)
        {
            var result = new List<Tuple<string, string, string>>();
            var seen = new HashSet<string>();

            foreach (var sf in StringTypeFiles)
            {
                string cat = Path.GetFileNameWithoutExtension(sf).Replace("StringType_", "");
                ArcEntry ae;
                if (!map.TryGetValue(Aot3Crypto.HashPath("./asset/bulk/" + sf), out ae)) continue;

                byte[] d = crypto.Decrypt(ae.RawData);
                int n = BitConverter.ToInt32(d, 0);
                if (n < 0 || n > 10000)
                    throw new InvalidDataException("Не удалось расшифровать StringType (возможно, обновился AOT3.exe).");

                for (int i = 0; i < n; i++)
                {
                    int eo = 16 + i * 24;
                    if (eo + 24 > d.Length) break;
                    string dirStr = ReadCStr(d, eo + 8 + BitConverter.ToInt32(d, eo + 8));
                    string fnStr = ReadCStr(d, eo + 12 + BitConverter.ToInt32(d, eo + 12));
                    string key = dirStr + "|" + fnStr;
                    if (seen.Contains(key)) continue;

                    if (map.ContainsKey(Aot3Crypto.HashPath("./asset/bulk/" + dirStr + "ENG/" + fnStr)) &&
                        map.ContainsKey(Aot3Crypto.HashPath("./asset/bulk/" + dirStr + "FRA/" + fnStr)))
                    {
                        seen.Add(key);
                        result.Add(Tuple.Create(cat, dirStr, fnStr));
                    }
                }
            }

            if (result.Count < 700)
                throw new InvalidDataException("Найдено слишком мало таблиц текста (" + result.Count + "). Проверьте версию AOT3.exe.");

            return result;
        }

        // ---- Install / check / uninstall ------------------------------------------------------

        private const string ArchiveSubdir = "asset/archive";
        private const string StateFileName = "installed.tsv";
        private const string LanguageLabelOriginal = "Français";
        private const string LanguageLabelRussian = "Русский";
        private const int LanguageLabelIndex = 51;
        private const string VerifyInSteam =
            "Steam → ПКМ по игре → Свойства → Установленные файлы → «Проверить целостность файлов игры»";

        /// <summary>One .arc file to rewrite. Nothing is written until every plan has been built.</summary>
        private sealed class ArchivePlan
        {
            public string Name;            // "data1.arc"
            public string TargetPath;
            public string BackupPath;      // where the backup lives after installation
            public string ExistingBackup;  // current backup location, null if none
            public bool CurrentIsOriginal; // the file on disk is unpatched, so it becomes the new backup
            public List<ArcEntry> Entries;
        }

        private sealed class InstallPlan
        {
            public readonly List<ArchivePlan> Archives = new List<ArchivePlan>();
            public readonly PatchResult Result = new PatchResult();
        }

        private static string GetArchiveDir(string gameDir)
        {
            return Path.Combine(gameDir, ArchiveSubdir.Replace('/', Path.DirectorySeparatorChar));
        }

        private static string FindBackup(string gameDir, string arcName)
        {
            string bak = Path.Combine(GetBackupDir(gameDir), arcName + ".bak");
            if (File.Exists(bak)) return bak;
            string legacy = Path.Combine(GetArchiveDir(gameDir), arcName + ".bak"); // v1.0.0
            return File.Exists(legacy) ? legacy : null;
        }

        private static string HashFile(string path)
        {
            using (var fs = File.OpenRead(path))
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
        }

        /// <summary>
        /// SHA-256 of every archive this installer wrote and of its backup, as "name TAB hash" lines. While an archive is being
        /// replaced it has two lines, so an interrupted run still recognizes whichever file is on disk.
        /// </summary>
        private static List<KeyValuePair<string, string>> LoadState(string gameDir)
        {
            var state = new List<KeyValuePair<string, string>>();
            string path = Path.Combine(GetBackupDir(gameDir), StateFileName);
            if (!File.Exists(path)) return state;
            foreach (var line in File.ReadAllLines(path))
            {
                string[] f = line.Split('\t');
                if (f.Length == 2) state.Add(new KeyValuePair<string, string>(f[0], f[1]));
            }
            return state;
        }

        private static void SetState(List<KeyValuePair<string, string>> state, string name, string hash)
        {
            state.RemoveAll(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase));
            state.Add(new KeyValuePair<string, string>(name, hash));
        }

        private static bool IsWrittenByUs(string path, List<KeyValuePair<string, string>> state)
        {
            string name = Path.GetFileName(path);
            if (!state.Exists(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase))) return false;
            string hash = HashFile(path);
            return state.Exists(kv => kv.Key.Equals(name, StringComparison.OrdinalIgnoreCase) && kv.Value == hash);
        }

        private static void SaveState(string gameDir, List<KeyValuePair<string, string>> state)
        {
            var lines = new List<string>();
            foreach (var kv in state) lines.Add(kv.Key + "\t" + kv.Value);
            File.WriteAllLines(Path.Combine(GetBackupDir(gameDir), StateFileName), lines.ToArray());
        }

        private static Dictionary<ulong, ArcEntry> MapByHash(List<ArcEntry> entries)
        {
            var map = new Dictionary<ulong, ArcEntry>(entries.Count);
            foreach (var e in entries) map[e.Hash] = e;
            return map;
        }

        private static ulong TitleMenuHash(string lang)
        {
            return Aot3Crypto.HashPath("./asset/bulk/text_data/" + lang + "/TitleMenuText.bin");
        }

        private static ulong TableHash(Tuple<string, string, string> table, string lang)
        {
            return Aot3Crypto.HashPath("./asset/bulk/" + table.Item2 + lang + "/" + table.Item3);
        }

        private static int FindLabel(TextBin tb, string label)
        {
            if (tb.Entries.Count > LanguageLabelIndex && tb.Entries[LanguageLabelIndex].Text == label)
                return LanguageLabelIndex;
            return tb.Entries.FindIndex(e => e.Text == label);
        }

        private static bool RenameLanguage(ArcEntry entry, Aot3Crypto crypto)
        {
            var tb = TextBin.Parse(crypto.Decrypt(entry.RawData));
            int i = FindLabel(tb, LanguageLabelOriginal);
            if (i < 0) return FindLabel(tb, LanguageLabelRussian) >= 0;
            tb.Entries[i].Text = LanguageLabelRussian;
            entry.RawData = crypto.Encrypt(tb.Build());
            return true;
        }

        private static bool HasRussianLabel(ArcEntry entry, Aot3Crypto crypto)
        {
            return FindLabel(TextBin.Parse(crypto.Decrypt(entry.RawData)), LanguageLabelRussian) >= 0;
        }

        /// <summary>data4.arc has no known file names: 9 languages x 8 tables, table 4 being the title menu.</summary>
        private static bool IsData4LayoutKnown(List<ArcEntry> entries, Aot3Crypto crypto)
        {
            if (entries.Count != 72) return false;
            try
            {
                for (int lang = 0; lang < 9; lang++)
                {
                    var tb = TextBin.Parse(crypto.Decrypt(entries[lang * 8 + 4].RawData));
                    if (FindLabel(tb, LanguageLabelOriginal) < 0 && FindLabel(tb, LanguageLabelRussian) < 0) return false;
                }
                for (int i = 0; i < 8; i++) TextBin.Parse(crypto.Decrypt(entries[16 + i].RawData));
                return true;
            }
            catch (InvalidDataException) { return false; }
        }

        private static bool IsData4EntryPatched(int index)
        {
            return (index >= 16 && index < 24) || index % 8 == 4;
        }

        /// <summary>True if two archives differ only in entries the localization rewrites.</summary>
        private static bool IsSameGameVersion(List<ArcEntry> a, List<ArcEntry> b, Func<int, ulong, bool> isPatchedEntry)
        {
            if (a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++)
            {
                if (a[i].Hash != b[i].Hash || a[i].Flag != b[i].Flag || a[i].Pad != b[i].Pad) return false;
                if (isPatchedEntry(i, a[i].Hash)) continue;
                if (a[i].RawData.Length != b[i].RawData.Length) return false;
                for (int k = 0; k < a[i].RawData.Length; k++)
                    if (a[i].RawData[k] != b[i].RawData[k]) return false;
            }
            return true;
        }

        /// <summary>
        /// Decides which file holds the original text. A Steam update replaces patched archives with new
        /// originals and leaves our backups behind, so an unpatched archive always wins over its backup.
        /// </summary>
        private static ArchivePlan ResolveOriginal(string gameDir, string name, List<ArcEntry> current, bool looksPatched,
            Func<int, ulong, bool> isPatchedEntry, List<KeyValuePair<string, string>> state, Action<string> info)
        {
            var plan = new ArchivePlan
            {
                Name = name,
                TargetPath = Path.Combine(GetArchiveDir(gameDir), name),
                BackupPath = Path.Combine(GetBackupDir(gameDir), name + ".bak"),
                ExistingBackup = FindBackup(gameDir, name),
                Entries = current
            };

            bool writtenByUs = IsWrittenByUs(plan.TargetPath, state);
            if (!writtenByUs && !looksPatched)
            {
                plan.CurrentIsOriginal = true;
                if (plan.ExistingBackup != null)
                    info(name + ": файл обновлён игрой — старая резервная копия будет заменена.");
                return plan;
            }

            if (plan.ExistingBackup == null)
            {
                info("Внимание: " + name + " уже переведён, но резервной копии нет — обновляю поверх.");
                return plan;
            }

            var backup = ReadArc(plan.ExistingBackup);
            bool backupRecorded = writtenByUs && IsWrittenByUs(plan.ExistingBackup, state);
            if (!backupRecorded && !IsSameGameVersion(current, backup, isPatchedEntry))
                throw new InvalidDataException(
                    name + " переведён, но его резервная копия — от другой версии игры. Восстановите файлы: " +
                    VerifyInSteam + ", затем запустите установщик снова.");
            plan.Entries = backup;
            return plan;
        }

        private static Aot3Crypto CreateCrypto(string gameDir, List<ArcEntry> data1, Action<string> info)
        {
            info("Поиск параметров шифрования в AOT3.exe...");
            var crypto = new Aot3Crypto(Path.Combine(gameDir, "AOT3.exe"), data1);
            info(string.Format("Ключ 0x{0:X}, IV 0x{1:X}, таблица 0x{2:X}.",
                crypto.KeyOffset, crypto.IvOffset, crypto.TailOffset));
            return crypto;
        }

        /// <summary>Hashes of the entries rewritten in data1.arc and in any archive that overrides it.</summary>
        private static HashSet<ulong> PatchedHashes(List<Tuple<string, string, string>> tables)
        {
            var set = new HashSet<ulong>();
            foreach (var t in tables) set.Add(TableHash(t, "FRA"));
            foreach (var lang in AllLangs) set.Add(TitleMenuHash(lang));
            return set;
        }

        /// <summary>
        /// Archives other than data1/data4 that also contain translated tables. The engine mounts
        /// asset\archive\* alphabetically and later files win, so an update can ship new text this way.
        /// </summary>
        private static List<string> FindOverrideArchives(string gameDir, HashSet<ulong> patched, List<string> warnings)
        {
            var result = new List<string>();
            foreach (var path in Directory.GetFiles(GetArchiveDir(gameDir)))
            {
                string name = Path.GetFileName(path);
                if (!name.EndsWith(".arc", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("data1.arc", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("data4.arc", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    if (ReadArcHashes(path).Exists(patched.Contains)) result.Add(name);
                }
                catch (InvalidDataException ex)
                {
                    warnings.Add("Архив пропущен. " + ex.Message);
                }
            }
            result.Sort(StringComparer.OrdinalIgnoreCase);
            return result;
        }

        private static bool LooksPatched(Dictionary<ulong, ArcEntry> map, Aot3Crypto crypto)
        {
            foreach (var lang in AllLangs)
            {
                ArcEntry e;
                if (map.TryGetValue(TitleMenuHash(lang), out e) && HasRussianLabel(e, crypto)) return true;
            }
            return false;
        }

        private static int ApplyOverrides(ArcEntry entry, Dictionary<int, string> overrides, Aot3Crypto crypto, out bool layoutChanged)
        {
            var tb = TextBin.Parse(crypto.Decrypt(entry.RawData));

            // Translations are keyed by row number and cover exactly the non-empty rows. Any mismatch
            // means the game update added or removed rows, so text may be missing or shifted.
            layoutChanged = false;
            for (int i = 0; i < tb.Entries.Count; i++)
                layoutChanged |= string.IsNullOrEmpty(tb.Entries[i].Text) == overrides.ContainsKey(i);

            int applied = 0;
            foreach (var kv in overrides)
            {
                if (kv.Key < 0 || kv.Key >= tb.Entries.Count) continue;
                tb.Entries[kv.Key].Text = kv.Value;
                applied++;
            }
            layoutChanged |= applied != overrides.Count;


            byte[] built = tb.Build();
            TextBin.Parse(built); // sanity round-trip check
            entry.RawData = crypto.Encrypt(built);
            return applied;
        }

        private static void PatchTables(Dictionary<ulong, ArcEntry> map, List<Tuple<string, string, string>> tables,
            Dictionary<string, Dictionary<int, string>> translations, Aot3Crypto crypto,
            out int files, out int strings, List<string> changedTables)
        {
            files = strings = 0;
            foreach (var t in tables)
            {
                string relKey = t.Item1 + "/" + Path.GetFileNameWithoutExtension(t.Item3) + ".tsv";
                Dictionary<int, string> overrides;
                ArcEntry entry;
                if (!translations.TryGetValue(relKey, out overrides) || overrides.Count == 0) continue;
                if (!map.TryGetValue(TableHash(t, "FRA"), out entry)) continue;

                bool layoutChanged;
                strings += ApplyOverrides(entry, overrides, crypto, out layoutChanged);
                files++;
                if (layoutChanged && !changedTables.Contains(relKey)) changedTables.Add(relKey);
            }
        }

        /// <summary>Builds every patched archive in memory. Reads the game folder, writes nothing.</summary>
        private static InstallPlan BuildPlan(string gameDir, string externalTranslationsDir, Action<int> prog, Action<string> info)
        {
            if (!IsValidGameDir(gameDir))
                throw new DirectoryNotFoundException("В указанной папке не найдены AOT3.exe, data1.arc или data4.arc.");

            var plan = new InstallPlan();
            var res = plan.Result;
            string archiveDir = GetArchiveDir(gameDir);
            var state = LoadState(gameDir);

            prog(5);
            info("Чтение data1.arc...");
            var current1 = ReadArc(Path.Combine(archiveDir, "data1.arc"));
            prog(10);
            var crypto = CreateCrypto(gameDir, current1, info);

            prog(20);
            var translations = LoadTranslations(externalTranslationsDir, info);
            if (translations.Count < 700)
                throw new InvalidDataException("Неполный пакет переводов: найдено " + translations.Count + " файлов.");

            var tables = DiscoverTables(MapByHash(current1), crypto);
            var patched = PatchedHashes(tables);
            info("Проверено таблиц в data1.arc: " + tables.Count);
            var changedTables = new List<string>();

            // data1.arc: all game text
            prog(30);
            var arc1 = ResolveOriginal(gameDir, "data1.arc", current1, LooksPatched(MapByHash(current1), crypto),
                (i, h) => patched.Contains(h), state, info);
            var map1 = MapByHash(arc1.Entries);
            PatchTables(map1, tables, translations, crypto, out res.Data1FilesPatched, out res.Data1StringsPatched, changedTables);
            int renamed = 0;
            foreach (var lang in AllLangs)
            {
                ArcEntry e;
                if (map1.TryGetValue(TitleMenuHash(lang), out e) && RenameLanguage(e, crypto)) renamed++;
            }
            if (renamed == 0)
                throw new InvalidDataException("В data1.arc не найден пункт языка «Français»: структура меню изменилась. Файлы игры не изменены.");
            plan.Archives.Add(arc1);
            info(string.Format("data1.arc: переведено {0} файлов ({1} строк), переименовано меток языка: {2}.",
                res.Data1FilesPatched, res.Data1StringsPatched, renamed));

            // data4.arc: PC menu & settings overrides
            prog(55);
            var current4 = ReadArc(Path.Combine(archiveDir, "data4.arc"));
            if (IsData4LayoutKnown(current4, crypto))
            {
                bool looksPatched = false;
                for (int lang = 0; lang < 9; lang++)
                    looksPatched |= HasRussianLabel(current4[lang * 8 + 4], crypto);
                var arc4 = ResolveOriginal(gameDir, "data4.arc", current4, looksPatched,
                    (i, h) => IsData4EntryPatched(i), state, info);
                for (int i = 0; i < 8; i++)
                {
                    string relKey = "PC_DATA4/PC_" + i + ".tsv";
                    Dictionary<int, string> overrides;
                    if (!translations.TryGetValue(relKey, out overrides) || overrides.Count == 0) continue;
                    bool layoutChanged;
                    res.Data4StringsPatched += ApplyOverrides(arc4.Entries[16 + i], overrides, crypto, out layoutChanged);
                    res.Data4FilesPatched++;
                    if (layoutChanged) changedTables.Add(relKey);
                }
                for (int lang = 0; lang < 9; lang++) RenameLanguage(arc4.Entries[lang * 8 + 4], crypto);
                plan.Archives.Add(arc4);
                info(string.Format("data4.arc: переведено {0} файлов ({1} строк).", res.Data4FilesPatched, res.Data4StringsPatched));
            }
            else
            {
                res.Warnings.Add("Структура data4.arc изменилась (записей: " + current4.Count +
                    ") — меню и настройки PC-версии останутся без перевода.");
            }

            prog(65);
            foreach (var name in FindOverrideArchives(gameDir, patched, res.Warnings))
            {
                var current = ReadArc(Path.Combine(archiveDir, name));
                var arc = ResolveOriginal(gameDir, name, current, LooksPatched(MapByHash(current), crypto),
                    (i, h) => patched.Contains(h), state, info);
                var map = MapByHash(arc.Entries);
                int files, strings;
                PatchTables(map, tables, translations, crypto, out files, out strings, changedTables);
                foreach (var lang in AllLangs)
                {
                    ArcEntry e;
                    if (map.TryGetValue(TitleMenuHash(lang), out e)) RenameLanguage(e, crypto);
                }
                plan.Archives.Add(arc);
                info(string.Format("{0}: дополнительный архив с текстом, переведено {1} файлов ({2} строк).", name, files, strings));
            }

            if (changedTables.Count > 0)
            {
                info("Таблицы с несовпадением строк: " + string.Join(", ", changedTables.ToArray()));
                res.Warnings.Add("Перевод не совпадает со строками игры в таблицах (" + changedTables.Count +
                    "), часть текста в них может остаться без перевода или оказаться не на своём месте. Список — в журнале.");
            }
            prog(70);
            return plan;
        }

        private static void ReportWarnings(PatchResult res, Action<string> info)
        {
            foreach (var w in res.Warnings) info("ВНИМАНИЕ: " + w);
        }

        /// <summary>Dry run: does everything Install does except writing.</summary>
        public static PatchResult Check(string gameDir, string externalTranslationsDir, Action<string> log)
        {
            Action<string> info = m => { if (log != null) log(m); };
            var res = BuildPlan(gameDir, externalTranslationsDir, p => { }, info).Result;
            if (File.Exists(Aot3FontPatcher.GetRootRdbPath(gameDir)))
                RunFontStep(res, () => Aot3FontPatcher.PrepareFontFix(gameDir, GetBackupDir(gameDir), info).GlyphsCropped);
            ReportWarnings(res, info);
            info("Проверка завершена, файлы игры не изменялись.");
            return res;
        }

        public static PatchResult Install(string gameDir, string externalTranslationsDir, Action<int> reportProgress, Action<string> log)
        {
            if (IsGameRunning())
                throw new InvalidOperationException("Игра AOT3 сейчас запущена! Пожалуйста, закройте игру перед установкой.");

            Action<int> prog = p => { if (reportProgress != null) reportProgress(p); };
            Action<string> info = m => { if (log != null) log(m); };

            var plan = BuildPlan(gameDir, externalTranslationsDir, prog, info);
            var res = plan.Result;

            // CRITICAL: Backups MUST live OUTSIDE asset\archive\ because AOT3.exe enumerates
            // asset\archive\* alphabetically and mounts ANY file with magic 0x9186A482
            // (so data1.arc.bak inside asset\archive\ would silently overwrite patched data1.arc!).
            string bakDir = GetBackupDir(gameDir);
            Directory.CreateDirectory(bakDir);
            info("Резервные копии: папка " + BackupFolderName + "...");
            var state = LoadState(gameDir);
            foreach (var arc in plan.Archives)
            {
                if (arc.CurrentIsOriginal)
                {
                    CopyFileAtomic(arc.TargetPath, arc.BackupPath, bakDir);
                    res.BackupCreated = true;
                }
                else if (arc.ExistingBackup != null)
                {
                    if (arc.ExistingBackup != arc.BackupPath) File.Move(arc.ExistingBackup, arc.BackupPath);
                    res.UsedExistingBackup = true;
                }
                if (File.Exists(arc.BackupPath))
                    SetState(state, Path.GetFileName(arc.BackupPath), HashFile(arc.BackupPath));
            }
            SaveState(gameDir, state);
            RemoveStrayFiles(GetArchiveDir(gameDir));

            for (int i = 0; i < plan.Archives.Count; i++)
            {
                var arc = plan.Archives[i];
                prog(75 + 15 * i / plan.Archives.Count);
                info("Запись " + arc.Name + "...");
                WriteArcAtomic(arc.TargetPath, bakDir, arc.Entries, tmp =>
                {
                    state.Add(new KeyValuePair<string, string>(arc.Name, HashFile(tmp)));
                    SaveState(gameDir, state);
                });
                if (!IsSameGameVersion(ReadArc(arc.TargetPath), arc.Entries, (n, h) => false))
                    throw new IOException("Проверка на диске не прошла: " + arc.Name + " записан неверно (возможно, антивирус заблокировал запись).");
                SetState(state, arc.Name, state[state.Count - 1].Value);
                SaveState(gameDir, state);
            }
            WarnAboutForeignArchives(GetArchiveDir(gameDir), info);

            // Patch Western SDF font package R_G1N[ENG] for proportional Russian Cyrillic spacing
            prog(92);
            if (File.Exists(Aot3FontPatcher.GetRootRdbPath(gameDir)))
                RunFontStep(res, () => Aot3FontPatcher.InstallFontFix(gameDir, bakDir, info).GlyphsCropped);
            else
                info("root.rdb не найден (тестовый режим без fdata) — пропуск патча шрифта.");

            prog(100);
            ReportWarnings(res, info);
            info("Готово! Перевод установлен и проверен на диске.");
            return res;
        }

        /// <summary>The font fix is cosmetic: if it cannot be applied, report that and keep the translation.</summary>
        private static void RunFontStep(PatchResult res, Func<int> step)
        {
            try
            {
                res.FontGlyphsFixed = step();
            }
            catch (UnauthorizedAccessException) { throw; } // the UI offers a restart as administrator
            catch (Exception ex)
            {
                res.FontWarning = ex.Message;
                res.Warnings.Add("Шрифт не исправлен, буквы будут с широкими интервалами: " + ex.Message);
            }
        }

        private static void CopyFileAtomic(string source, string target, string tempDir)
        {
            string tmp = Path.Combine(tempDir, Path.GetFileName(target) + ".ru_tmp");
            using (var src = File.OpenRead(source))
            using (var dst = File.Create(tmp))
            {
                src.CopyTo(dst);
                dst.Flush(true);
            }
            ReplaceFile(tmp, target);
        }

        private static void RemoveStrayFiles(string archiveDir)
        {
            foreach (var path in Directory.GetFiles(archiveDir))
            {
                string name = Path.GetFileName(path);
                if (!name.EndsWith(".ru_tmp", StringComparison.OrdinalIgnoreCase) &&
                    !name.Equals("data1.arc.bak", StringComparison.OrdinalIgnoreCase) &&
                    !name.Equals("data4.arc.bak", StringComparison.OrdinalIgnoreCase)) continue;
                ClearReadOnly(path);
                File.Delete(path);
            }
        }

        private static void WarnAboutForeignArchives(string archiveDir, Action<string> info)
        {
            foreach (var path in Directory.GetFiles(archiveDir))
            {
                if (path.EndsWith(".arc", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    using (var fs = File.OpenRead(path))
                    using (var br = new BinaryReader(fs))
                        if (fs.Length >= 4 && br.ReadUInt32() == ArcMagic)
                            info("ВНИМАНИЕ: в asset\\archive\\ найден посторонний архив '" + Path.GetFileName(path) +
                                 "' — движок может загрузить его поверх перевода!");
                }
                catch (IOException) { }
            }
        }

        private static List<ArchivePlan> PlanUninstall(string gameDir, List<KeyValuePair<string, string>> state, Action<string> info)
        {
            string archiveDir = GetArchiveDir(gameDir);
            var names = new List<string> { "data1.arc", "data4.arc" };
            if (Directory.Exists(GetBackupDir(gameDir)))
                foreach (var bak in Directory.GetFiles(GetBackupDir(gameDir), "*.arc.bak"))
                {
                    string name = Path.GetFileNameWithoutExtension(bak);
                    if (!names.Contains(name.ToLowerInvariant())) names.Add(name);
                }

            var plans = new List<ArchivePlan>();
            Aot3Crypto crypto = null;
            HashSet<ulong> patched = null;
            foreach (var name in names)
            {
                string target = Path.Combine(archiveDir, name);
                string backup = FindBackup(gameDir, name);
                ArchivePlan plan;
                if (!File.Exists(target)) // an extra archive that the update removed
                    plan = new ArchivePlan { Name = name, ExistingBackup = backup, CurrentIsOriginal = true };
                else if (backup != null && IsWrittenByUs(target, state) && IsWrittenByUs(backup, state))
                    plan = new ArchivePlan { Name = name, TargetPath = target, ExistingBackup = backup };
                else
                {
                    if (crypto == null)
                    {
                        var data1 = ReadArc(Path.Combine(archiveDir, "data1.arc"));
                        crypto = CreateCrypto(gameDir, data1, info);
                        patched = PatchedHashes(DiscoverTables(MapByHash(data1), crypto));
                    }
                    var current = ReadArc(target);
                    bool looksPatched = false;
                    Func<int, ulong, bool> isPatchedEntry = (i, h) => patched.Contains(h);
                    if (name == "data4.arc")
                    {
                        isPatchedEntry = (i, h) => IsData4EntryPatched(i);
                        if (IsData4LayoutKnown(current, crypto))
                            for (int lang = 0; lang < 9; lang++)
                                looksPatched |= HasRussianLabel(current[lang * 8 + 4], crypto);
                    }
                    else looksPatched = LooksPatched(MapByHash(current), crypto);
                    plan = ResolveOriginal(gameDir, name, current, looksPatched, isPatchedEntry, state, m => { });
                }

                if (!plan.CurrentIsOriginal && plan.ExistingBackup == null)
                    throw new InvalidDataException("Нет резервной копии " + name + ".");
                plans.Add(plan);
            }
            return plans;
        }

        public static void Uninstall(string gameDir, Action<int> reportProgress, Action<string> log)
        {
            if (!IsValidGameDir(gameDir))
                throw new DirectoryNotFoundException("Указанная папка не содержит установку AOT3.");
            if (IsGameRunning())
                throw new InvalidOperationException("Игра AOT3 сейчас запущена! Пожалуйста, закройте игру перед удалением.");

            Action<int> prog = p => { if (reportProgress != null) reportProgress(p); };
            Action<string> info = m => { if (log != null) log(m); };
            string bakDir = GetBackupDir(gameDir);
            string archiveDir = GetArchiveDir(gameDir);
            var state = LoadState(gameDir);

            if (!HasBackup(gameDir))
                throw new FileNotFoundException("Файлы резервных копий (.bak) не найдены. Восстановите оригинальные файлы: " + VerifyInSteam + ".");

            // Decide everything first: a backup may only replace a file we patched, never a newer original.
            prog(10);
            List<ArchivePlan> plans;
            try
            {
                plans = PlanUninstall(gameDir, state, info);
                Aot3FontPatcher.EnsureCanUninstall(gameDir, bakDir);
            }
            catch (InvalidDataException ex)
            {
                throw new InvalidDataException(ex.Message + "\n\nФайлы не изменены. Вернуть оригинал можно и без установщика: " +
                    VerifyInSteam + ".", ex);
            }

            prog(40);
            foreach (var p in plans)
            {
                if (p.CurrentIsOriginal)
                {
                    info(p.Name + ": уже оригинальный файл игры, оставлен как есть.");
                    continue;
                }
                info("Восстановление оригинального " + p.Name + "...");
                CopyFileAtomic(p.ExistingBackup, p.TargetPath, bakDir);
            }

            prog(80);
            Aot3FontPatcher.UninstallFontFix(gameDir, bakDir, log);

            foreach (var p in plans)
                if (p.ExistingBackup != null)
                {
                    ClearReadOnly(p.ExistingBackup);
                    File.Delete(p.ExistingBackup);
                }
            RemoveStrayFiles(archiveDir);
            string statePath = Path.Combine(bakDir, StateFileName);
            if (File.Exists(statePath)) File.Delete(statePath);
            if (Directory.Exists(bakDir) && Directory.GetFileSystemEntries(bakDir).Length == 0)
                Directory.Delete(bakDir);

            prog(100);
            info("Готово! Оригинальные файлы игры и шрифты полностью восстановлены.");
        }
    }
}

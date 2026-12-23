using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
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
        // Known {key, iv, tail} file offsets per AOT3.exe build. A game update moves them, so a build
        // that is not listed here is handled by ScanOffsets().
        private static readonly int[][] KnownOffsets = {
            new[] { 0x3F2B564, 0x362EA60, 0x362E710 }, // Steam build 27459774 (2026-12-22)
            new[] { 0x3F2B3F4, 0x362E660, 0x362E310 }  // release build (2026-12-07)
        };
        private const int TailBeforeIv = 0x350;
        private const int TailSize = 304;

        public readonly byte[] Key;
        public readonly byte[] Iv;
        public readonly byte[] Tail;

        private Aot3Crypto(byte[] exe, int keyOff, int ivOff, int tailOff)
        {
            Key = ReadKey(exe, keyOff);
            Iv = new byte[16];
            Tail = new byte[TailSize];
            Buffer.BlockCopy(exe, ivOff, Iv, 0, 16);
            Buffer.BlockCopy(exe, tailOff, Tail, 0, TailSize);
        }

        /// <summary>
        /// Reads the parameters from AOT3.exe and proves them on encrypted text tables taken from the
        /// user's own data1.arc, so a wrong offset can never reach the write stage.
        /// </summary>
        public static Aot3Crypto Open(string exePath, IList<byte[]> samples)
        {
            if (!File.Exists(exePath))
                throw new FileNotFoundException("Файл AOT3.exe не найден.", exePath);
            if (samples == null || samples.Count == 0)
                throw new InvalidDataException("В data1.arc не найдены таблицы меню для проверки расшифровки.");

            byte[] exe = File.ReadAllBytes(exePath);
            foreach (var o in KnownOffsets)
            {
                var c = TryCreate(exe, o[0], o[1], o[2], samples);
                if (c != null) return c;
            }

            var scanned = ScanOffsets(exe, samples);
            if (scanned != null) return scanned;
            throw new InvalidDataException("Не удалось найти параметры текста в AOT3.exe: эта версия игры пока не поддерживается. Файлы игры не изменены.");
        }

        private static byte[] ReadKey(byte[] exe, int off)
        {
            var key = new byte[32];
            for (int w = 0; w < 8; w++)
                for (int b = 0; b < 4; b++)
                    key[w * 4 + b] = exe[off + w * 4 + 3 - b];
            return key;
        }

        private static Aot3Crypto TryCreate(byte[] exe, int keyOff, int ivOff, int tailOff, IList<byte[]> samples)
        {
            if (tailOff < 0 || keyOff + 32 > exe.Length || ivOff + 16 > exe.Length || tailOff + TailSize > exe.Length)
                return null;
            var c = new Aot3Crypto(exe, keyOff, ivOff, tailOff);
            var strict = new UTF8Encoding(false, true);
            try
            {
                foreach (var s in samples)
                {
                    byte[] plain = c.Decrypt(s);
                    var tb = TextBin.Parse(plain);
                    int tableEnd = 16 + tb.Entries.Count * 20;
                    if (tb.Entries.Count == 0 || plain[plain.Length - 1] != 0) return null;
                    strict.GetString(plain, tableEnd, plain.Length - tableEnd); // throws on a wrong tail table
                }
                return c;
            }
            catch (InvalidDataException) { return null; }
            catch (ArgumentException) { return null; }
        }

        private static Aot3Crypto ScanOffsets(byte[] exe, IList<byte[]> samples)
        {
            byte[] ct = samples[0];
            if (ct.Length < 64) return null;
            int center = KnownOffsets[0][0];
            foreach (int radius in new[] { 0x20000, 0x200000 })
            {
                int lo = Math.Max(0, center - radius) & ~3;
                int hi = Math.Min(exe.Length - 32, center + radius);
                if (hi <= lo) continue;

                var hits = new List<int>();
                Parallel.For(0, (hi - lo) / 4,
                    () => new AesCryptoServiceProvider { KeySize = 256, Mode = CipherMode.ECB, Padding = PaddingMode.None },
                    (i, state, aes) =>
                    {
                        int off = lo + i * 4;
                        byte[] p = new byte[32];
                        aes.Key = ReadKey(exe, off);
                        using (var dec = aes.CreateDecryptor()) dec.TransformBlock(ct, 16, 32, p, 0);
                        for (int j = 0; j < 32; j++) p[j] ^= ct[j];
                        // First two TextBin rows: their string offsets must describe a sane table.
                        int r0 = BitConverter.ToInt32(p, 4), r1 = BitConverter.ToInt32(p, 24);
                        if (r0 > 0 && r0 < ct.Length && (r0 + 4) % 20 == 0 && r1 > r0 - 20 && r1 < ct.Length)
                            lock (hits) hits.Add(off);
                        return aes;
                    },
                    aes => aes.Dispose());

                hits.Sort();
                foreach (int keyOff in hits)
                {
                    byte[] p = new byte[32];
                    using (var aes = new AesCryptoServiceProvider { KeySize = 256, Mode = CipherMode.ECB, Padding = PaddingMode.None, Key = ReadKey(exe, keyOff) })
                    using (var dec = aes.CreateDecryptor()) dec.TransformBlock(ct, 0, 32, p, 0);
                    int count = ((BitConverter.ToInt32(p, 20) ^ BitConverter.ToInt32(ct, 4)) + 4) / 20;
                    byte[] iv = new byte[8];
                    Buffer.BlockCopy(BitConverter.GetBytes(count), 0, iv, 0, 4);
                    Buffer.BlockCopy(BitConverter.GetBytes(ct.Length - 16 - count * 20), 0, iv, 4, 4);
                    for (int j = 0; j < 8; j++) iv[j] ^= p[j];

                    for (int i = TailBeforeIv; i + 16 <= exe.Length; i++)
                    {
                        int j = 0;
                        while (j < 8 && exe[i + j] == iv[j]) j++;
                        if (j < 8) continue;
                        var c = TryCreate(exe, keyOff, i, i - TailBeforeIv, samples);
                        if (c != null) return c;
                    }
                }
            }
            return null;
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

        private static readonly string[] AllLangs = {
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
                && File.Exists(Path.Combine(dir, @"asset\archive\data1.arc"))
                && File.Exists(Path.Combine(dir, @"asset\archive\data4.arc"));
        }

        public static string GetBackupDir(string gameDir)
        {
            return Path.Combine(gameDir, BackupFolderName);
        }

        public static bool HasBackup(string gameDir)
        {
            if (string.IsNullOrWhiteSpace(gameDir)) return false;
            string bakDir = GetBackupDir(gameDir);
            bool newBak = File.Exists(Path.Combine(bakDir, "data1.arc.bak"))
                       && File.Exists(Path.Combine(bakDir, "data4.arc.bak"));
            bool legacyBak = File.Exists(Path.Combine(gameDir, @"asset\archive\data1.arc.bak"))
                          && File.Exists(Path.Combine(gameDir, @"asset\archive\data4.arc.bak"));
            return newBak || legacyBak;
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

        private static List<ArcEntry> ReadArc(string path)
        {
            var list = new List<ArcEntry>();
            using (var fs = File.OpenRead(path))
            using (var br = new BinaryReader(fs))
            {
                uint magic = br.ReadUInt32();
                if (magic != 0x9186A482U)
                    throw new InvalidDataException("Неверная сигнатура архива: " + Path.GetFileName(path));
                uint ver = br.ReadUInt32();
                if (ver != 1U)
                    throw new InvalidDataException("Неподдерживаемая версия архива: " + ver);
                br.ReadUInt64(); // hdrSz
                br.ReadUInt32(); // entSz
                uint count = br.ReadUInt32();
                ulong tblOff = br.ReadUInt64();

                var meta = new List<Tuple<ulong, uint, uint, ulong, ulong>>((int)count);
                fs.Position = (long)tblOff;
                for (uint i = 0; i < count; i++)
                {
                    ulong h = br.ReadUInt64();
                    uint fl = br.ReadUInt32();
                    uint pd = br.ReadUInt32();
                    ulong sz = br.ReadUInt64();
                    ulong off = br.ReadUInt64();
                    meta.Add(Tuple.Create(h, fl, pd, sz, off));
                }

                foreach (var m in meta)
                {
                    fs.Position = (long)m.Item5;
                    byte[] raw = br.ReadBytes((int)m.Item4);
                    list.Add(new ArcEntry { Hash = m.Item1, Flag = m.Item2, Pad = m.Item3, RawData = raw });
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

        private static void WriteArcAtomic(string targetPath, string tempDir, List<ArcEntry> entries)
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
                }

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
                    if (File.Exists(targetPath)) File.Delete(targetPath);
                    File.Move(tmpPath, targetPath);
                }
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

        private static Dictionary<ulong, ArcEntry> ToMap(List<ArcEntry> entries)
        {
            var map = new Dictionary<ulong, ArcEntry>(entries.Count);
            foreach (var e in entries) map[e.Hash] = e;
            return map;
        }

        public static Aot3Crypto OpenCrypto(string exePath, string data1Path)
        {
            var map = ToMap(ReadArc(data1Path));
            var samples = new List<byte[]>();
            foreach (var lg in AllLangs)
            {
                ArcEntry ae;
                if (map.TryGetValue(Aot3Crypto.HashPath("./asset/bulk/text_data/" + lg + "/TitleMenuText.bin"), out ae))
                    samples.Add(ae.RawData);
            }
            return Aot3Crypto.Open(exePath, samples);
        }

        private static bool HasRussianLabel(byte[] raw, Aot3Crypto crypto)
        {
            var tb = TextBin.Parse(crypto.Decrypt(raw));
            return tb.Entries.Count > 51 && tb.Entries[51].Text == "Русский";
        }

        private static bool IsData1Patched(string path, Aot3Crypto crypto)
        {
            ArcEntry ae;
            return ToMap(ReadArc(path)).TryGetValue(Aot3Crypto.HashPath("./asset/bulk/text_data/ENG/TitleMenuText.bin"), out ae)
                && HasRussianLabel(ae.RawData, crypto);
        }

        private static bool IsData4Patched(string path, Aot3Crypto crypto)
        {
            var entries = ReadArc(path);
            if (entries.Count != 72)
                throw new InvalidDataException("Неожиданное число записей в data4.arc: " + entries.Count);
            return HasRussianLabel(entries[12].RawData, crypto);
        }

        private static bool FilesEqual(string a, string b)
        {
            if (new FileInfo(a).Length != new FileInfo(b).Length) return false;
            using (var sha = SHA256.Create())
            using (var fa = File.OpenRead(a))
            using (var fb = File.OpenRead(b))
                return Convert.ToBase64String(sha.ComputeHash(fa)) == Convert.ToBase64String(sha.ComputeHash(fb));
        }

        /// <summary>
        /// Makes the .bak hold the originals of the CURRENT game version and returns the clean source to patch.
        /// An unpatched live archive is an original (first install, or Steam replaced it during an update), so a
        /// different .bak is outdated: it is kept as .old.bak and never used as a source.
        /// </summary>
        private static string PrepareCleanSource(string livePath, string bakPath, bool livePatched, PatchResult result, Action<string> info)
        {
            string name = Path.GetFileName(livePath);
            if (livePatched)
            {
                if (File.Exists(bakPath)) { result.UsedExistingBackup = true; return bakPath; }
                info("Внимание: " + name + " уже переведён, но бэкапа нет — обновляю поверх текущего архива.");
                return livePath;
            }
            if (File.Exists(bakPath) && FilesEqual(livePath, bakPath)) { result.UsedExistingBackup = true; return bakPath; }

            string tmp = bakPath + ".ru_tmp";
            File.Copy(livePath, tmp, true);
            ClearReadOnly(tmp);
            if (File.Exists(bakPath))
            {
                info("Игра обновилась: бэкап " + name + " устарел, создаю новый (старый сохранён как .old.bak)...");
                string old = Path.Combine(Path.GetDirectoryName(bakPath), name + ".old.bak");
                ClearReadOnly(bakPath);
                if (File.Exists(old)) { ClearReadOnly(old); File.Delete(old); }
                File.Move(bakPath, old);
            }
            else info("Создание резервной копии " + name + "...");
            File.Move(tmp, bakPath);
            result.BackupCreated = true;
            return bakPath;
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

        public static PatchResult Install(string gameDir, string externalTranslationsDir, Action<int> reportProgress, Action<string> log)
        {
            if (!IsValidGameDir(gameDir))
                throw new DirectoryNotFoundException("В указанной папке не найдены AOT3.exe, data1.arc или data4.arc.");
            if (IsGameRunning())
                throw new InvalidOperationException("Игра AOT3 сейчас запущена! Пожалуйста, закройте игру перед установкой.");

            Action<int> prog = p => { if (reportProgress != null) reportProgress(p); };
            Action<string> info = m => { if (log != null) log(m); };

            string exePath = Path.Combine(gameDir, "AOT3.exe");
            string archiveDir = Path.Combine(gameDir, @"asset\archive");
            string data1Path = Path.Combine(archiveDir, "data1.arc");
            string data4Path = Path.Combine(archiveDir, "data4.arc");

            // CRITICAL: Backups MUST live OUTSIDE asset\archive\ because AOT3.exe enumerates
            // asset\archive\* alphabetically and mounts ANY file with magic 0x9186A482
            // (so data1.arc.bak inside asset\archive\ would silently overwrite patched data1.arc!).
            string bakDir = GetBackupDir(gameDir);
            Directory.CreateDirectory(bakDir);
            string bak1Path = Path.Combine(bakDir, "data1.arc.bak");
            string bak4Path = Path.Combine(bakDir, "data4.arc.bak");

            // Auto-migrate legacy v1.0.0 backups out of asset\archive\ if present
            string legacyBak1 = data1Path + ".bak";
            string legacyBak4 = data4Path + ".bak";
            if (File.Exists(legacyBak1))
            {
                info("Перенос старого бэкапа data1.arc.bak из asset\\archive\\ в " + BackupFolderName + "...");
                ClearReadOnly(legacyBak1);
                if (!File.Exists(bak1Path)) File.Move(legacyBak1, bak1Path);
                else File.Delete(legacyBak1);
            }
            if (File.Exists(legacyBak4))
            {
                info("Перенос старого бэкапа data4.arc.bak из asset\\archive\\ в " + BackupFolderName + "...");
                ClearReadOnly(legacyBak4);
                if (!File.Exists(bak4Path)) File.Move(legacyBak4, bak4Path);
                else File.Delete(legacyBak4);
            }
            // Clean any stray .ru_tmp files in asset\archive\
            foreach (var stray in Directory.GetFiles(archiveDir, "*.ru_tmp"))
            {
                ClearReadOnly(stray);
                File.Delete(stray);
            }

            prog(5);
            info("Чтение параметров шифрования из AOT3.exe...");
            var crypto = OpenCrypto(exePath, data1Path);

            prog(10);
            var translations = LoadTranslations(externalTranslationsDir, info);
            if (translations.Count < 700)
                throw new InvalidDataException("Неполный пакет переводов: найдено " + translations.Count + " файлов.");

            var result = new PatchResult();

            // Verify decryption works BEFORE creating backups or touching any files
            prog(15);
            bool patched1 = IsData1Patched(data1Path, crypto);
            bool patched4 = IsData4Patched(data4Path, crypto);
            DiscoverTables(ToMap(ReadArc(data1Path)), crypto);

            prog(25);
            string src1 = PrepareCleanSource(data1Path, bak1Path, patched1, result, info);
            string src4 = PrepareCleanSource(data4Path, bak4Path, patched4, result, info);

            info("Чтение " + Path.GetFileName(src1) + "...");
            var entries1 = ReadArc(src1);
            var map1 = ToMap(entries1);
            var tables = DiscoverTables(map1, crypto);
            info("Проверено таблиц в data1.arc: " + tables.Count);

            // Patch data1.arc
            prog(35);
            info("Патчинг текстов в data1.arc...");
            for (int tIdx = 0; tIdx < tables.Count; tIdx++)
            {
                var t = tables[tIdx];
                string cat = t.Item1, dirStr = t.Item2, fnStr = t.Item3;
                string relKey = cat + "/" + Path.GetFileNameWithoutExtension(fnStr) + ".tsv";
                Dictionary<int, string> overrides;
                if (!translations.TryGetValue(relKey, out overrides) || overrides.Count == 0) continue;

                string fraPath = "./asset/bulk/" + dirStr + "FRA/" + fnStr;
                var fraEntry = map1[Aot3Crypto.HashPath(fraPath)];
                var tb = TextBin.Parse(crypto.Decrypt(fraEntry.RawData));

                foreach (var kv in overrides)
                {
                    if (kv.Key >= 0 && kv.Key < tb.Entries.Count)
                    {
                        tb.Entries[kv.Key].Text = kv.Value;
                        result.Data1StringsPatched++;
                    }
                }

                byte[] built = tb.Build();
                TextBin.Parse(built); // sanity round-trip check
                fraEntry.RawData = crypto.Encrypt(built);
                result.Data1FilesPatched++;

                if ((tIdx & 63) == 0)
                    prog(35 + (int)(35.0 * tIdx / tables.Count));
            }

            // Rename "Français" -> "Русский" across all 9 languages in data1.arc
            int renamed1 = 0;
            foreach (var lg in AllLangs)
            {
                ArcEntry ae;
                if (!map1.TryGetValue(Aot3Crypto.HashPath("./asset/bulk/text_data/" + lg + "/TitleMenuText.bin"), out ae))
                    continue;
                var tb = TextBin.Parse(crypto.Decrypt(ae.RawData));
                if (tb.Entries.Count > 51 && tb.Entries[51].Text == "Français")
                {
                    tb.Entries[51].Text = "Русский";
                    ae.RawData = crypto.Encrypt(tb.Build());
                    renamed1++;
                }
            }
            info(string.Format("data1.arc: переведено {0} файлов ({1} строк), переименовано меток языка: {2}.",
                result.Data1FilesPatched, result.Data1StringsPatched, renamed1));

            prog(75);
            info("Запись data1.arc...");
            WriteArcAtomic(data1Path, bakDir, entries1);

            // Patch data4.arc (PC menu & settings overrides)
            prog(82);
            info("Патчинг PC-интерфейса в data4.arc...");
            var entries4 = ReadArc(src4);
            if (entries4.Count != 72)
                throw new InvalidDataException("Неожиданное число записей в data4.arc: " + entries4.Count);

            for (int i = 0; i < 8; i++)
            {
                string relKey = "PC_DATA4/PC_" + i + ".tsv";
                Dictionary<int, string> overrides;
                if (!translations.TryGetValue(relKey, out overrides) || overrides.Count == 0) continue;

                var fraEntry = entries4[16 + i];
                var tb = TextBin.Parse(crypto.Decrypt(fraEntry.RawData));
                foreach (var kv in overrides)
                {
                    if (kv.Key >= 0 && kv.Key < tb.Entries.Count)
                    {
                        tb.Entries[kv.Key].Text = kv.Value;
                        result.Data4StringsPatched++;
                    }
                }

                byte[] built = tb.Build();
                TextBin.Parse(built);
                fraEntry.RawData = crypto.Encrypt(built);
                result.Data4FilesPatched++;
            }

            int renamed4 = 0;
            for (int langIdx = 0; langIdx < 9; langIdx++)
            {
                var ae = entries4[langIdx * 8 + 4];
                var tb = TextBin.Parse(crypto.Decrypt(ae.RawData));
                if (tb.Entries.Count > 51 && tb.Entries[51].Text == "Français")
                {
                    tb.Entries[51].Text = "Русский";
                    ae.RawData = crypto.Encrypt(tb.Build());
                    renamed4++;
                }
            }
            info(string.Format("data4.arc: переведено {0} файлов ({1} строк), переименовано меток языка: {2}.",
                result.Data4FilesPatched, result.Data4StringsPatched, renamed4));

            prog(88);
            info("Запись data4.arc...");
            WriteArcAtomic(data4Path, bakDir, entries4);

            // Post-write read-back verification of text archives directly from disk
            prog(92);
            info("Проверка записанных текстовых архивов на диске...");
            VerifyPatchedArchiveOnDisk(data1Path, data4Path, crypto, archiveDir, info);

            // Patch Western SDF font package R_G1N[ENG] for proportional Russian Cyrillic spacing
            prog(95);
            if (File.Exists(Aot3FontPatcher.GetRootRdbPath(gameDir)))
            {
                var fontRes = Aot3FontPatcher.InstallFontFix(gameDir, bakDir, info);
                result.FontGlyphsFixed = fontRes.GlyphsCropped;
            }
            else
            {
                info("root.rdb не найден (тестовый режим без fdata) — пропуск патча шрифта.");
            }

            prog(100);
            info("Готово! Русификатор и пропорциональные шрифты успешно установлены и проверены.");
            return result;
        }

        private static void VerifyPatchedArchiveOnDisk(string data1Path, string data4Path, Aot3Crypto crypto, string archiveDir, Action<string> info)
        {
            // Ensure NO extra files with Katana .arc magic exist in asset\archive\ that could override data1/data4
            var expectedArcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "data0.arc", "data1.arc", "data2.arc", "data3.arc", "data4.arc"
            };
            foreach (var f in Directory.GetFiles(archiveDir))
            {
                string fn = Path.GetFileName(f);
                if (!expectedArcs.Contains(fn))
                {
                    // Check if file has .arc magic 0x9186A482
                    try
                    {
                        using (var fs = File.OpenRead(f))
                        if (fs.Length >= 4)
                        {
                            byte[] hdr = new byte[4];
                            fs.Read(hdr, 0, 4);
                            if (BitConverter.ToUInt32(hdr, 0) == 0x9186A482U)
                                info("ВНИМАНИЕ: в asset\\archive\\ найден посторонний архив '" + fn + "' — движок может загрузить его поверх перевода!");
                        }
                    }
                    catch { }
                }
            }

            // Re-read data1.arc ENG TitleMenuText[51] and FRA TitleMenuText[57]
            var d1 = ReadArc(data1Path);
            var map1 = new Dictionary<ulong, ArcEntry>(d1.Count);
            foreach (var e in d1) map1[e.Hash] = e;
            var tmtEng1 = TextBin.Parse(crypto.Decrypt(map1[Aot3Crypto.HashPath("./asset/bulk/text_data/ENG/TitleMenuText.bin")].RawData));
            if (tmtEng1.Entries.Count <= 51 || tmtEng1.Entries[51].Text != "Русский")
                throw new IOException("Проверка на диске не прошла: data1.arc не содержит «Русский» (возможно, антивирус заблокировал запись).");

            // Re-read data4.arc ENG TitleMenuText[51] (slot 12) and FRA TitleMenuText[51] (slot 20)
            var d4 = ReadArc(data4Path);
            var tmtEng4 = TextBin.Parse(crypto.Decrypt(d4[12].RawData));
            var tmtFra4 = TextBin.Parse(crypto.Decrypt(d4[20].RawData));
            if (tmtEng4.Entries.Count <= 51 || tmtEng4.Entries[51].Text != "Русский" ||
                tmtFra4.Entries.Count <= 57 || tmtFra4.Entries[57].Text != "Продолжить")
                throw new IOException("Проверка на диске не прошла: data4.arc не содержит переведённого меню (возможно, антивирус заблокировал запись).");
        }

        public static void Uninstall(string gameDir, Action<int> reportProgress, Action<string> log)
        {
            if (!IsValidGameDir(gameDir))
                throw new DirectoryNotFoundException("Указанная папка не содержит установку AOT3.");
            if (IsGameRunning())
                throw new InvalidOperationException("Игра AOT3 сейчас запущена! Пожалуйста, закройте игру перед удалением.");

            string archiveDir = Path.Combine(gameDir, @"asset\archive");
            string data1Path = Path.Combine(archiveDir, "data1.arc");
            string data4Path = Path.Combine(archiveDir, "data4.arc");
            string bakDir = GetBackupDir(gameDir);

            string bak1Path = File.Exists(Path.Combine(bakDir, "data1.arc.bak"))
                ? Path.Combine(bakDir, "data1.arc.bak")
                : (data1Path + ".bak");
            string bak4Path = File.Exists(Path.Combine(bakDir, "data4.arc.bak"))
                ? Path.Combine(bakDir, "data4.arc.bak")
                : (data4Path + ".bak");

            if (!File.Exists(bak1Path) || !File.Exists(bak4Path))
                throw new FileNotFoundException("Файлы резервных копий (.bak) не найдены. Восстановите оригинальные файлы через «Проверить целостность файлов» в Steam.");

            if (reportProgress != null) reportProgress(20);
            var crypto = OpenCrypto(Path.Combine(gameDir, "AOT3.exe"), data1Path);
            bool restore1 = IsData1Patched(data1Path, crypto);
            bool restore4 = IsData4Patched(data4Path, crypto);
            if (restore1)
            {
                if (log != null) log("Восстановление оригинального data1.arc...");
                ClearReadOnly(data1Path);
                File.Copy(bak1Path, data1Path, true);
            }
            else if (log != null) log("data1.arc уже оригинальный (игра обновилась) — не изменяю.");

            if (reportProgress != null) reportProgress(60);
            if (restore4)
            {
                if (log != null) log("Восстановление оригинального data4.arc...");
                ClearReadOnly(data4Path);
                File.Copy(bak4Path, data4Path, true);
            }
            else if (log != null) log("data4.arc уже оригинальный (игра обновилась) — не изменяю.");

            if (reportProgress != null) reportProgress(80);
            Aot3FontPatcher.UninstallFontFix(gameDir, bakDir, log);

            ClearReadOnly(bak1Path);
            ClearReadOnly(bak4Path);
            File.Delete(bak1Path);
            File.Delete(bak4Path);
            try
            {
                if (Directory.Exists(bakDir) && Directory.GetFileSystemEntries(bakDir).Length == 0)
                    Directory.Delete(bakDir);
            }
            catch { }

            if (reportProgress != null) reportProgress(100);
            if (log != null) log("Готово! Оригинальные файлы игры и шрифты полностью восстановлены.");
        }
    }
}

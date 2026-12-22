using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Installer = Aot3RuInstaller.Aot3Patcher;
using InstallResult = Aot3RuInstaller.PatchResult;

// Self-contained regression test: fabricates a fake AOT3 installation (AOT3.exe, data1.arc, data4.arc,
// root.rdb / root.rdx / .fdata with a G1N font), runs the installer against it and checks the files on
// disk with an INDEPENDENT implementation of the crypto and of the container formats.
// No game files are needed. Run: tests/run_synthetic.sh [scenario ids...]
namespace Aot3SyntheticTests
{
    // ------------------------------------------------------------------ helpers

    public sealed class TestFailure : Exception
    {
        public TestFailure(string m) : base(m) { }
    }

    public static class Check
    {
        public static void True(bool cond, string msg)
        {
            if (!cond) throw new TestFailure(msg);
        }

        public static void Eq(long expected, long actual, string what)
        {
            if (expected != actual)
                throw new TestFailure(string.Format("{0}: expected {1}, got {2}", what, expected, actual));
        }

        public static void Str(string expected, string actual, string what)
        {
            if (!string.Equals(expected, actual, StringComparison.Ordinal))
                throw new TestFailure(string.Format("{0}: expected \"{1}\", got \"{2}\"", what, expected, actual));
        }

        public static void Bytes(byte[] expected, byte[] actual, string what)
        {
            if (expected.Length != actual.Length)
                throw new TestFailure(string.Format("{0}: length {1} != expected {2}", what, actual.Length, expected.Length));
            for (int i = 0; i < expected.Length; i++)
                if (expected[i] != actual[i])
                    throw new TestFailure(string.Format("{0}: first difference at 0x{1:X}", what, i));
        }
    }

    // ------------------------------------------------------------------ crypto (independent of src/)

    public sealed class Secrets
    {
        public byte[] Key = new byte[32];
        public byte[] Iv = new byte[16];
        public byte[] Tail = new byte[304];

        public Secrets(int seed)
        {
            var r = new Random(seed);
            r.NextBytes(Key);
            r.NextBytes(Iv);
            r.NextBytes(Tail);
        }

        public byte[] KeyAsStored()
        {
            var raw = new byte[32];
            for (int i = 0; i < 32; i++) raw[i] = Key[(i & ~3) + (3 - (i & 3))];
            return raw;
        }

        // CBC is chained by hand over ECB, so it shares nothing with the CBC code in src/.
        public byte[] Encrypt(byte[] plain) { return Run(plain, true); }
        public byte[] Decrypt(byte[] cipher) { return Run(cipher, false); }

        private byte[] Run(byte[] input, bool encrypt)
        {
            int full = input.Length & ~15;
            var output = new byte[input.Length];
            var last = (byte[])Iv.Clone();
            using (var aes = new AesManaged())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = Key;
                using (var t = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor())
                {
                    if (encrypt)
                    {
                        var x = new byte[16];
                        for (int p = 0; p < full; p += 16)
                        {
                            for (int k = 0; k < 16; k++) x[k] = (byte)(input[p + k] ^ last[k]);
                            t.TransformBlock(x, 0, 16, output, p);
                            Buffer.BlockCopy(output, p, last, 0, 16);
                        }
                    }
                    else if (full > 0)
                    {
                        t.TransformBlock(input, 0, full, output, 0);
                        for (int k = 0; k < 16; k++) output[k] ^= Iv[k];
                        for (int p = 16; p < full; p++) output[p] ^= input[p - 16];
                        Buffer.BlockCopy(input, full - 16, last, 0, 16);
                    }
                }
            }
            byte prev = last[0];
            for (int j = 0; full + j < input.Length; j++)
            {
                byte b = (byte)(input[full + j] ^ Tail[(prev % 19) * 16 + j] ^ last[j]);
                output[full + j] = b;
                prev = encrypt ? b : input[full + j];
            }
            return output;
        }
    }

    // ------------------------------------------------------------------ containers

    public sealed class FBin
    {
        public byte[] Extra = new byte[8];
        public List<uint> Ids = new List<uint>();
        public List<byte[]> Metas = new List<byte[]>();
        public List<string> Texts = new List<string>();

        private static readonly UTF8Encoding StrictUtf8 = new UTF8Encoding(false, true);

        public byte[] Build() { return Build(0); }

        /// <param name="padding">zero bytes between the entry table and the first string</param>
        public byte[] Build(int padding)
        {
            int n = Texts.Count, table = 16 + n * 20;
            var pool = new MemoryStream();
            pool.Write(new byte[padding], 0, padding);
            var res = new MemoryStream();
            var bw = new BinaryWriter(res);
            var offs = new int[n];
            for (int i = 0; i < n; i++)
            {
                offs[i] = (int)pool.Length;
                byte[] u = StrictUtf8.GetBytes(Texts[i]);
                pool.Write(u, 0, u.Length);
                pool.WriteByte(0);
            }
            bw.Write(n);
            bw.Write((int)pool.Length);
            bw.Write(Extra);
            for (int i = 0; i < n; i++)
            {
                bw.Write(Ids[i]);
                bw.Write(table + offs[i] - (16 + i * 20 + 4));
                bw.Write(Metas[i]);
            }
            bw.Write(pool.ToArray());
            bw.Flush();
            return res.ToArray();
        }

        public static FBin Parse(byte[] d, string what)
        {
            Check.True(d.Length >= 16, what + ": too short");
            int n = BitConverter.ToInt32(d, 0), pool = BitConverter.ToInt32(d, 4);
            Check.True(n >= 0 && pool >= 0 && 16L + n * 20L + pool == d.Length,
                string.Format("{0}: decrypts to garbage (count={1}, pool={2}, len={3})", what, n, pool, d.Length));
            var b = new FBin();
            Buffer.BlockCopy(d, 8, b.Extra, 0, 8);
            for (int i = 0; i < n; i++)
            {
                int eo = 16 + i * 20;
                b.Ids.Add(BitConverter.ToUInt32(d, eo));
                var m = new byte[12];
                Buffer.BlockCopy(d, eo + 8, m, 0, 12);
                b.Metas.Add(m);
                int s = eo + 4 + BitConverter.ToInt32(d, eo + 4);
                Check.True(s >= 16 + n * 20 && s < d.Length, what + "[" + i + "]: string offset out of bounds");
                int e = s;
                while (e < d.Length && d[e] != 0) e++;
                Check.True(e < d.Length, what + "[" + i + "]: unterminated string");
                try { b.Texts.Add(StrictUtf8.GetString(d, s, e - s)); }
                catch (ArgumentException) { throw new TestFailure(what + "[" + i + "]: invalid UTF-8 (tail damaged?)"); }
            }
            return b;
        }
    }

    public sealed class FEntry
    {
        public ulong Hash;
        public uint Flag, Pad;
        public byte[] Raw;
    }

    public static class FArc
    {
        public static ulong Hash(string s)
        {
            ulong h = 14695981039346656037UL;
            foreach (char c0 in s)
            {
                char c = char.ToLowerInvariant(c0);
                if (c == '.' || c == '/') c = '_';
                unchecked { h = (h ^ (byte)c) * 1099511628211UL; }
            }
            return h;
        }

        // Payload order differs from table order and there is trailing padding, unlike what the installer
        // writes, so a "restore" that merely rebuilds the archive is not byte-exact.
        public static byte[] Build(List<FEntry> list, int seed)
        {
            var order = new int[list.Count];
            for (int i = 0; i < order.Length; i++) order[i] = i;
            var r = new Random(seed);
            for (int i = order.Length - 1; i > 0; i--)
            {
                int k = r.Next(i + 1), t = order[i];
                order[i] = order[k];
                order[k] = t;
            }
            long pos = 0x20 + 0x20L * list.Count;
            var offs = new long[list.Count];
            foreach (int i in order)
            {
                offs[i] = pos;
                pos = (pos + list[i].Raw.Length + 31) & ~31L;
            }
            var res = new byte[pos + 64];
            var bw = new BinaryWriter(new MemoryStream(res));
            bw.Write(0x9186A482U);
            bw.Write(1U);
            bw.Write(0x20UL);
            bw.Write(0x20U);
            bw.Write((uint)list.Count);
            bw.Write(0x20UL);
            for (int i = 0; i < list.Count; i++)
            {
                bw.Write(list[i].Hash);
                bw.Write(list[i].Flag);
                bw.Write(list[i].Pad);
                bw.Write((ulong)list[i].Raw.Length);
                bw.Write((ulong)offs[i]);
                Buffer.BlockCopy(list[i].Raw, 0, res, (int)offs[i], list[i].Raw.Length);
            }
            bw.Flush();
            return res;
        }

        public static List<FEntry> Parse(byte[] d, string what)
        {
            Check.True(d.Length >= 0x20 && BitConverter.ToUInt32(d, 0) == 0x9186A482U, what + ": bad .arc magic");
            Check.Eq(1, BitConverter.ToUInt32(d, 4), what + " version");
            Check.Eq(0x20, (long)BitConverter.ToUInt64(d, 8), what + " header size");
            Check.Eq(0x20, BitConverter.ToUInt32(d, 16), what + " entry size");
            int n = (int)BitConverter.ToUInt32(d, 20);
            int tbl = (int)BitConverter.ToUInt64(d, 24);
            var res = new List<FEntry>(n);
            var ranges = new List<KeyValuePair<long, long>>(n);
            for (int i = 0; i < n; i++)
            {
                int o = tbl + i * 32;
                long sz = (long)BitConverter.ToUInt64(d, o + 16), off = (long)BitConverter.ToUInt64(d, o + 24);
                Check.True((off & 31) == 0 && off >= tbl + n * 32L && off + sz <= d.Length, what + ": bad range of entry " + i);
                var raw = new byte[sz];
                Buffer.BlockCopy(d, (int)off, raw, 0, (int)sz);
                res.Add(new FEntry
                {
                    Hash = BitConverter.ToUInt64(d, o),
                    Flag = BitConverter.ToUInt32(d, o + 8),
                    Pad = BitConverter.ToUInt32(d, o + 12),
                    Raw = raw
                });
                ranges.Add(new KeyValuePair<long, long>(off, off + sz));
            }
            ranges.Sort((a, b) => a.Key != b.Key ? a.Key.CompareTo(b.Key) : a.Value.CompareTo(b.Value));
            for (int i = 1; i < n; i++)
                Check.True(ranges[i].Key >= ranges[i - 1].Value, what + ": overlapping entries");
            return res;
        }
    }

    // ------------------------------------------------------------------ translations (independent TSV reader)

    public sealed class Tsv
    {
        // "<Cat>/<Table>" -> index -> text
        public readonly Dictionary<string, SortedDictionary<int, string>> Tables =
            new Dictionary<string, SortedDictionary<int, string>>();

        public Tsv(string dir)
        {
            var files = Directory.GetFiles(dir, "*.tsv");
            Array.Sort(files, StringComparer.Ordinal);
            foreach (var f in files)
            {
                string cat = Path.GetFileNameWithoutExtension(f);
                foreach (var line in File.ReadAllLines(f, Encoding.UTF8))
                {
                    if (line.Trim().Length == 0) continue;
                    var p = line.Split(new[] { '\t' }, 3);
                    if (p.Length != 3) throw new Exception("Bad TSV line in " + f + ": " + line);
                    if (cat == "GUI" && p[0] == "ArticleString") continue;
                    SortedDictionary<int, string> t;
                    if (!Tables.TryGetValue(cat + "/" + p[0], out t))
                        Tables[cat + "/" + p[0]] = t = new SortedDictionary<int, string>();
                    t[int.Parse(p[1])] = Unescape(p[2]);
                }
            }
        }

        private static string Unescape(string s)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] != '\\' || i + 1 == s.Length) { sb.Append(s[i]); continue; }
                i++;
                int k = "nrt\\".IndexOf(s[i]);
                if (k >= 0) sb.Append("\n\r\t\\"[k]);
                else sb.Append('\\').Append(s[i]);
            }
            return sb.ToString();
        }
    }

    // ------------------------------------------------------------------ fake game

    public sealed class ExeLayout
    {
        public long Key, Iv, Tail; // < 0: not present in the exe
        public ExeLayout(long k, long i, long t) { Key = k; Iv = i; Tail = t; }

        public static readonly ExeLayout Old = new ExeLayout(0x3F2B3F4, 0x362E660, 0x362E310);
        // key, IV and tail each move by a different amount; the tail/IV distance changes too (0x350 before)
        public static readonly ExeLayout Shifted = new ExeLayout(0x3F2B3F4 + 0x1A6C, 0x362E660 + 0x14F0, 0x362E310 - 0x2230);
        public static readonly ExeLayout Shifted2 = new ExeLayout(0x3F2B3F4 - 0x20A54, 0x362E660 - 0x5120, 0x362E310 + 0x9C40);
    }

    public sealed class FontFixture
    {
        public const uint Ktid = 0x741774E9, TypeKtid = 0x786DCD84, FdataKtid = 0xA700BDBF, Unk30 = 0x2C17;
        public byte[] G1n, Rdb, Rdx, Fdata;
        public int RdbEntry, FdataOffset;

        public const string Cyr = "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюяЁё";
        public const string Extra = "\u03A9\u2014";
        public const int Glyphs = 135; // 68 in face 0, 67 in face 2 (its em-dash is already tight)

        public static FontFixture Create(int version)
        {
            var f = new FontFixture();
            var r = new Random(900 + version);
            string chars = "ABCabc019" + Cyr + Extra;
            int nG = chars.Length + 1;
            int faceSize = 0x20000 + nG * 12;
            int dataBase = (0x2C + 3 * faceSize + 4 + 15) & ~15;
            var g = new byte[dataBase + 3 * nG * 4096];
            Put(g, 0, Encoding.ASCII.GetBytes("_N1G0000"));
            Put(g, 8, BitConverter.GetBytes(g.Length));
            Put(g, 0x14, BitConverter.GetBytes(dataBase));
            Put(g, 0x1C, BitConverter.GetBytes(3));
            for (int face = 0; face < 3; face++)
            {
                int fo = 0x2C + face * faceSize;
                Put(g, 0x20 + face * 4, BitConverter.GetBytes(fo));
                for (int c = 0; c < chars.Length; c++)
                {
                    int gid = c + 1;
                    Put(g, fo + chars[c] * 2, BitConverter.GetBytes((ushort)gid));
                    int m = fo + 0x20000 + gid * 12;
                    int rel = (face * nG + gid) * 4096;
                    g[m] = 64; g[m + 1] = 64; g[m + 2] = 3; g[m + 3] = 50; g[m + 4] = 64; g[m + 5] = 1;
                    Put(g, m + 8, BitConverter.GetBytes(0x20000000U | (uint)rel));
                    int inkL = r.Next(12, 20), inkR = 63 - r.Next(12, 20);
                    if (face == 2 && chars[c] == '\u2014') { inkL = 5; inkR = 58; }
                    if (chars[c] == 'С') { inkL = 19; inkR = 44; } // the installer checks its final width
                    for (int y = 0; y < 64; y++)
                        for (int x = 0; x < 64; x++)
                        {
                            bool ink = y >= 8 && y < 56 && x >= inkL && x <= inkR && (y == 30 || r.Next(4) != 0);
                            g[dataBase + rel + y * 64 + x] = (byte)(ink ? r.Next(128, 256) : r.Next(0, 128));
                        }
                }
            }
            f.G1n = g;

            // .fdata: some other resource first, then the font as IDRK with chunked zlib (flags 0x00420000)
            var fd = new MemoryStream();
            var junk = new byte[0x1230 + version * 0x40];
            r.NextBytes(junk);
            fd.Write(junk, 0, junk.Length);
            f.FdataOffset = junk.Length;
            var chunks = new MemoryStream();
            var cw = new BinaryWriter(chunks);
            for (int p = 0; p < g.Length; p += 0x4000)
            {
                int len = Math.Min(0x4000, g.Length - p);
                var z = new MemoryStream();
                z.WriteByte(0x78);
                z.WriteByte(0x9C);
                using (var ds = new DeflateStream(z, CompressionMode.Compress, true)) ds.Write(g, p, len);
                uint a = 1, b = 0;
                for (int i = 0; i < len; i++) { a = (a + g[p + i]) % 65521; b = (b + a) % 65521; }
                z.WriteByte((byte)(b >> 8)); z.WriteByte((byte)b); z.WriteByte((byte)(a >> 8)); z.WriteByte((byte)a);
                cw.Write((ushort)z.Length);
                cw.Write(0UL);
                cw.Write(z.ToArray());
            }
            cw.Flush();
            var fw = new BinaryWriter(fd);
            fw.Write(Encoding.ASCII.GetBytes("IDRK0000"));
            fw.Write((ulong)(0x38 + chunks.Length));
            fw.Write((ulong)chunks.Length);
            fw.Write((ulong)g.Length);
            fw.Write(0U);
            fw.Write(Ktid);
            fw.Write(TypeKtid);
            fw.Write(0x00420000U);
            fw.Write(Unk30);
            fw.Write(0U);
            fw.Write(chunks.ToArray());
            fw.Write(junk, 0, 256);
            fw.Flush();
            f.Fdata = fd.ToArray();

            // root.rdb: ~40 records, the font is number 17 (version 2: 23)
            var rdb = new MemoryStream();
            var rw = new BinaryWriter(rdb);
            int count = 40 + version;
            rw.Write(Encoding.ASCII.GetBytes("_DRK0000"));
            rw.Write(0x20U);
            rw.Write(0x0AU);
            rw.Write((uint)count);
            rw.Write(0x11223344U);
            rw.Write(Encoding.ASCII.GetBytes("data/\0\0\0"));
            int fontIdx = version == 1 ? 17 : 23;
            for (int i = 0; i < count; i++)
            {
                bool font = i == fontIdx;
                if (font) f.RdbEntry = (int)rdb.Length;
                rw.Write(Encoding.ASCII.GetBytes("IDRK0000"));
                rw.Write((ulong)(0x38 + 13));
                rw.Write(13UL);
                rw.Write(font ? (ulong)g.Length : (ulong)r.Next(100, 100000));
                rw.Write(0U);
                rw.Write(font ? Ktid : (uint)r.Next());
                rw.Write(font || i == 3 ? TypeKtid : (uint)r.Next());
                rw.Write(0x00420000U);
                rw.Write(0U);
                rw.Write(0U);
                rw.Write((byte)1);
                rw.Write((byte)4);
                rw.Write(font ? (uint)f.FdataOffset : (uint)r.Next());
                rw.Write(font ? (uint)(0x38 + chunks.Length) : (uint)r.Next(100, 100000));
                rw.Write((ushort)(font ? 1 : i % 3));
                rw.Write((byte)0);
                while ((rdb.Length & 3) != 0) rw.Write((byte)0);
            }
            rw.Flush();
            f.Rdb = rdb.ToArray();

            var rx = new MemoryStream();
            var xw = new BinaryWriter(rx);
            uint[] kt = { 0x11112222, FdataKtid, 0x33334444 };
            for (int i = 0; i < 3; i++) { xw.Write((ushort)i); xw.Write((ushort)0xFFFF); xw.Write(kt[i]); }
            xw.Flush();
            f.Rdx = rx.ToArray();
            return f;
        }

        public static void Put(byte[] dst, int off, byte[] src) { Buffer.BlockCopy(src, 0, dst, off, src.Length); }
    }

    /// <summary>One released version of the fake game: the pristine bytes of every file.</summary>
    public sealed class Release
    {
        public static readonly string[] Langs = { "JPN", "ENG", "FRA", "ITA", "GER", "ESE", "SCH", "TCH", "HAN" };
        private static readonly string[] Cats = { "GUI", "PM", "JK", "NM", "SI", "MEV", "CEV", "DM", "RT", "GEV", "SV", "VMES" };

        public Secrets Sec;
        public byte[] Data1, Data4;
        public FontFixture Font;
        public Dictionary<ulong, SortedDictionary<int, string>> FraOverrides = new Dictionary<ulong, SortedDictionary<int, string>>();
        public Dictionary<ulong, string> Names = new Dictionary<ulong, string>();
        public HashSet<ulong> Labels = new HashSet<ulong>();
        public bool RowsChanged;

        private static string TableDir(string cat, string table)
        {
            if (table == "TitleMenuText") return "text_data/";
            return cat == "GUI" ? "text_data/Menu/" : "text_data/Event/" + cat + "/";
        }

        /// <param name="rowsChanged">
        /// false: the TSVs cover exactly the non-empty rows (they have no empty values and skip rows, so this is
        /// how the released game is assumed to look). true: an update added text in rows the TSVs do not know
        /// and removed the last row of some tables.
        /// </param>
        public static Release Create(int version, Secrets sec, Tsv tsv, bool rowsChanged)
        {
            var rel = new Release { Sec = sec, Font = FontFixture.Create(version), RowsChanged = rowsChanged };
            var r = new Random(4000 + version);
            var entries = new List<FEntry>();
            var listing = new Dictionary<string, List<string[]>>();
            foreach (var c in Cats) listing[c] = new List<string[]>();

            // Everything named in the TSVs + tables that have no translation
            var tables = new List<KeyValuePair<string, SortedDictionary<int, string>>>();
            foreach (var kv in tsv.Tables)
                if (!kv.Key.StartsWith("PC_DATA4/")) tables.Add(kv);
            Check.True(tables.Count >= 700, "fixture: too few tables in the TSVs");
            for (int i = 0; i < 9 + version; i++)
                tables.Add(new KeyValuePair<string, SortedDictionary<int, string>>(
                    new[] { "JK", "SI", "GEV" }[i % 3] + "/UntranslatedString" + i, null));

            foreach (var kv in tables)
            {
                string cat = kv.Key.Substring(0, kv.Key.IndexOf('/')), table = kv.Key.Substring(cat.Length + 1);
                string dir = TableDir(cat, table), fn = table + ".bin";
                listing[cat].Add(new[] { dir, fn });
                bool title = table == "TitleMenuText";
                int max = 0;
                if (kv.Value != null) foreach (int k in kv.Value.Keys) max = Math.Max(max, k);
                int count = max + 1 + r.Next(0, 4);
                if (title) count = Math.Max(count, 64 + version);
                else if (rowsChanged && kv.Value != null && max > 0 && r.Next(40) == 0) count = max;
                var filled = rowsChanged ? null : kv.Value;
                var ids = MakeIds(r, count);
                foreach (var lg in title ? Langs : new[] { "ENG", "FRA" })
                {
                    ulong h = rel.Add(entries, r, "./asset/bulk/" + dir + lg + "/" + fn, MakeBin(r, version, lg, ids, title, filled).Build());
                    if (title) rel.Labels.Add(h);
                    if (lg == "FRA" && kv.Value != null) rel.FraOverrides[h] = kv.Value;
                }
            }
            Check.Eq(9, rel.Labels.Count, "fixture: TitleMenuText languages");

            // Listed in StringType but without a FRA file: must be ignored
            for (int i = 0; i < 3; i++)
            {
                listing["GUI"].Add(new[] { "text_data/Menu/", "EnglishOnly" + i + ".bin" });
                rel.Add(entries, r, "./asset/bulk/text_data/Menu/ENG/EnglishOnly" + i + ".bin",
                    MakeBin(r, version, "ENG", MakeIds(r, 5), false, null).Build());
            }
            foreach (var c in Cats)
                rel.Add(entries, r, "./asset/bulk/text_data/Type/Common/StringType_" + c + ".bin", MakeStringType(r, listing[c]));

            // Entries that have nothing to do with text
            for (int i = 0; i < 40 + version * 3; i++)
            {
                var blob = new byte[r.Next(1, 9000)];
                r.NextBytes(blob);
                rel.Add(entries, r, "./asset/bulk/other/blob" + i + ".dat", blob);
            }
            for (int i = entries.Count - 1; i > 0; i--)
            {
                int k = r.Next(i + 1);
                var t = entries[i]; entries[i] = entries[k]; entries[k] = t;
            }
            Check.Eq(entries.Count, rel.Names.Count, "fixture: hash collision");
            rel.Data1 = FArc.Build(entries, version);

            var list4 = new List<FEntry>();
            var ids4 = new List<uint[]>();
            for (int i = 0; i < 8; i++)
            {
                int max = 0;
                foreach (int k in tsv.Tables["PC_DATA4/PC_" + i].Keys) max = Math.Max(max, k);
                ids4.Add(MakeIds(r, Math.Max(max + 1 + r.Next(3), i == 4 ? 62 + version : 1)));
            }
            for (int l = 0; l < 9; l++)
                for (int i = 0; i < 8; i++)
                    list4.Add(new FEntry
                    {
                        Hash = FArc.Hash("./asset/pc/" + Langs[l] + "/PC_" + i + ".bin"),
                        Flag = 1,
                        Raw = sec.Encrypt(MakeBin(r, version, Langs[l], ids4[i], i == 4,
                            rowsChanged ? null : tsv.Tables["PC_DATA4/PC_" + i]).Build())
                    });
            rel.Data4 = FArc.Build(list4, version + 50);

            // The tail table can only be verified when the final partial blocks differ in length
            var rems = new HashSet<int>();
            foreach (var e in FArc.Parse(rel.Data1, "fixture"))
                if (rel.Labels.Contains(e.Hash)) rems.Add(e.Raw.Length & 15);
            Check.True(rems.Count >= 5, "fixture: TitleMenuText lengths are not varied enough");
            return rel;
        }

        /// <summary>
        /// A small extra archive as an update could add: some of the FRA tables we translate (original French),
        /// plus entries we must not touch. Verified like data1 (same hashes).
        /// </summary>
        public byte[] MakeExtraArc(int seed, int fraTables, bool allTitleLanguages)
        {
            var res = new List<FEntry>();
            int fra = 0, other = 0;
            var r = new Random(seed);
            foreach (var e in FArc.Parse(Data1, "fixture"))
            {
                bool title = Labels.Contains(e.Hash), translated = FraOverrides.ContainsKey(e.Hash);
                bool take;
                if (title) take = allTitleLanguages;
                else if (translated) take = r.Next(10) == 0 && fra < fraTables && ++fra > 0;
                else take = r.Next(10) == 0 && Names[e.Hash].IndexOf("StringType_") < 0 && other < 12 && ++other > 0;
                if (take) res.Add(e);
            }
            Check.Eq(fraTables, fra, "fixture: extra archive tables");
            Check.Eq(12, other, "fixture: extra archive other entries");
            return FArc.Build(res, seed);
        }

        /// <summary>The same release with some data1 TextBins stored differently (null = keep the entry).</summary>
        public Release WithRepackedBins(Func<string, FBin, byte[]> repack)
        {
            var c = (Release)MemberwiseClone();
            var l = FArc.Parse(Data1, "fixture");
            foreach (var e in l)
            {
                string n = Names[e.Hash];
                if (n.IndexOf("StringType_") >= 0 || n.IndexOf("/other/") >= 0) continue;
                byte[] p = repack(n, FBin.Parse(Sec.Decrypt(e.Raw), n));
                if (p != null) e.Raw = Sec.Encrypt(p);
            }
            c.Data1 = FArc.Build(l, 7);
            return c;
        }

        private ulong Add(List<FEntry> entries, Random r, string path, byte[] plain)
        {
            ulong h = FArc.Hash(path);
            Names[h] = path;
            entries.Add(new FEntry { Hash = h, Flag = (uint)r.Next(0, 3), Pad = (uint)r.Next(0, 2), Raw = Sec.Encrypt(plain) });
            return h;
        }

        private static uint[] MakeIds(Random r, int n)
        {
            var ids = new uint[n];
            for (int i = 0; i < n; i++) ids[i] = (uint)r.Next();
            return ids;
        }

        private static readonly Dictionary<string, string[]> Words = new Dictionary<string, string[]>
        {
            { "JPN", new[] { "進撃", "の", "巨人", "はじめから", "つづきから", "設定", "を", "終了" } },
            { "ENG", new[] { "attack", "on", "the", "titan", "continue", "settings", "a", "squad", "gear" } },
            { "FRA", new[] { "à", "l'attaque", "des", "titans", "équipement", "où", "régler", "déjà" } },
            { "ITA", new[] { "l'attacco", "dei", "giganti", "è", "impostazioni", "così" } },
            { "GER", new[] { "Angriff", "auf", "Titan", "Übung", "größe", "fortsetzen" } },
            { "ESE", new[] { "ataque", "a", "los", "titanes", "opción", "año", "¿listo?" } },
            { "SCH", new[] { "进击", "的", "巨人", "继续", "设置", "退出游戏" } },
            { "TCH", new[] { "進擊", "的", "巨人", "繼續", "設定", "離開遊戲" } },
            { "HAN", new[] { "진격", "의", "거인", "계속하기", "설정", "종료" } }
        };

        private static FBin MakeBin(Random r, int version, string lang, uint[] ids, bool title,
            SortedDictionary<int, string> filled)
        {
            var b = new FBin();
            var w = Words[lang];
            for (int i = 0; i < ids.Length; i++)
            {
                b.Ids.Add(ids[i]);
                var meta = new byte[12];
                FontFixture.Put(meta, 0, BitConverter.GetBytes(r.Next(0, 5)));
                FontFixture.Put(meta, 4, BitConverter.GetBytes(i));
                b.Metas.Add(meta);
                var sb = new StringBuilder();
                int n = filled != null ? (filled.ContainsKey(i) ? r.Next(1, 7) : 0) : r.Next(12) == 0 ? 0 : r.Next(1, 7);
                for (int k = 0; k < n; k++) sb.Append(k == 0 ? "" : " ").Append(w[r.Next(w.Length)]);
                if (n > 0 && i % 5 == 0) sb.Append(" v").Append(version).Append('#').Append(i); // changes with the game version
                b.Texts.Add(sb.ToString());
            }
            if (title)
            {
                b.Texts[50] = "Español (España)";
                b.Texts[51] = "Français";
                b.Texts[52] = "Italiano";
            }
            return b;
        }

        private static byte[] MakeStringType(Random r, List<string[]> rows)
        {
            int table = 16 + rows.Count * 24;
            var pool = new MemoryStream();
            var ms = new MemoryStream();
            var bw = new BinaryWriter(ms);
            bw.Write(rows.Count);
            bw.Write(0);
            bw.Write(0UL);
            for (int i = 0; i < rows.Count; i++)
            {
                int eo = 16 + i * 24;
                bw.Write((uint)r.Next());
                bw.Write(i);
                for (int k = 0; k < 2; k++)
                {
                    bw.Write(table + (int)pool.Length - (eo + 8 + 4 * k));
                    var s = Encoding.UTF8.GetBytes(rows[i][k] + "\0");
                    pool.Write(s, 0, s.Length);
                }
                bw.Write(0UL);
            }
            bw.Write(pool.ToArray());
            bw.Flush();
            return ms.ToArray();
        }
    }

    // ------------------------------------------------------------------ scenarios

    public static class Program
    {
        private static readonly string ArchiveRel = Path.Combine("asset", "archive");
        private static readonly string ReleaseRel = Path.Combine(Path.Combine("asset", "fdata"), "release");
        private static readonly string D1 = Path.Combine(ArchiveRel, "data1.arc");
        private static readonly string D4 = Path.Combine(ArchiveRel, "data4.arc");
        private static readonly string D5 = Path.Combine(ArchiveRel, "data5.arc");
        private static readonly string Rdb = Path.Combine(ReleaseRel, "root.rdb");
        private static readonly string Rdx = Path.Combine(ReleaseRel, "root.rdx");
        private static readonly string Fdata = Path.Combine(ReleaseRel, "0xa700bdbf.fdata");
        private static readonly string Ext = Path.Combine(ReleaseRel, Path.Combine("data", Path.Combine("e9", "0x741774e9.file")));
        private const string BakRel = ".aot3-ru-backup";
        private static readonly string B1 = Path.Combine(BakRel, "data1.arc.bak");
        private static readonly string B4 = Path.Combine(BakRel, "data4.arc.bak");
        private static readonly string B5 = Path.Combine(BakRel, "data5.arc.bak");
        private static readonly string BR = Path.Combine(BakRel, "root.rdb.bak");
        private static readonly string Manifest = Path.Combine(BakRel, "installed.tsv");

        private static string _translations, _game;
        private static byte[] _filler;
        private static Tsv _tsv;
        private static Release _v1, _v2, _v2Rotated;
        private static readonly List<string> _log = new List<string>();
        private static readonly List<string> _notes = new List<string>();

        private static void Note(string f, params object[] a) { _notes.Add(string.Format(f, a)); }
        private static string P(string rel) { return Path.Combine(_game, rel); }
        private static byte[] Read(string rel) { return File.ReadAllBytes(P(rel)); }
        private static bool Exists(string rel) { return File.Exists(P(rel)); }

        // ---- fixture on disk

        private static void Put(string rel, byte[] data)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(P(rel)));
            File.WriteAllBytes(P(rel), data);
        }

        private static byte[] MakeFiller()
        {
            var r = new Random(20261222);
            var b = new byte[70 * 1024 * 1024 + 512];
            FontFixture.Put(b, 0, Encoding.ASCII.GetBytes("MZ"));
            var rnd = new byte[1 << 16];
            byte[] ops = { 0x48, 0x8B, 0x89, 0x0F, 0xE8, 0x00, 0x00, 0xFF, 0x4C, 0x24, 0x10, 0xC3, 0xCC, 0x85, 0x74, 0x05 };
            for (int p = 0x400; p < b.Length; )
            {
                int len = Math.Min(b.Length - p, r.Next(0x200, 0x10000));
                switch (r.Next(6))
                {
                    case 0: break; // zeros
                    case 1: // short repeating pattern
                        int per = r.Next(1, 40);
                        var pat = new byte[per];
                        r.NextBytes(pat);
                        for (int i = 0; i < len; i++) b[p + i] = pat[i % per];
                        break;
                    case 2:
                    case 3: // high entropy
                        r.NextBytes(rnd);
                        Buffer.BlockCopy(rnd, 0, b, p, len);
                        break;
                    default: // code-like
                        r.NextBytes(rnd);
                        for (int i = 0; i < len; i++) b[p + i] = rnd[i] < 200 ? ops[rnd[i] & 15] : rnd[i];
                        break;
                }
                p += len;
            }
            return b;
        }

        private static void PutExe(Secrets s, ExeLayout l)
        {
            var exe = (byte[])_filler.Clone();
            if (l.Tail >= 0) FontFixture.Put(exe, (int)l.Tail, s.Tail);
            if (l.Iv >= 0) FontFixture.Put(exe, (int)l.Iv, s.Iv);
            if (l.Key >= 0) FontFixture.Put(exe, (int)l.Key, s.KeyAsStored());
            Put("AOT3.exe", exe);
        }

        /// <summary>What Steam does on install/update: replaces game files, knows nothing about our folder.</summary>
        private static void SteamUpdate(Release rel, ExeLayout layout)
        {
            PutExe(rel.Sec, layout);
            Put(D1, rel.Data1);
            Put(D4, rel.Data4);
            Put(Rdb, rel.Font.Rdb);
            Put(Rdx, rel.Font.Rdx);
            Put(Fdata, rel.Font.Fdata);
        }

        private static void NewGame(Release rel, ExeLayout layout)
        {
            if (Directory.Exists(_game)) Directory.Delete(_game, true);
            Directory.CreateDirectory(_game);
            SteamUpdate(rel, layout);
            Put(Path.Combine(ArchiveRel, "data0.arc"), FArc.Build(new List<FEntry>(), 1));
        }

        private static Dictionary<string, string> Snapshot(bool withDirsAndTimes)
        {
            var res = new Dictionary<string, string>();
            using (var md5 = MD5.Create())
                foreach (var f in Directory.GetFiles(_game, "*", SearchOption.AllDirectories))
                    using (var fs = File.OpenRead(f))
                        res[f.Substring(_game.Length)] = fs.Length + ":" + Convert.ToBase64String(md5.ComputeHash(fs))
                            + (withDirsAndTimes ? ":" + File.GetLastWriteTimeUtc(f).Ticks : "");
            if (withDirsAndTimes)
                foreach (var d in Directory.GetDirectories(_game, "*", SearchOption.AllDirectories))
                    res[d.Substring(_game.Length) + "/"] = "dir";
            return res;
        }

        private static void SameSnapshot(Dictionary<string, string> a, Dictionary<string, string> b, string what)
        {
            foreach (var kv in a)
            {
                string v;
                Check.True(b.TryGetValue(kv.Key, out v), what + ": disappeared: " + kv.Key);
                Check.True(v == kv.Value, what + ": changed: " + kv.Key + " (" + kv.Value + " -> " + v + ")");
            }
            foreach (var k in b.Keys) Check.True(a.ContainsKey(k), what + ": appeared: " + k);
        }

        // ---- running the installer

        private static InstallResult Install()
        {
            _log.Clear();
            var sw = Stopwatch.StartNew();
            var res = Installer.Install(_game, _translations, p => Check.True(p >= 0 && p <= 100, "progress " + p), m => _log.Add(m));
            Note("install {0} ms", sw.ElapsedMilliseconds);
            Check.True(res != null, "Install returned null");
            return res;
        }

        private static void Uninstall()
        {
            _log.Clear();
            Installer.Uninstall(_game, p => { }, m => _log.Add(m));
        }

        private static InstallResult DryRun()
        {
            _log.Clear();
            var sw = Stopwatch.StartNew();
            var res = Installer.Check(_game, _translations, m => _log.Add(m));
            Note("check {0} ms", sw.ElapsedMilliseconds);
            return res;
        }

        /// <summary>The action must throw a deliberate, readable error and leave every file as it was.</summary>
        private static string MustRefuse(Action a, string what, string mention)
        {
            var before = Snapshot(false);
            Exception ex = null;
            try { a(); }
            catch (Exception e) { ex = e; }
            SameSnapshot(before, Snapshot(false), what + " must not change files");
            Check.True(ex != null, what + ": expected an exception, got success");
            Check.True(!(ex is TestFailure), ex.Message);
            Check.True(ex is InvalidDataException || ex is InvalidOperationException || ex is FileNotFoundException || ex.GetType() == typeof(IOException),
                what + ": not a deliberate error: " + ex.GetType().Name + ": " + ex.Message);
            Check.True(ex.Message.IndexOf(mention, StringComparison.OrdinalIgnoreCase) >= 0,
                what + ": message does not mention " + mention + ": " + ex.Message);
            return ex.Message;
        }

        // ---- verification of files on disk

        private static int _outOfRange; // TSV rows the game no longer has

        private static int VerifyArc(string name, byte[] original, byte[] current, Release rel, bool slots)
        {
            var o = FArc.Parse(original, name + " original");
            var c = FArc.Parse(current, name);
            Check.Eq(o.Count, c.Count, name + " entry count");
            int strings = 0;
            for (int i = 0; i < o.Count; i++)
            {
                SortedDictionary<int, string> over = null;
                bool label;
                string nm;
                if (!slots)
                {
                    rel.FraOverrides.TryGetValue(o[i].Hash, out over);
                    label = rel.Labels.Contains(o[i].Hash);
                    nm = name + ":" + rel.Names[o[i].Hash];
                }
                else
                {
                    if (i / 8 == 2) over = _tsv.Tables["PC_DATA4/PC_" + (i % 8)];
                    label = i % 8 == 4;
                    nm = name + ":slot" + i;
                }
                Check.True(o[i].Hash == c[i].Hash && o[i].Flag == c[i].Flag && o[i].Pad == c[i].Pad, nm + ": hash/flag/pad/order changed");
                if (over == null && !label)
                {
                    Check.Bytes(o[i].Raw, c[i].Raw, nm + " (must stay untouched)");
                    continue;
                }
                var want = FBin.Parse(rel.Sec.Decrypt(o[i].Raw), nm + " original");
                var got = FBin.Parse(rel.Sec.Decrypt(c[i].Raw), nm);
                if (label)
                {
                    Check.Str("Français", want.Texts[51], "fixture label");
                    want.Texts[51] = "Русский";
                }
                if (over != null)
                    foreach (var kv in over)
                    {
                        if (kv.Key >= want.Texts.Count) { _outOfRange++; continue; }
                        want.Texts[kv.Key] = kv.Value;
                        strings++;
                    }
                Check.Eq(want.Texts.Count, got.Texts.Count, nm + " entries");
                Check.Bytes(want.Extra, got.Extra, nm + " header");
                for (int k = 0; k < want.Texts.Count; k++)
                {
                    Check.Eq(want.Ids[k], got.Ids[k], nm + "[" + k + "].id");
                    Check.Bytes(want.Metas[k], got.Metas[k], nm + "[" + k + "].meta");
                    Check.Str(want.Texts[k], got.Texts[k], nm + "[" + k + "]");
                }
            }
            return strings;
        }

        private static void VerifyInstalled(Release rel1, Release rel4)
        {
            _outOfRange = 0;
            int s1 = VerifyArc("data1", rel1.Data1, Read(D1), rel1, false);
            int s4 = VerifyArc("data4", rel4.Data4, Read(D4), rel4, true);
            int all = 0;
            foreach (var t in _tsv.Tables.Values) all += t.Count;
            Check.Eq(all, s1 + s4 + _outOfRange, "TSV strings verified on disk");
            Check.True(rel1.RowsChanged == (_outOfRange > 0), "fixture: rows out of range: " + _outOfRange);
            Check.Bytes(rel1.Data1, Read(B1), "data1.arc.bak must be the current original");
            Check.Bytes(rel4.Data4, Read(B4), "data4.arc.bak must be the current original");
            VerifyManifest(D1, D4);
            NoStrayFiles();
        }

        private static void VerifyManifest(params string[] files)
        {
            Check.True(Exists(Manifest), "installed.tsv not written");
            string txt = File.ReadAllText(P(Manifest)).ToLowerInvariant();
            using (var sha = SHA256.Create())
                foreach (var f in files)
                    Check.True(txt.Contains(BitConverter.ToString(sha.ComputeHash(Read(f))).Replace("-", "").ToLowerInvariant()),
                        "installed.tsv has no SHA-256 of " + f);
        }

        private static void NoStrayFiles()
        {
            foreach (var f in Directory.GetFiles(P(ArchiveRel)))
                Check.True(Path.GetExtension(f) == ".arc", "stray file in asset/archive (the game would mount it): " + f);
            foreach (var f in Directory.GetFiles(_game, "*", SearchOption.AllDirectories))
                Check.True(!f.EndsWith("_tmp") && !f.EndsWith(".tmp") && Path.GetFileName(f).IndexOf('\\') < 0, "temporary/misplaced file left: " + f);
        }

        private static void VerifyResult(InstallResult r)
        {
            int f1 = 0, s1 = 0, s4 = 0;
            foreach (var kv in _tsv.Tables)
                if (kv.Key.StartsWith("PC_DATA4/")) s4 += kv.Value.Count;
                else { f1++; s1 += kv.Value.Count; }
            Check.Eq(f1, r.Data1FilesPatched, "Data1FilesPatched");
            Check.Eq(s1, r.Data1StringsPatched, "Data1StringsPatched");
            Check.Eq(8, r.Data4FilesPatched, "Data4FilesPatched");
            Check.Eq(s4, r.Data4StringsPatched, "Data4StringsPatched");
            Check.True(r.FontWarning == null, "unexpected FontWarning: " + r.FontWarning);
            Check.True(r.Warnings != null && r.Warnings.Count == 0,
                "unexpected Warnings: " + (r.Warnings == null ? "null" : string.Join(" | ", r.Warnings.ToArray())));
        }

        private static void VerifyFont(FontFixture f)
        {
            Check.Bytes(f.Rdb, Read(BR), "root.rdb.bak must be the current original");
            var rdb = (byte[])f.Rdb.Clone();
            FontFixture.Put(rdb, f.RdbEntry + 0x2C, BitConverter.GetBytes(0x00010000U));
            Check.Bytes(rdb, Read(Rdb), "root.rdb (only the font flag may change)");
            Check.Bytes(f.Fdata, Read(Fdata), ".fdata must stay untouched");

            var x = Read(Ext);
            Check.Eq(0x38 + f.G1n.Length, x.Length, "external font length");
            Check.Str("IDRK0000", Encoding.ASCII.GetString(x, 0, 8), "external font magic");
            Check.Eq(x.Length, (long)BitConverter.ToUInt64(x, 8), "external font section size");
            Check.Eq(f.G1n.Length, (long)BitConverter.ToUInt64(x, 0x10), "external font data size");
            Check.Eq(f.G1n.Length, (long)BitConverter.ToUInt64(x, 0x18), "external font raw size");
            uint[] tail = { 0, FontFixture.Ktid, FontFixture.TypeKtid, 0, FontFixture.Unk30, 0 };
            for (int i = 0; i < 6; i++) Check.Eq(tail[i], BitConverter.ToUInt32(x, 0x20 + i * 4), "external font header +0x" + (0x20 + i * 4).ToString("X"));

            var g = new byte[f.G1n.Length];
            Buffer.BlockCopy(x, 0x38, g, 0, g.Length);
            // Build the expected font glyph by glyph from the original
            var want = (byte[])f.G1n.Clone();
            int db = BitConverter.ToInt32(want, 0x14), done = 0;
            for (int face = 0; face < 3; face += 2)
                foreach (char ch in FontFixture.Cyr + FontFixture.Extra)
                {
                    if (face == 2 && ch == '\u2014') continue;
                    int padL = (ch == '\u2014' || (face == 2 && !(ch >= 'А' && ch <= 'Я') && ch != 'Ё')) ? 7 : 8, padR = 7;
                    int fo = BitConverter.ToInt32(want, 0x20 + face * 4);
                    int m = fo + 0x20000 + 12 * BitConverter.ToUInt16(want, fo + ch * 2);
                    int d = db + (int)(BitConverter.ToUInt32(want, m + 8) & 0x0FFFFFFF);
                    int l = 64, r = -1;
                    for (int i = 0; i < 4096; i++)
                        if (f.G1n[d + i] >= 128) { l = Math.Min(l, i % 64); r = Math.Max(r, i % 64); }
                    int from = l - padL, w = r - l + 1 + padL + padR;
                    Array.Clear(want, d, 4096);
                    for (int y = 0; y < 64; y++) Buffer.BlockCopy(f.G1n, d + y * 64 + from, want, d + y * w, w);
                    want[m] = want[m + 4] = (byte)w;
                    done++;
                }
            Check.Eq(FontFixture.Glyphs, done, "fixture glyph count");
            Check.Bytes(want, g, "patched font");
        }

        private static void VerifyCrypto(Release rel, ExeLayout l)
        {
            var list = new List<Aot3RuInstaller.ArcEntry>();
            foreach (var e in FArc.Parse(rel.Data1, "data1"))
                list.Add(new Aot3RuInstaller.ArcEntry { Hash = e.Hash, Flag = e.Flag, Pad = e.Pad, RawData = e.Raw });
            var sw = Stopwatch.StartNew();
            var c = new Aot3RuInstaller.Aot3Crypto(P("AOT3.exe"), list);
            Note("key search {0} ms", sw.ElapsedMilliseconds);
            Check.Bytes(rel.Sec.Key, c.Key, "Key");
            Check.Bytes(rel.Sec.Iv, c.Iv, "Iv");
            Check.Bytes(rel.Sec.Tail, c.Tail, "Tail");
            Check.Eq(l.Key, c.KeyOffset, "KeyOffset");
            Check.Eq(l.Iv, c.IvOffset, "IvOffset");
            Check.Eq(l.Tail, c.TailOffset, "TailOffset");
        }

        // ---- scenarios

        private static void InstallAt(ExeLayout l)
        {
            NewGame(_v1, l);
            VerifyCrypto(_v1, l);
            VerifyResult(Install());
            VerifyInstalled(_v1, _v1);
        }

        private static void S1_OldOffsets() { InstallAt(ExeLayout.Old); }
        private static void S2_ShiftedOffsets() { InstallAt(ExeLayout.Shifted); }

        // Only part of the block moved: a check that validates just the key would silently corrupt string ends
        private static void S2b_OnlyTailMoved() { InstallAt(new ExeLayout(ExeLayout.Old.Key, ExeLayout.Old.Iv, ExeLayout.Shifted.Tail)); }
        private static void S2c_OnlyIvMoved() { InstallAt(new ExeLayout(ExeLayout.Old.Key, ExeLayout.Shifted.Iv, ExeLayout.Old.Tail)); }
        private static void S2d_OnlyKeyMoved() { InstallAt(new ExeLayout(ExeLayout.Shifted.Key, ExeLayout.Old.Iv, ExeLayout.Old.Tail)); }

        private static void S3_GameUpdate()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            SteamUpdate(_v2, ExeLayout.Shifted2);
            Check.Bytes(_v1.Data1, Read(B1), "precondition: stale data1 .bak");
            VerifyResult(Install());
            VerifyInstalled(_v2, _v2);
            VerifyResult(Install()); // and again, now from the refreshed .bak
            VerifyInstalled(_v2, _v2);
        }

        private static void S3b_PartialUpdate()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            Put(D4, _v2.Data4); // data1.arc is still ours, its .bak is still valid
            Install();
            VerifyInstalled(_v1, _v2);
            Put(D1, _v2.Data1); // the other way round
            Install();
            VerifyInstalled(_v2, _v2);
        }

        private static void S3c_UpdateChangesKeyAndRows()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            SteamUpdate(_v2Rotated, ExeLayout.Shifted2);
            Note("warnings: {0}", Install().Warnings.Count);
            VerifyInstalled(_v2Rotated, _v2Rotated);
        }

        private static void S4_Idempotent()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            var first = Snapshot(false);
            VerifyResult(Install());
            SameSnapshot(first, Snapshot(false), "second install");
            VerifyInstalled(_v1, _v1);
        }

        private static void S5_Uninstall()
        {
            NewGame(_v1, ExeLayout.Old);
            var clean = Snapshot(false);
            Install();
            Uninstall();
            SameSnapshot(clean, Snapshot(false), "after uninstall");
        }

        private static void S6_UninstallAfterUpdate()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            SteamUpdate(_v2, ExeLayout.Shifted2);
            Uninstall();
            Check.Bytes(_v2.Data1, Read(D1), "data1.arc must stay the new original");
            Check.Bytes(_v2.Data4, Read(D4), "data4.arc must stay the new original");
            Check.Bytes(_v2.Font.Rdb, Read(Rdb), "root.rdb must stay the new original");
            Check.True(!Exists(B1) && !Exists(B4) && !Exists(BR), "stale .bak not dropped");
            Check.True(!Exists(Ext), "external font file not removed");
        }

        private static void S6b_UninstallAfterPartialUpdate()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            Put(D4, _v2.Data4);
            Uninstall();
            Check.Bytes(_v1.Data1, Read(D1), "data1.arc must be restored from its valid .bak");
            Check.Bytes(_v2.Data4, Read(D4), "data4.arc must stay the new original");
            Check.True(!Exists(B1) && !Exists(B4), ".bak not dropped");
        }

        private static void S7_MismatchingBak()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            Action inst = () => Install(), uninst = () => Uninstall();

            Put(B1, _v2.Data1);
            Note("\"{0}\"", MustRefuse(inst, "install, data1 .bak of another version", "Steam"));
            MustRefuse(uninst, "uninstall, data1 .bak of another version", "Steam");
            Put(B1, _v1.Data1);

            Put(B4, _v2.Data4); // data1 is fine here: it must not be written before data4 is checked
            MustRefuse(inst, "install, data4 .bak of another version", "Steam");
            MustRefuse(uninst, "uninstall, data4 .bak of another version", "Steam");
            Put(B4, _v1.Data4);

            // Same entry count and sizes, one byte differs in one entry we never touch
            var l = FArc.Parse(_v1.Data1, "data1");
            int k = l.FindIndex(e => !_v1.FraOverrides.ContainsKey(e.Hash) && !_v1.Labels.Contains(e.Hash) && e.Raw.Length > 100
                && _v1.Names[e.Hash].Contains("/ENG/"));
            l[k].Raw[50] ^= 1;
            Put(B1, FArc.Build(l, 1));
            MustRefuse(inst, "install, one untouched entry differs", "Steam");
            MustRefuse(uninst, "uninstall, one untouched entry differs", "Steam");
            Put(B1, _v1.Data1);

            Install(); // everything consistent again
            VerifyInstalled(_v1, _v1);
        }

        private static void S8_CheckWritesNothing()
        {
            NewGame(_v1, ExeLayout.Old);
            var s = Snapshot(true);
            var r = DryRun();
            SameSnapshot(s, Snapshot(true), "Check on a clean game");
            Check.True(r != null, "Check returned null");
            VerifyResult(r);

            Install();
            s = Snapshot(true);
            VerifyResult(DryRun());
            SameSnapshot(s, Snapshot(true), "Check on a patched game");

            var bak4 = Read(B4);
            Put(B4, _v2.Data4);
            s = Snapshot(true);
            string err = null;
            try { DryRun(); }
            catch (Exception e) { err = e.Message; }
            SameSnapshot(s, Snapshot(true), "Check with a mismatching .bak");
            Check.True(err != null, "Check reports success although Install would refuse");
            Put(B4, bak4);

            SteamUpdate(_v2, ExeLayout.Shifted2);
            s = Snapshot(true);
            VerifyResult(DryRun());
            SameSnapshot(s, Snapshot(true), "Check on an updated game");
        }

        private static void S9_NoKey()
        {
            Action inst = () => Install();
            NewGame(_v1, new ExeLayout(-1, ExeLayout.Shifted.Iv, ExeLayout.Shifted.Tail));
            var sw = Stopwatch.StartNew();
            Note("\"{0}\"", MustRefuse(inst, "exe without the key", "AOT3.exe"));
            Note("refused after {0} ms", sw.ElapsedMilliseconds);
            PutExe(_v1.Sec, new ExeLayout(ExeLayout.Shifted.Key, -1, ExeLayout.Shifted.Tail));
            MustRefuse(inst, "exe without the IV", "AOT3.exe");
            PutExe(_v1.Sec, new ExeLayout(ExeLayout.Shifted.Key, ExeLayout.Shifted.Iv, -1));
            MustRefuse(inst, "exe without the tail table", "AOT3.exe");
            Put("AOT3.exe", new byte[4096]);
            MustRefuse(inst, "tiny exe", "AOT3.exe");
        }

        private static void S10_Font()
        {
            NewGame(_v1, ExeLayout.Old);
            for (int i = 0; i < 2; i++)
            {
                var r = Install();
                VerifyResult(r);
                Check.Eq(FontFixture.Glyphs, r.FontGlyphsFixed, "FontGlyphsFixed");
                VerifyFont(_v1.Font);
            }
            SteamUpdate(_v2, ExeLayout.Old);
            Check.Bytes(_v1.Font.Rdb, Read(BR), "precondition: stale root.rdb.bak");
            VerifyResult(Install());
            VerifyFont(_v2.Font);

            Uninstall();
            Check.Bytes(_v2.Font.Rdb, Read(Rdb), "root.rdb after uninstall");
            Check.True(!Exists(Ext) && !Exists(BR), "font leftovers after uninstall");
        }

        private static void S10b_BrokenFont()
        {
            int off = _v1.Font.FdataOffset;
            var badMagic = (byte[])_v1.Font.Fdata.Clone();
            badMagic[off] = (byte)'X';
            var badZlib = (byte[])_v1.Font.Fdata.Clone();
            for (int i = 0; i < 3000; i++) badZlib[off + 0x38 + 12 + i] = 0xFF;
            var badRdb = (byte[])_v1.Font.Rdb.Clone();
            badRdb[0] = (byte)'?';

            string[] names = { "missing .fdata", "bad IDRK magic", "damaged zlib data", "bad root.rdb", "no font entry in root.rdb" };
            for (int i = 0; i < 5; i++)
            {
                NewGame(_v1, ExeLayout.Old);
                if (i == 0) File.Delete(P(Fdata));
                if (i == 1) Put(Fdata, badMagic);
                if (i == 2) Put(Fdata, badZlib);
                if (i == 3) Put(Rdb, badRdb);
                if (i == 4) Put(Rdb, RdbWithoutFont(_v1.Font));
                InstallResult r;
                try { r = Install(); }
                catch (TestFailure) { throw; }
                catch (Exception e)
                {
                    throw new TestFailure(names[i] + ": font failure aborted the text install: " + e.GetType().Name + ": " + e.Message);
                }
                Check.True(!string.IsNullOrEmpty(r.FontWarning), names[i] + ": FontWarning not set");
                VerifyInstalled(_v1, _v1);
                Check.Bytes(i == 3 ? badRdb : i == 4 ? RdbWithoutFont(_v1.Font) : _v1.Font.Rdb, Read(Rdb), names[i] + ": root.rdb must stay untouched");
                Check.True(!Exists(Ext), names[i] + ": external font file written");
            }
        }

        private static void S10c_FontBakMismatch()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            var patchedRdb = Read(Rdb);
            var ext = Read(Ext);
            Put(BR, _v2.Font.Rdb);
            MustRefuse(() => Uninstall(), "uninstall, root.rdb .bak of another version", "Steam");
            var r = Install();
            Check.True(!string.IsNullOrEmpty(r.FontWarning), "mismatching root.rdb.bak: FontWarning not set");
            Check.Bytes(patchedRdb, Read(Rdb), "root.rdb must stay as it was");
            Check.Bytes(ext, Read(Ext), "external font must stay as it was");
            VerifyInstalled(_v1, _v1);
        }

        private static void ExtraArchive(bool allTitleLanguages)
        {
            var a = _v2.MakeExtraArc(11, 7, allTitleLanguages);
            var b = _v2.MakeExtraArc(12, 9, allTitleLanguages);
            NewGame(_v1, ExeLayout.Old);
            Install();
            Put(D5, a); // the update adds an archive that overrides ours
            Install();
            Check.True(VerifyArc("data5", a, Read(D5), _v2, false) > 0, "fixture: nothing to translate in data5");
            VerifyInstalled(_v1, _v1);
            Check.Bytes(a, Read(B5), "data5.arc.bak");
            VerifyManifest(D5);

            var s = Snapshot(false);
            Install();
            SameSnapshot(s, Snapshot(false), "reinstall with data5.arc");

            Put(D5, b); // next update changes it again
            Install();
            VerifyArc("data5", b, Read(D5), _v2, false);
            Check.Bytes(b, Read(B5), "refreshed data5.arc.bak");

            Uninstall();
            Check.Bytes(b, Read(D5), "data5.arc after uninstall");
            Check.Bytes(_v1.Data1, Read(D1), "data1.arc after uninstall");
            Check.Bytes(_v1.Data4, Read(D4), "data4.arc after uninstall");
            Check.True(!Exists(B5), "data5.arc.bak left after uninstall");
        }

        private static void S11_ExtraArchive() { ExtraArchive(false); }
        // Same, but data5.arc also overrides the language menu of the other languages
        private static void S11b_ExtraArchiveLabels() { ExtraArchive(true); }

        private static void S11c_UnrelatedExtraArchive()
        {
            var a = _v2.MakeExtraArc(13, 0, false);
            NewGame(_v1, ExeLayout.Old);
            Put(D5, a);
            VerifyResult(Install());
            VerifyInstalled(_v1, _v1);
            Check.Bytes(a, Read(D5), "data5.arc without our tables must stay untouched");
        }

        private static void S12_Data4Layout()
        {
            for (int k = 0; k < 2; k++)
            {
                var l = FArc.Parse(_v1.Data4, "data4");
                if (k == 0) l.Add(new FEntry { Hash = 0x1234567890UL, Flag = 1, Raw = _v1.Sec.Encrypt(new byte[100]) });
                else l.RemoveRange(64, 8);
                var odd = FArc.Build(l, 3);
                string what = "data4.arc with " + l.Count + " entries";
                NewGame(_v1, ExeLayout.Old);
                if (k == 1) Install(); // the update changes the layout; our data4 .bak is stale
                Put(D4, odd);
                var r = Install();
                Check.True(r.Warnings != null && r.Warnings.Count > 0, what + ": no warning");
                if (k == 0) Note("\"{0}\"", r.Warnings[0]);
                Check.Bytes(odd, Read(D4), what + " must stay untouched");
                VerifyArc("data1", _v1.Data1, Read(D1), _v1, false);
                Check.Bytes(_v1.Data1, Read(B1), "data1.arc.bak");
                NoStrayFiles();
                Uninstall();
                Check.Bytes(_v1.Data1, Read(D1), what + ": data1.arc after uninstall");
                Check.Bytes(odd, Read(D4), what + ": data4.arc after uninstall");
            }
        }

        /// <summary>An archive as an older release of the mod left it: same tables, partly different wording.</summary>
        private static byte[] OldMod(byte[] original, bool slots)
        {
            var l = FArc.Parse(original, "original");
            for (int i = 0; i < l.Count; i++)
            {
                SortedDictionary<int, string> over = null;
                if (slots) { if (i / 8 == 2) over = _tsv.Tables["PC_DATA4/PC_" + (i % 8)]; }
                else _v1.FraOverrides.TryGetValue(l[i].Hash, out over);
                bool label = slots ? i % 8 == 4 : _v1.Labels.Contains(l[i].Hash);
                if (over == null && !label) continue;
                var b = FBin.Parse(_v1.Sec.Decrypt(l[i].Raw), "original");
                if (over != null)
                    foreach (var kv in over) b.Texts[kv.Key] = kv.Value + (!label && kv.Key % 3 == 0 ? " (старый перевод)" : "");
                if (label) b.Texts[51] = "Русский";
                l[i].Raw = _v1.Sec.Encrypt(b.Build());
            }
            return FArc.Build(l, 99);
        }

        private static void PutLegacyState()
        {
            NewGame(_v1, ExeLayout.Old);
            Install(); // for root.rdb and the external font
            if (Exists(Manifest)) File.Delete(P(Manifest));
            Put(D1, OldMod(_v1.Data1, false));
            Put(D4, OldMod(_v1.Data4, true));
        }

        private static void S13_LegacyState()
        {
            PutLegacyState();
            VerifyResult(Install());
            VerifyInstalled(_v1, _v1);
            VerifyFont(_v1.Font);
            PutLegacyState();
            Uninstall();
            Check.Bytes(_v1.Data1, Read(D1), "data1.arc after uninstall");
            Check.Bytes(_v1.Data4, Read(D4), "data4.arc after uninstall");
            Check.Bytes(_v1.Font.Rdb, Read(Rdb), "root.rdb after uninstall");
        }

        // What real users have right now: v1.1.0 was installed, then the game was updated
        private static void S13b_LegacyThenUpdate()
        {
            PutLegacyState();
            SteamUpdate(_v2, ExeLayout.Shifted);
            VerifyResult(Install());
            VerifyInstalled(_v2, _v2);
            VerifyFont(_v2.Font);
        }

        // v1.0.0 kept its backups in asset/archive, where the game mounts them, and did not patch the font
        private static void S13c_LegacyBakInArchiveDir()
        {
            NewGame(_v1, ExeLayout.Old);
            Put(D1, OldMod(_v1.Data1, false));
            Put(D4, OldMod(_v1.Data4, true));
            Put(D1 + ".bak", _v1.Data1);
            Put(D4 + ".bak", _v1.Data4);
            VerifyResult(Install());
            VerifyInstalled(_v1, _v1); // includes: nothing but .arc in asset/archive

            NewGame(_v2, ExeLayout.Old); // same, but the game was updated: the .bak are stale
            Put(D1 + ".bak", _v1.Data1);
            Put(D4 + ".bak", _v1.Data4);
            VerifyResult(Install());
            VerifyInstalled(_v2, _v2);
        }

        private static byte[] RdbWithoutFont(FontFixture f)
        {
            var b = (byte[])f.Rdb.Clone();
            FontFixture.Put(b, f.RdbEntry + 0x24, BitConverter.GetBytes(0x0BADF00DU));
            return b;
        }

        private static void S14_JunkArchive()
        {
            var badTable = FArc.Build(new List<FEntry> { new FEntry { Hash = 1, Raw = new byte[64] } }, 1);
            FontFixture.Put(badTable, 20, BitConverter.GetBytes(0x7FFFFFFF)); // entry count far beyond the file
            var junk = new byte[5000];
            new Random(3).NextBytes(junk);
            string[] names = { "random bytes", "valid magic, broken table", "empty file" };
            byte[][] data = { junk, badTable, new byte[0] };
            string mod = Path.Combine(ArchiveRel, "mod.arc");
            for (int i = 0; i < data.Length; i++)
            {
                NewGame(_v1, ExeLayout.Old);
                Put(mod, data[i]);
                var clean = Snapshot(false);
                var r = Install();
                VerifyInstalled(_v1, _v1);
                Check.Bytes(data[i], Read(mod), "mod.arc (" + names[i] + ")");
                Check.True(r.Warnings.Count > 0, "mod.arc (" + names[i] + "): no warning");
                Uninstall();
                SameSnapshot(clean, Snapshot(false), "uninstall with mod.arc (" + names[i] + ")");
            }
        }

        private static void S15_RdbMissingAtUninstall()
        {
            NewGame(_v1, ExeLayout.Old);
            var clean = Snapshot(false);
            Install();
            File.Delete(P(Rdb));
            Uninstall();
            SameSnapshot(clean, Snapshot(false), "after uninstall");
        }

        private static string Sha(byte[] b)
        {
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(b)).Replace("-", "");
        }

        private static void S16_InterruptedInstall()
        {
            var a = _v2.MakeExtraArc(11, 7, false); // no TitleMenuText: only installed.tsv tells it is patched
            var older = OldMod(a, false);           // what the previous version of the mod had written
            string other = Sha(new byte[] { 1 });
            for (int k = 0; k < 3; k++)
            {
                NewGame(_v1, ExeLayout.Old);
                Put(D5, a);
                Install();
                var lines = new List<string>(File.ReadAllLines(P(Manifest)));
                Check.Eq(1, lines.RemoveAll(x => x.StartsWith("data5.arc\t")), "data5.arc lines in installed.tsv");
                string what;
                if (k == 0)
                {
                    what = "stopped before the replace";
                    Put(D5, older);
                    lines.Add("data5.arc\t" + Sha(older));
                    lines.Add("data5.arc\t" + other);
                }
                else if (k == 1)
                {
                    what = "stopped after the replace";
                    lines.Add("data5.arc\t" + other);
                    lines.Add("data5.arc\t" + Sha(Read(D5)));
                }
                else
                {
                    what = "first install stopped before the replace";
                    Put(D5, a);
                    lines.Add("data5.arc\t" + other);
                }
                File.WriteAllLines(P(Manifest), lines.ToArray());
                Install();
                Check.Bytes(a, Read(B5), what + ": data5.arc.bak must stay the original");
                VerifyArc("data5", a, Read(D5), _v2, false);
                VerifyInstalled(_v1, _v1);
                Uninstall();
                Check.Bytes(a, Read(D5), what + ": data5.arc after uninstall");
            }
        }

        private static void S17_PaddedPool()
        {
            var rel = _v1.WithRepackedBins((n, b) => b.Build(4));
            NewGame(rel, ExeLayout.Shifted);
            VerifyCrypto(rel, ExeLayout.Shifted);
            Install();
            VerifyInstalled(rel, rel);
        }

        private static byte[] CutLastByte(FBin b)
        {
            var p = b.Build();
            FontFixture.Put(p, 4, BitConverter.GetBytes(BitConverter.ToInt32(p, 4) - 1));
            Array.Resize(ref p, p.Length - 1);
            return p;
        }

        private static void S18_UnterminatedString()
        {
            int cut = 0;
            var rel = _v1.WithRepackedBins((n, b) =>
            {
                if (cut == 2 || !n.Contains("/ENG/") || n.Contains("TitleMenuText") || b.Texts[b.Texts.Count - 1].Length < 3
                    || (b.Build().Length - 1) % 16 == 0) return null;
                cut++;
                return CutLastByte(b);
            });
            Check.Eq(2, cut, "fixture: unterminated TextBins");
            foreach (var l in new[] { ExeLayout.Shifted, ExeLayout.Old })
            {
                NewGame(rel, l);
                VerifyCrypto(rel, l);
                Install();
                VerifyInstalled(rel, rel);
            }
            // The same defect in one of the tables the key is searched with
            var title = _v1.WithRepackedBins((n, b) =>
            {
                if (!n.EndsWith("/JPN/TitleMenuText.bin")) return null;
                b.Texts[b.Texts.Count - 1] = "終了";
                return CutLastByte(b);
            });
            NewGame(title, ExeLayout.Shifted);
            VerifyCrypto(title, ExeLayout.Shifted);
        }

        private static void S19_UninstallWithoutKey()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            PutExe(_v1.Sec, new ExeLayout(-1, -1, -1));
            Uninstall();
            var after = Snapshot(false);
            NewGame(_v1, ExeLayout.Old);
            PutExe(_v1.Sec, new ExeLayout(-1, -1, -1));
            SameSnapshot(Snapshot(false), after, "after uninstall");
        }

        private static void S20_RdbLostFontEntry()
        {
            NewGame(_v1, ExeLayout.Old);
            Install();
            var rdb = RdbWithoutFont(_v2.Font);
            Put(Rdb, rdb);
            Uninstall();
            Check.Bytes(rdb, Read(Rdb), "root.rdb must stay the new original");
            Check.Bytes(_v1.Data1, Read(D1), "data1.arc after uninstall");
            Check.Bytes(_v1.Data4, Read(D4), "data4.arc after uninstall");
            Check.True(!Exists(BR) && !Exists(Ext), "font leftovers after uninstall");
        }

        private static void S21_FailedUninstall()
        {
            // Abort at every progress step, then block the temporary file of one restored file at a time
            var ways = new List<string> { "data4.arc.ru_tmp", "root.rdb.ru_tmp" };
            NewGame(_v1, ExeLayout.Old);
            var clean = Snapshot(false);
            Install();
            Installer.Uninstall(_game, p => { if (p > 0 && p < 100 && !ways.Contains("" + p)) ways.Add("" + p); }, m => { });
            SameSnapshot(clean, Snapshot(false), "after uninstall");
            Check.True(ways.Count > 2, "fixture: uninstall reports no progress to abort at");

            foreach (string way in ways)
            {
                Install();
                int step;
                bool abort = int.TryParse(way, out step);
                string how = abort ? "aborted at " + way + "%" : way + " blocked";
                string block = P(Path.Combine(BakRel, way));
                if (!abort) Directory.CreateDirectory(Path.Combine(block, "x"));
                Exception ex = null;
                try { Installer.Uninstall(_game, p => { if (abort && p == step) throw new IOException("test abort"); }, m => { }); }
                catch (Exception e) { ex = e; }
                Check.True(ex != null, how + ": fixture did not make uninstall fail");
                Note("{0}: {1}", how, ex.GetType().Name);
                Check.True(Exists(B1) && Exists(B4) && Exists(BR), how + ": a backup is gone after the failed uninstall");
                Check.Bytes(_v1.Data1, Read(B1), how + ": data1.arc.bak");
                Check.Bytes(_v1.Data4, Read(B4), how + ": data4.arc.bak");
                Check.Bytes(_v1.Font.Rdb, Read(BR), how + ": root.rdb.bak");
                Check.True(Exists(D1) && Exists(D4) && Exists(Rdb), how + ": a game file is gone");
                if (!abort) Directory.Delete(block, true);
                Uninstall(); // the retry must finish the job
                SameSnapshot(clean, Snapshot(false), how + ", then a second uninstall");
            }
        }

        // ---- runner

        private struct Scenario
        {
            public string Id, Title;
            public Action Run;
            public Scenario(string id, string t, Action a) { Id = id; Title = t; Run = a; }
        }

        private static void SelfTest()
        {
            // Fixture crypto: CBC part against the framework, every remainder round-trips
            var s = new Secrets(5);
            var r = new Random(6);
            for (int len = 0; len < 100; len++)
            {
                var p = new byte[len];
                r.NextBytes(p);
                var c = s.Encrypt(p);
                Check.Bytes(p, s.Decrypt(c), "fixture crypto round-trip " + len);
                int full = len & ~15;
                if (full == 0) continue;
                using (var aes = Aes.Create())
                {
                    aes.KeySize = 256; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.None; aes.Key = s.Key; aes.IV = s.Iv;
                    var q = aes.CreateEncryptor().TransformFinalBlock(p, 0, full);
                    Array.Resize(ref c, full);
                    Check.Bytes(q, c, "fixture CBC " + len);
                }
            }
        }

        private static string Short(string s) { return s.Length > 400 ? s.Substring(0, 400) + "..." : s; }

        /// <summary>Parallel workers share the scenario list: whoever creates the claim file runs the scenario.</summary>
        private static bool Claim(string dir, string id)
        {
            try
            {
                using (new FileStream(Path.Combine(dir, "claim." + id), FileMode.CreateNew)) return true;
            }
            catch (IOException) { return false; }
        }

        public static int Main(string[] args)
        {
            Console.OutputEncoding = new UTF8Encoding(false);
            // Slow ones first, so that parallel workers finish together
            var all = new[]
            {
                new Scenario("9", "exe without key/IV/tail refuses", S9_NoKey),
                new Scenario("8", "Check writes nothing", S8_CheckWritesNothing),
                new Scenario("7", "patched + mismatching .bak refuses", S7_MismatchingBak),
                new Scenario("4", "reinstall is idempotent", S4_Idempotent),
                new Scenario("3", "install, game update, install", S3_GameUpdate),
                new Scenario("3b", "update replaces only one archive", S3b_PartialUpdate),
                new Scenario("3c", "update changes the key and table rows", S3c_UpdateChangesKeyAndRows),
                new Scenario("2", "install, key/IV/tail all moved", S2_ShiftedOffsets),
                new Scenario("2b", "install, only the tail table moved", S2b_OnlyTailMoved),
                new Scenario("2c", "install, only the IV moved", S2c_OnlyIvMoved),
                new Scenario("2d", "install, only the key moved", S2d_OnlyKeyMoved),
                new Scenario("11", "extra data5.arc overrides FRA tables", S11_ExtraArchive),
                new Scenario("11b", "extra data5.arc with language menus", S11b_ExtraArchiveLabels),
                new Scenario("13b", "v1.1.0 state, then game update", S13b_LegacyThenUpdate),
                new Scenario("13", "v1.1.0 state without installed.tsv", S13_LegacyState),
                new Scenario("13c", "legacy .bak inside asset/archive", S13c_LegacyBakInArchiveDir),
                new Scenario("10b", "broken font: text installs", S10b_BrokenFont),
                new Scenario("10", "font install/update/uninstall", S10_Font),
                new Scenario("10c", "patched root.rdb + mismatching .bak", S10c_FontBakMismatch),
                new Scenario("12", "data4.arc with odd entry count", S12_Data4Layout),
                new Scenario("5", "uninstall restores exact bytes", S5_Uninstall),
                new Scenario("6", "uninstall after game update", S6_UninstallAfterUpdate),
                new Scenario("6b", "uninstall after partial update", S6b_UninstallAfterPartialUpdate),
                new Scenario("11c", "unrelated extra data5.arc", S11c_UnrelatedExtraArchive),
                new Scenario("18", "finder: unterminated last strings", S18_UnterminatedString),
                new Scenario("17", "finder: padded string pools", S17_PaddedPool),
                new Scenario("14", "junk asset/archive/mod.arc", S14_JunkArchive),
                new Scenario("16", "interrupted install of data5.arc", S16_InterruptedInstall),
                new Scenario("21", "failed uninstall keeps backups", S21_FailedUninstall),
                new Scenario("15", "root.rdb missing at uninstall", S15_RdbMissingAtUninstall),
                new Scenario("19", "uninstall without the key in the exe", S19_UninstallWithoutKey),
                new Scenario("20", "root.rdb lost the font entry", S20_RdbLostFontEntry),
                new Scenario("1", "install, known offsets", S1_OldOffsets)
            };
            if (args.Length == 1 && args[0] == "--list")
            {
                foreach (var s in all) Console.WriteLine(s.Id);
                return 0;
            }
            if (args.Length < 3)
            {
                Console.WriteLine("usage: SyntheticPatchTests <translationsDir> <claimDir> <workDir> [scenario ids...]");
                return 2;
            }
            _translations = Path.GetFullPath(args[0]);
            string claims = Path.GetFullPath(args[1]);
            _game = Path.Combine(Path.GetFullPath(args[2]), "AOT3 game");
            var only = new HashSet<string>();
            for (int i = 3; i < args.Length; i++) only.Add(args[i]);

            var total = Stopwatch.StartNew();
            SelfTest();
            _tsv = new Tsv(_translations);
            _filler = MakeFiller();
            var sec = new Secrets(77);
            _v1 = Release.Create(1, sec, _tsv, false);
            _v2 = Release.Create(2, sec, _tsv, false);
            _v2Rotated = Release.Create(2, new Secrets(78), _tsv, true);
            if (Claim(claims, "banner"))
                Console.WriteLine("Fixtures: {0} TSV tables, exe {1} MB, data1 {2:F1} MB, data4 {3} KB, built in {4} ms",
                    _tsv.Tables.Count, _filler.Length >> 20, _v1.Data1.Length / 1048576.0, _v1.Data4.Length >> 10, total.ElapsedMilliseconds);

            int failed = 0;
            foreach (var s in all)
            {
                if ((only.Count > 0 && !only.Contains(s.Id)) || !Claim(claims, s.Id)) continue;
                _notes.Clear();
                _log.Clear();
                var sw = Stopwatch.StartNew();
                string err = null;
                try { s.Run(); }
                catch (TestFailure e) { err = Short(e.Message); }
                catch (Exception e) { err = "unexpected " + e; }
                var sb = new StringBuilder();
                sb.AppendFormat("{0}  {1,-4}{2,-40}{3,7} ms\n", err == null ? "PASS" : "FAIL", s.Id, s.Title, sw.ElapsedMilliseconds);
                if (_notes.Count > 0) sb.Append("          " + string.Join("; ", _notes.ToArray()) + "\n");
                if (err != null)
                {
                    failed++;
                    sb.Append("      " + err.Replace("\n", "\n      ") + "\n");
                    for (int i = Math.Max(0, _log.Count - 4); i < _log.Count; i++) sb.Append("      log: " + Short(_log[i]) + "\n");
                }
                Console.Write(sb.ToString());
                Console.Out.Flush();
            }
            if (Directory.Exists(_game)) Directory.Delete(_game, true);
            return failed == 0 ? 0 : 1;
        }
    }
}
